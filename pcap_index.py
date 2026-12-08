"""pcap/pcapng를 한 번 훑어 연결(flow) 단위 색인을 SQLite 파일로 만든다.

패킷을 메모리에 쌓지 않고 순서대로 읽기만 하므로 파일 크기와 관계없이 메모리를 적게 쓴다.
외부 패키지와 tshark 없이 동작한다. 연결마다 패킷의 파일 내 위치를 적어 두어,
나중에 그 연결의 패킷만 바로 꺼낼 수 있다.
"""

import _sqlite3
import array
import ast
import bisect
import ipaddress
import json
import os
import re
import sqlite3
import struct
import subprocess
import sys
from collections import deque
from pathlib import Path
from urllib.parse import unquote

INDEX_VERSION = "4"
MAX_PACKET = 0x4000000  # 패킷 하나가 이보다 크다고 적혀 있으면 깨진 레코드로 본다
PMAP_CHUNK = 65536  # 패킷 위치 지도를 이만큼씩 묶어 저장한다
CHUNK = 4096  # 연결 하나의 패킷 위치를 이만큼 모이면 디스크로 내보낸다
MAX_LIVE = 300_000  # 동시에 들고 있는 연결이 이보다 많아지면(스캔·SYN 폭주) 오래된 것부터 내보낸다
READ_BLOCK = 4 << 20  # 색인을 만들 때 파일을 이만큼씩 읽는다
RESYNC_BLOCK = 8 << 20  # 깨진 자리 뒤에서 다음 레코드를 찾을 때 한 번에 살펴보는 크기
IDLE_SECONDS = 120  # 이 시간 동안 패킷이 없으면 끝난 연결로 본다(같은 주소로 다시 오면 새 연결)
METHODS = (b"GET ", b"POST ", b"PUT ", b"DELETE ", b"HEAD ", b"OPTIONS ", b"PATCH ", b"CONNECT ", b"TRACE ")
FIRST_BYTES = frozenset(m[0] for m in METHODS)  # 'H'는 HEAD와 응답(HTTP/1.x) 둘 다
PORT_APPS = {
    20: "FTP-DATA", 21: "FTP", 22: "SSH", 23: "TELNET", 25: "SMTP", 53: "DNS", 67: "DHCP", 68: "DHCP",
    69: "TFTP", 80: "HTTP", 110: "POP3", 123: "NTP", 137: "NBNS", 138: "NBDS", 139: "NETBIOS", 143: "IMAP",
    161: "SNMP", 389: "LDAP", 443: "TLS", 445: "SMB", 465: "SMTPS", 514: "SYSLOG", 587: "SMTP",
    636: "LDAPS", 993: "IMAPS", 995: "POP3S", 1433: "MSSQL", 1521: "ORACLE", 1883: "MQTT", 1900: "SSDP",
    3306: "MYSQL", 3389: "RDP", 5353: "MDNS", 5432: "POSTGRES", 6379: "REDIS", 8080: "HTTP", 8443: "TLS",
}
IP_PROTOS = {1: "ICMP", 2: "IGMP", 6: "TCP", 17: "UDP", 47: "GRE", 50: "ESP", 58: "ICMPv6", 89: "OSPF", 132: "SCTP"}
# 러스트로 만든 색인기(native/build.py로 빌드한다). 없어도 되고, 있으면 색인 만들기만 이것이 대신한다
NATIVE = Path(__file__).with_name("pvindex.exe" if os.name == "nt" else "pvindex")
NATIVE_ERRORS = {"notpcap": "pcap 또는 pcapng 파일이 아닙니다.", "header": "파일 머리말이 잘렸습니다."}
RE_HOST = re.compile(rb"\r\nhost:[ \t]*([^\r\n]*)", re.I)
RE_CTYPE = re.compile(rb"\r\ncontent-type:[ \t]*([^\r\n;]*)", re.I)
RE_CLEN = re.compile(rb"\r\ncontent-length:[ \t]*(\d+)", re.I)
RE_FNAME = re.compile(rb"\r\ncontent-disposition:[^\r\n]*?filename\*?=(?:UTF-8'')?\"?([^\";\r\n]+)", re.I)


def content_length(match):
    """Content-Length 값. SQLite 정수(64비트)에 담지 못하는 값은 깨진 데이터로 보고 비워 둔다."""
    if not match:
        return None
    digits = match.group(1).lstrip(b"0")
    if len(digits) > 19:
        return None
    n = int(digits or b"0")
    return n if n < 1 << 63 else None


SCHEMA = """
CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE flows(id INTEGER PRIMARY KEY, proto INT, app TEXT, cip TEXT, cport INT, sip TEXT, sport INT,
                   first REAL, last REAL, pkts INT, bytes INT, c2s INT, s2c INT, info TEXT, http INT);
CREATE TABLE http(id INTEGER PRIMARY KEY, flow INT, n INT, ts REAL, method TEXT, host TEXT, uri TEXT,
                  path TEXT, req_type TEXT, req_len INT, status INT, resp_type TEXT, resp_len INT, resp_ts REAL,
                  fname TEXT);
CREATE TABLE chunks(flow INT, seq INT, data BLOB, PRIMARY KEY(flow, seq)) WITHOUT ROWID;
CREATE TABLE pmap(seq INTEGER PRIMARY KEY, first INT, offs BLOB, fids BLOB);
"""


# ---------------------------------------------------------------- 캡처 파일 읽기

def read_header(f):
    """파일 형식을 알아내 meta를 돌려준다. 파일 위치는 첫 레코드(블록) 앞에 둔다."""
    magic = f.read(4)
    if magic == b"\x0a\x0d\x0d\x0a":
        f.seek(0)
        return {"format": "pcapng", "endian": "<", "interfaces": [], "linktype": None, "base": 0,
                "section_starts": [], "sections": [], "read_to": 0, "breaks": 0, "skipped": 0}
    kinds = {b"\xd4\xc3\xb2\xa1": ("<", 1e6), b"\xa1\xb2\xc3\xd4": (">", 1e6),
             b"\x4d\x3c\xb2\xa1": ("<", 1e9), b"\xa1\xb2\x3c\x4d": (">", 1e9)}
    if magic not in kinds:
        raise ValueError("pcap 또는 pcapng 파일이 아닙니다.")
    endian, div = kinds[magic]
    rest = f.read(20)
    if len(rest) < 20:
        raise ValueError("파일 머리말이 잘렸습니다.")
    snaplen, linktype = struct.unpack(endian + "II", rest[12:20])
    # 패킷 하나의 최대 크기. 머리말의 snaplen이 이상하거나 작게 적힌 파일도 있어 넉넉히 잡는다
    limit = max(snaplen if snaplen <= MAX_PACKET else 0, 262144)
    return {"format": "pcap", "endian": endian, "div": div, "linktype": linktype & 0x0FFFFFFF, "limit": limit,
            "read_to": 24, "breaks": 0, "skipped": 0}


def _ng_block(meta, btype, body):
    """pcapng 블록 하나를 해석한다. 패킷이면 (ts, wirelen, linktype, data)를 돌려준다."""
    endian = meta["endian"]
    if btype == 1 and len(body) >= 8:  # 인터페이스 설명
        linktype = struct.unpack(endian + "H", body[:2])[0]
        div, pos, end = 1e6, 8, len(body) - 4
        while pos + 4 <= end:
            code, length = struct.unpack(endian + "HH", body[pos:pos + 4])
            if code == 0:
                break
            if code == 9 and length >= 1:  # if_tsresol
                v = body[pos + 4]
                div = float(2 ** (v & 0x7F)) if v & 0x80 else float(10 ** v)
            pos += 4 + (length + 3 & ~3)
        meta["interfaces"].append([linktype, div])
        if meta["linktype"] is None:
            meta["linktype"] = linktype
    elif btype == 6 and len(body) >= 24:  # 패킷
        iface, hi, lo, caplen, wirelen = struct.unpack(endian + "IIIII", body[:20])
        iface += meta["base"]  # 섹션마다 인터페이스 번호가 0부터 다시 시작한다
        if iface < len(meta["interfaces"]):
            linktype, div = meta["interfaces"][iface]
            return ((hi << 32) | lo) / div, wirelen, linktype, body[20:20 + caplen]
    return None


def _resync_pcap(f, pos, meta, last_sec):
    """깨진 자리(pos) 뒤에서 다시 맞는 레코드 머리말을 찾는다. 찾으면 그 위치, 끝까지 없으면 None.
    마지막으로 읽은 패킷과 시각이 가깝고(1시간 전~7일 뒤) 크기가 말이 되며, 그다음 레코드도 맞아야 인정한다."""
    endian, limit, div = meta["endian"], meta["limit"], meta["div"]
    unpack_from = struct.Struct(endian + "IIII").unpack_from
    lo, hi = max(last_sec - 3600, 0), last_sec + 7 * 86400

    def plausible(buf, i):
        sec, frac, caplen, wirelen = unpack_from(buf, i)
        return lo <= sec <= hi and frac < div and 0 < caplen <= limit and caplen <= wirelen <= MAX_PACKET

    # 한 바이트씩 다 풀어 보면 느리므로, 시각의 윗자리 2바이트가 맞는 곳만 후보로 본다
    marks = [struct.pack(endian + "H", h) for h in range(lo >> 16, (hi >> 16) + 1)]
    shift = 2 if endian == "<" else 0
    f.seek(pos + 1)
    start, tail = pos + 1, b""
    while True:
        block = f.read(RESYNC_BLOCK)
        if not block:
            return None
        buf = tail + block
        found = set()
        for mark in marks:
            j = buf.find(mark, shift)
            while j >= 0:
                found.add(j - shift)
                j = buf.find(mark, j + 1)
        for i in sorted(found):
            if i + 16 > len(buf) or not plausible(buf, i):
                continue
            nxt = i + 16 + unpack_from(buf, i)[2]
            if nxt + 16 <= len(buf):
                ok = plausible(buf, nxt)
            else:  # 다음 레코드가 이 덩어리 밖에 있으면 파일에서 직접 본다(파일 끝과 딱 맞아도 인정)
                here = f.tell()
                f.seek(start + nxt)
                head = f.read(16)
                f.seek(here)
                ok = not head or (len(head) == 16 and plausible(head, 0))
            if ok:
                return start + i
        tail = buf[-15:]
        start += len(buf) - len(tail)


def _resync_ng(f, pos, endian):
    """pcapng의 깨진 자리 뒤에서 다음 패킷 블록을 찾는다. 블록 앞뒤에 적힌 길이가 서로 같아야 인정한다."""
    mark, unpack_from = struct.pack(endian + "I", 6), struct.Struct(endian + "I").unpack_from
    f.seek(pos + 1)
    start, tail = pos + 1, b""
    while True:
        block = f.read(RESYNC_BLOCK)
        if not block:
            return None
        buf = tail + block
        j = buf.find(mark)
        while j >= 0:
            if j + 8 <= len(buf):
                length = unpack_from(buf, j + 4)[0]
                if 32 <= length <= MAX_PACKET and not length % 4:
                    k = j + length - 4
                    if k + 4 <= len(buf):
                        trail = buf[k:k + 4]
                    else:
                        here = f.tell()
                        f.seek(start + k)
                        trail = f.read(4)
                        f.seek(here)
                    if len(trail) == 4 and unpack_from(trail)[0] == length:
                        return start + j
            j = buf.find(mark, j + 1)
        tail = buf[-7:]
        start += len(buf) - len(tail)


def packets(f, meta):
    """(파일 내 위치, 시각, 원래 길이, 링크 종류, 데이터)를 순서대로 내준다.
    중간이 깨진 파일은 그 뒤에서 다음 레코드를 찾아 이어 읽고, 건너뛴 곳 수와 크기를 meta에 적는다(breaks, skipped).
    끝이 잘린 파일은 읽힌 데까지만 내주고, 어디까지 읽었는지 meta["read_to"]에 적는다."""
    read = f.read

    def broken(pos, find):
        """깨진 자리에서 다음 레코드를 찾는다. 찾으면 그 위치로 옮기고 True."""
        new = find()
        if new is None:
            meta["read_to"] = pos
            return None
        meta["breaks"] += 1
        meta["skipped"] += new - pos
        f.seek(new)
        return new

    if meta["format"] == "pcap":
        unpack_from, div = struct.Struct(meta["endian"] + "IIII").unpack_from, meta["div"]
        linktype, limit = meta["linktype"], meta["limit"]
        buf, start, i, last_sec = b"", 24, 0, None  # buf[0]의 파일 내 위치가 start
        while True:
            if len(buf) - i < 16:
                start += i
                buf, i = buf[i:] + read(READ_BLOCK), 0
                if len(buf) < 16:
                    meta["read_to"] = start
                    return
            sec, frac, caplen, wirelen = unpack_from(buf, i)
            if caplen > limit or (not sec and not caplen):  # 깨진 레코드(크기가 터무니없거나 0으로 채워진 구멍)
                pos = start + i
                new = broken(pos, lambda: _resync_pcap(f, pos, meta, last_sec)) if last_sec is not None else None
                if new is None:
                    meta["read_to"] = pos
                    return
                buf, start, i = b"", new, 0
                continue
            end = i + 16 + caplen
            if end > len(buf):
                start += i
                buf, i = buf[i:] + read(max(READ_BLOCK, caplen)), 0
                end = 16 + caplen
                if end > len(buf):  # 마지막 패킷이 잘렸다
                    meta["read_to"] = start
                    return
            last_sec = sec
            yield start + i, sec + frac / div, wirelen, linktype, buf[i + 16:end]
            i = end
    else:
        pos = 0
        while True:
            head = read(8)
            if len(head) < 8:
                meta["read_to"] = pos
                return
            if head[:4] == b"\x0a\x0d\x0d\x0a":  # 섹션 머리말: 바이트 순서를 먼저 확인
                bom = read(4)
                endian = "<" if bom == b"\x4d\x3c\x2b\x1a" else ">" if bom == b"\x1a\x2b\x3c\x4d" else ""
                length = struct.unpack(endian + "I", head[4:])[0] if endian else 0
                if 28 <= length <= MAX_PACKET and not length % 4:
                    # 파일을 이어 붙이면 섹션이 여럿 생긴다. 인터페이스 번호가 섹션마다 다시 시작하므로 시작 위치를 적어 둔다
                    meta["endian"], meta["base"] = endian, len(meta["interfaces"])
                    meta["section_starts"].append(pos)
                    meta["sections"].append([meta["base"], endian])
                    read(length - 12)
                    pos += length
                    continue
                length = 0
            else:
                btype, length = struct.unpack(meta["endian"] + "II", head)
            body = b""
            if 12 <= length <= MAX_PACKET and not length % 4:
                body = read(length - 8)
                if len(body) < length - 8:  # 파일 끝에서 잘렸다
                    meta["read_to"] = pos
                    return
            if not body or struct.unpack(meta["endian"] + "I", body[-4:])[0] != length:  # 앞뒤 길이가 다르면 깨진 블록
                here, endian = pos, meta["endian"]
                pos = broken(here, lambda: _resync_ng(f, here, endian)) if meta["sections"] else None
                if pos is None:
                    meta["read_to"] = here
                    return
                continue
            got = _ng_block(meta, btype, body)
            if got:
                yield (pos, *got)
            pos += length


def read_packet(f, meta, offset):
    """색인에 적힌 위치의 패킷 하나를 (ts, wirelen, linktype, data)로 읽는다."""
    f.seek(offset)
    if meta["format"] == "pcap":
        sec, frac, caplen, wirelen = struct.unpack(meta["endian"] + "IIII", f.read(16))
        if caplen > MAX_PACKET:  # 색인을 만든 뒤 파일이 바뀌었을 때 엉뚱한 크기를 읽지 않게 한다
            raise struct.error("깨진 패킷 레코드")
        return sec + frac / meta["div"], wirelen, meta["linktype"], f.read(caplen)
    endian, first = meta["endian"], 0
    if len(meta["section_starts"]) > 1:  # 섹션이 여럿이면 이 위치가 속한 섹션의 바이트 순서와 인터페이스 시작 번호를 쓴다
        first, endian = meta["sections"][bisect.bisect_right(meta["section_starts"], offset) - 1]
    btype, length = struct.unpack(endian + "II", f.read(8))
    iface, hi, lo, caplen, wirelen = struct.unpack(endian + "IIIII", f.read(20))
    if caplen > MAX_PACKET:
        raise struct.error("깨진 패킷 레코드")
    linktype, div = meta["interfaces"][iface + first]
    return ((hi << 32) | lo) / div, wirelen, linktype, f.read(caplen)


class WindowReader:
    """파일의 여러 곳을 앞에서 뒤로 차례로 읽을 때 쓰는 창(seek/read만 있는 파일처럼 쓴다).
    가까운 곳을 이어서 읽으면 창을 키워 디스크를 오가는 횟수를 줄이고, 멀리 뛰면 작은 창으로 돌아간다."""

    def __init__(self, raw, small=8 << 10, big=4 << 20):
        self.raw, self.small, self.big, self.size = raw, small, big, small
        self.start, self.buf, self.pos = 0, b"", 0

    def seek(self, pos):
        self.pos = pos

    def read(self, n):
        rel = self.pos - self.start
        if rel < 0 or rel + n > len(self.buf):
            gap = self.pos - (self.start + len(self.buf))
            self.size = min(self.size * 2, self.big) if 0 <= gap <= self.size * 4 else self.small
            self.raw.seek(self.pos)
            self.buf = self.raw.read(max(self.size, n))
            self.start, rel = self.pos, 0
        self.pos += n
        return self.buf[rel:rel + n]


def write_pcap(src, meta, offsets, dst, max_bytes=None):
    """지정한 위치의 패킷만 모아 작은 pcap(나노초 형식)을 쓴다. 다 썼으면 True, 한도에서 멈췄으면 False."""
    written = 0
    with open(src, "rb") as f, open(dst, "wb") as out:
        out.write(struct.pack("<IHHiIII", 0xA1B23C4D, 2, 4, 0, 0, 262144, meta["linktype"] or 1))
        for offset in offsets:
            ts, wirelen, linktype, data = read_packet(f, meta, offset)
            if linktype != meta["linktype"]:
                continue
            sec = int(ts)
            out.write(struct.pack("<IIII", sec, int(round((ts - sec) * 1e9)) % 1000000000,
                                  len(data), max(wirelen, len(data))) + data)
            written += len(data)
            if max_bytes and written >= max_bytes:
                return False
    return True


# ---------------------------------------------------------------- 패킷 해석

def dissect(linktype, d):
    """(ip 프로토콜, 출발 IP, 도착 IP, 출발 포트, 도착 포트, TCP 플래그, TCP 순서번호, 본문 시작, 본문 끝).
    IP 패킷이 아니거나 너무 짧으면 None."""
    n = len(d)
    if linktype == 1:  # 이더넷
        if n < 14:
            return None
        et, o = d[12] << 8 | d[13], 14
        while et in (0x8100, 0x88A8, 0x9100) and n >= o + 4:  # VLAN
            et, o = d[o + 2] << 8 | d[o + 3], o + 4
    elif linktype == 113:  # Linux cooked
        if n < 16:
            return None
        et, o = d[14] << 8 | d[15], 16
    elif linktype == 276:  # Linux cooked v2
        if n < 20:
            return None
        et, o = d[0] << 8 | d[1], 20
    elif linktype in (101, 12, 228, 229, 0, 108):  # raw IP, loopback
        o = 4 if linktype in (0, 108) else 0
        if n <= o:
            return None
        et = 0x0800 if d[o] >> 4 == 4 else 0x86DD if d[o] >> 4 == 6 else 0
    else:
        return None

    if et == 0x0800:
        if n < o + 20:
            return None
        proto, src, dst = d[o + 9], d[o + 12:o + 16], d[o + 16:o + 20]
        frag = (d[o + 6] & 0x1F) << 8 | d[o + 7]
        total = d[o + 2] << 8 | d[o + 3]
        end = o + total if 0 < total <= n - o else n  # 이더넷 패딩 제외
        t = o + (d[o] & 15) * 4
    elif et == 0x86DD:
        if n < o + 40:
            return None
        proto, src, dst = d[o + 6], d[o + 8:o + 24], d[o + 24:o + 40]
        plen = d[o + 4] << 8 | d[o + 5]
        end = o + 40 + plen if 0 < plen <= n - o - 40 else n
        t, frag = o + 40, 0
        while proto in (0, 43, 60, 44) and t + 8 <= n:  # 확장 헤더
            if proto == 44:
                frag = (d[t + 2] << 8 | d[t + 3]) >> 3
                proto, t = d[t], t + 8
            else:
                proto, t = d[t], t + (d[t + 1] + 1) * 8
    else:
        return None

    if frag:  # 조각의 뒷부분은 포트를 알 수 없다
        return proto, src, dst, 0, 0, 0, 0, end, end
    if proto == 6 and t + 20 <= n:
        start = t + (d[t + 12] >> 4) * 4
        return (6, src, dst, d[t] << 8 | d[t + 1], d[t + 2] << 8 | d[t + 3], d[t + 13],
                int.from_bytes(d[t + 4:t + 8], "big"), min(start, end), end)
    if proto == 17 and t + 8 <= n:
        return 17, src, dst, d[t] << 8 | d[t + 1], d[t + 2] << 8 | d[t + 3], 0, 0, min(t + 8, end), end
    return proto, src, dst, 0, 0, 0, 0, min(t, end), end


def ip_text(raw):
    return "%d.%d.%d.%d" % tuple(raw) if len(raw) == 4 else str(ipaddress.IPv6Address(raw))


def tls_sni(p):
    """TLS ClientHello에서 접속 도메인(SNI)을 꺼낸다."""
    try:
        if p[5] != 1:
            return None
        pos = 43
        pos += 1 + p[pos]
        pos += 2 + (p[pos] << 8 | p[pos + 1])
        pos += 1 + p[pos]
        end = pos + 2 + (p[pos] << 8 | p[pos + 1])
        pos += 2
        while pos + 4 <= end:
            etype, elen = p[pos] << 8 | p[pos + 1], p[pos + 2] << 8 | p[pos + 3]
            if etype == 0:
                nlen = p[pos + 7] << 8 | p[pos + 8]
                return p[pos + 9:pos + 9 + nlen].decode("ascii", "replace")
            pos += 4 + elen
    except IndexError:
        pass
    return None


def text(raw, limit=2000):
    return raw[:limit].decode("utf-8", "replace")


# ---------------------------------------------------------------- 색인 만들기

# 연결 한 건을 리스트로 들고 있는다(객체보다 메모리를 덜 쓴다).
ID, PROTO, CIP, CPORT, SIP, SPORT, FIRST, LAST, PKTS, BYTES, C2S, S2C, APP, INFO, OFFS, SEQ, PEND, NHTTP, RSEQ, PSEQ = range(20)


def body_signature(meta):
    """본문 저장소(<색인>.body)가 어느 색인의 것인지 알아보는 표시."""
    return f"{meta['size']}:{meta['mtime']}:{meta['version']}"


def build_index(pcap, db_path, progress=None, bodies=False, info=None, note=None):
    """pcap을 처음부터 끝까지 한 번 읽어 색인 파일을 만든다. progress(읽은 바이트, 전체, 패킷 수).
    러스트 색인기(pvindex)가 옆에 있으면 그것으로 만든다(색인 내용은 같고 훨씬 빠르다). 없거나 실행에 실패하면
    파이썬으로 만든다. 환경변수 PCAP_INDEXER=python이면 항상 파이썬으로 만든다.
    bodies=True면 러스트 색인기가 HTTP 요청·응답의 JSON 본문도 같이 읽어 본문 저장소(<색인>.body)를 만든다
    (파이썬 색인기는 만들지 않는다. 뷰어가 필요할 때 읽는다).
    어느 쪽으로 만들었는지 "native" 또는 "python"을 돌려준다. info(dict)를 주면 본문 읽기 결과를 적어 준다:
    bodies(본문 저장소를 만들었는지), body_rows(읽어 둔 요청 수), deferred(파이썬이 마저 읽어야 하는 연결 수),
    failed(그중 러스트 색인기가 읽다 실패해서 넘긴 연결 수).
    러스트 색인기가 실패해 느린 길로 돌아갈 때는 그 이유를 note(글)로 알린다(주지 않으면 표준 오류에 적는다)."""
    note = note or _say
    if os.environ.get("PCAP_INDEXER") != "python" and NATIVE.exists() and _build_native(pcap, db_path, progress, bodies, info, note):
        return "native"
    _build_python(pcap, db_path, progress)
    return "python"


def _say(text):
    """알림을 표준 오류에 적는다(콘솔이 표시하지 못하는 글자는 바꿔서)."""
    stream = sys.stderr
    if stream is None:
        return
    encoding = getattr(stream, "encoding", None) or "utf-8"
    try:
        print(text.encode(encoding, "replace").decode(encoding), file=stream, flush=True)
    except (OSError, ValueError):
        pass


def _discard(path):
    """만들다 만 파일을 지운다. 다른 프로그램이 잡고 있어 못 지우면 그냥 둔다(다음에 덮어쓴다)."""
    try:
        path.unlink(missing_ok=True)
    except OSError:
        pass


def _exit_reason(code, said):
    """색인기가 실패한 이유 한 줄. said: 색인기가 표준 오류에 남긴 마지막 몇 줄."""
    if code is None:
        text = "결과를 받지 못했습니다"
    elif code < 0:
        text = f"신호 {-code}로 끝났습니다"
    elif code > 255:  # Windows에서 프로그램이 죽었을 때의 코드(예: 0xC0000005)
        text = f"종료 코드 0x{code:08X}"
    else:
        text = f"종료 코드 {code}"
    return text + (": " + " | ".join(said) if said else "")


def _build_native(pcap, db_path, progress, bodies=False, info=None, note=_say):
    """러스트 색인기를 돌린다. 색인을 만들었으면 True, 실행할 수 없거나 중간에 죽었으면 False.
    색인기는 표 4개를 쓰고 파일 정보(meta)를 표준 출력으로 알려 준다. meta 표는 여기서 쓴다."""
    part = Path(str(db_path) + ".part")
    body_part = Path(str(db_path) + ".body.part")
    env = dict(os.environ)
    if os.name == "nt":  # 색인기는 파이썬에 들어 있는 sqlite3.dll을 불러 쓴다
        env["PVINDEX_SQLITE"] = str(Path(_sqlite3.__file__).with_name("sqlite3.dll"))
    try:
        proc = subprocess.Popen([str(NATIVE), str(pcap), str(part)] + ([str(body_part)] if bodies else []),
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                env=env, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except OSError as e:
        note(f"러스트 색인기를 실행하지 못해 파이썬으로 색인합니다: {e}")
        return False
    meta = error = body = None
    said = deque(maxlen=4)  # 색인기가 약속한 줄 말고 남긴 글(실패 이유)
    try:
        with proc.stdout:
            for line in proc.stdout:
                kind, _, rest = line.partition(b" ")
                numbers = None
                try:
                    if kind == b"P":
                        numbers = tuple(map(int, rest.split()))
                        if len(numbers) != 3:
                            raise ValueError
                    elif kind == b"M":
                        meta = json.loads(rest)
                    elif kind == b"B":
                        body = json.loads(rest)
                    elif kind == b"E":
                        error = rest.decode("utf-8", "replace").strip()
                    elif kind != b"T":  # T: 단계별 걸린 시간(PVINDEX_STATS)
                        raise ValueError
                except ValueError:  # 약속한 줄이 아니거나 깨진 줄
                    text = line.decode("utf-8", "replace").strip()
                    if text:
                        said.append(text[:300])
                    continue
                if numbers and progress:
                    progress(*numbers)
        code = proc.wait()
    except BaseException:  # 진행 표시 쪽에서 멈추라고 했거나 Ctrl+C: 색인기를 끝내고 만들던 파일을 지운다
        proc.kill()
        proc.wait()
        _discard(part)
        _discard(body_part)
        raise
    if error or code or not isinstance(meta, dict) or (body is not None and not isinstance(body, dict)):
        _discard(part)
        _discard(body_part)
        if error:
            raise ValueError(NATIVE_ERRORS.get(error, error))
        reason = _exit_reason(code or None, said)
        if bodies and code != 3:  # 옛 색인기(종료 코드 64)이거나 본문을 읽다 실패했다: 색인만 맡겨 본다(3: sqlite3를 못 불러옴)
            if code == 64:
                reason = "본문 읽기를 모르는 옛 색인기입니다(python native/build.py로 다시 빌드하세요)"
            note(f"러스트 색인기가 본문을 미리 읽지 못했습니다. 색인만 만들고 본문은 뷰어가 필요할 때 읽습니다: {reason}")
            return _build_native(pcap, db_path, progress, False, info, note)
        note(f"러스트 색인기가 실패해 파이썬으로 색인합니다(느립니다): {reason}")
        return False
    stat = os.stat(pcap)
    meta.update(version=INDEX_VERSION, size=stat.st_size, mtime=stat.st_mtime)
    con = sqlite3.connect(part)
    con.executemany("INSERT INTO meta VALUES(?,?)", ((k, repr(v)) for k, v in meta.items()))
    con.commit()
    con.close()
    if bodies and body is not None:  # 본문 저장소에 어느 색인의 것인지 적어 제자리에 둔다
        try:
            con = sqlite3.connect(body_part)
            con.execute("CREATE TABLE info(key TEXT PRIMARY KEY, value TEXT)")
            con.execute("INSERT INTO info VALUES('signature', ?)", (body_signature(meta),))
            con.commit()
            con.close()
            Path(str(db_path) + ".body-journal").unlink(missing_ok=True)  # 옛 저장소가 쓰다 남긴 것이 새 저장소를 망치지 않게
            os.replace(body_part, str(db_path) + ".body")
        except (OSError, sqlite3.Error) as e:  # 옛 저장소를 다른 프로그램이 쓰고 있다: 본문은 뷰어가 필요할 때 읽는다
            note(f"미리 읽은 본문을 본문 저장소에 두지 못했습니다. 본문은 뷰어가 필요할 때 읽습니다: {e}")
            body = None
    _discard(body_part)
    failed = (body or {}).get("failed", 0)
    if failed:
        note(f"러스트 색인기가 본문을 읽다 실패한 연결 {failed:,}개는 파이썬이 대신 읽습니다" + (": " + said[-1] if said else ""))
    if info is not None:
        info.update(bodies=bool(bodies and body is not None), body_rows=(body or {}).get("rows", 0),
                    deferred=(body or {}).get("deferred", 0), failed=failed)
    os.replace(part, db_path)
    return True


def _build_python(pcap, db_path, progress=None):
    """build_index의 파이썬 구현. 러스트 색인기는 이 함수와 한 건도 다르지 않은 색인을 만들어야 한다."""
    part = str(db_path) + ".part"
    open(part, "wb").close()
    con = sqlite3.connect(part)
    try:
        _fill_python(pcap, con, progress)
    except BaseException:  # 진행 표시 쪽에서 멈추라고 했거나(다른 pcap을 엶) Ctrl+C: 만들던 파일을 지운다
        con.close()
        _discard(Path(part))
        raise
    con.close()
    os.replace(part, db_path)


def _fill_python(pcap, con, progress=None):
    size = os.path.getsize(pcap)
    con.executescript("PRAGMA journal_mode=OFF; PRAGMA synchronous=OFF;" + SCHEMA)
    flows, http_rows, chunk_rows, flow_rows = {}, [], [], []
    count = other = made = 0
    first_ts = last_ts = None
    # 패킷 위치 → 연결 번호 지도(파일 순서). 본문 글자 검색에서 찾은 위치가 어느 연결인지 알아내는 데 쓴다.
    pm_offs, pm_fids, pm_rows = array.array("Q"), array.array("I"), []

    def finish(fl):
        """끝난 연결을 디스크로 보낼 줄에 올린다."""
        if fl[OFFS]:
            chunk_rows.append((fl[ID], fl[SEQ], fl[OFFS].tobytes()))
        if fl[PEND]:
            http_rows.extend(fl[PEND])  # 응답이 없는 요청
        flow_rows.append((fl[ID], fl[PROTO], fl[APP] or IP_PROTOS.get(fl[PROTO], f"IP-{fl[PROTO]}"),
                          ip_text(fl[CIP]), fl[CPORT], ip_text(fl[SIP]), fl[SPORT], fl[FIRST], fl[LAST], fl[PKTS],
                          fl[BYTES], fl[C2S], fl[S2C], fl[INFO] or "", fl[NHTTP]))

    def flush():
        con.executemany("INSERT INTO flows VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", flow_rows)
        flow_rows.clear()
        con.executemany("INSERT INTO pmap(first, offs, fids) VALUES(?,?,?)", pm_rows)
        pm_rows.clear()
        con.executemany("INSERT INTO chunks VALUES(?,?,?)", chunk_rows)
        con.executemany("INSERT INTO http(flow,n,ts,method,host,uri,path,req_type,req_len,status,resp_type,"
                        "resp_len,resp_ts,fname) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)", http_rows)
        chunk_rows.clear()
        http_rows.clear()

    with open(pcap, "rb", buffering=8 << 20) as f:
        meta = read_header(f)
        for off, ts, wirelen, linktype, data in packets(f, meta):
            count += 1
            if first_ts is None:
                first_ts = ts
            last_ts = ts
            if not count % 50000:
                if progress:
                    progress(off, size, count)
                if not count % 200000:  # 한동안 조용한 연결은 끝난 것으로 보고 메모리에서 내보낸다
                    for key in [k for k, fl in flows.items() if ts - fl[LAST] > IDLE_SECONDS]:
                        finish(flows.pop(key))
                    if len(flows) > MAX_LIVE:  # 그래도 너무 많으면 가장 오래 조용했던 것부터 절반만 남긴다
                        cut = sorted(fl[LAST] for fl in flows.values())[len(flows) - MAX_LIVE // 2]
                        for key in [k for k, fl in flows.items() if fl[LAST] < cut]:
                            finish(flows.pop(key))
                if len(chunk_rows) > 2000 or len(http_rows) > 20000 or len(flow_rows) > 20000:
                    flush()
            if len(pm_offs) >= PMAP_CHUNK:
                pm_rows.append((pm_offs[0], pm_offs.tobytes(), pm_fids.tobytes()))
                del pm_offs[:], pm_fids[:]
            pm_offs.append(off)
            r = dissect(linktype, data)
            if r is None:
                other += 1
                pm_fids.append(0)
                continue
            proto, src, dst, sp, dp, flags, seq, ps, pe = r
            # 양방향이 같은 열쇠가 되도록 주소가 작은 쪽을 앞에 둔다(한 번만 찾으면 된다)
            key = (proto, src, sp, dst, dp) if src < dst or (src == dst and sp <= dp) else (proto, dst, dp, src, sp)
            fl = flows.get(key)
            if fl is None:
                # 먼저 보낸 쪽을 클라이언트로 본다. SYN+ACK로 시작했거나, 연결 중간부터 잡혀
                # 잘 알려진 포트가 출발지면 뒤집는다.
                swap = (flags & 0x12) == 0x12 if proto == 6 and flags & 2 else \
                    (sp in PORT_APPS and dp not in PORT_APPS) or (sp < 1024 <= dp)
                a, ap, b, bp = (dst, dp, src, sp) if swap else (src, sp, dst, dp)
                made += 1
                fl = flows[key] = [made, proto, a, ap, b, bp, ts, ts, 0, 0, 0, 0,
                                   PORT_APPS.get(bp) or PORT_APPS.get(ap), None, array.array("Q"), 0, None, 0, -1, -1]
            pm_fids.append(fl[ID])
            fl[LAST] = ts
            fl[PKTS] += 1
            fl[BYTES] += wirelen
            offs = fl[OFFS]
            offs.append(off)
            if len(offs) >= CHUNK:
                chunk_rows.append((fl[ID], fl[SEQ], offs.tobytes()))
                fl[SEQ] += 1
                del offs[:]
            if pe <= ps:
                continue
            c2s = src == fl[CIP] and sp == fl[CPORT]
            fl[C2S if c2s else S2C] += pe - ps
            if proto != 6:
                continue
            b0 = data[ps]
            if b0 in FIRST_BYTES:
                p = data[ps:pe]
                if p.startswith(b"HTTP/1."):
                    if fl[PSEQ] == seq:  # 재전송
                        continue
                    fl[PSEQ] = seq
                    head = p[:p.find(b"\r\n\r\n") + 2 if b"\r\n\r\n" in p else len(p)]
                    ctype, clen, fname = RE_CTYPE.search(head), RE_CLEN.search(head), RE_FNAME.search(head)
                    status = int(p[9:12]) if p[9:12].isdigit() else None
                    pend = fl[PEND]
                    row = pend.popleft() if pend else [fl[ID], None, ts, "", fl[INFO] or "", "", "", "", None,
                                                       None, None, None, None, ""]  # 요청이 캡처에 없는 응답
                    row[9:14] = status, text(ctype.group(1), 200).strip() if ctype else "", \
                        content_length(clen), ts, \
                        unquote(text(fname.group(1), 300)).strip() if fname else ""
                    http_rows.append(row)
                elif p.startswith(METHODS):
                    line = p[:p.find(b"\r\n")].split(b" ")
                    if len(line) != 3 or not line[2].startswith(b"HTTP/") or fl[RSEQ] == seq:
                        continue
                    fl[RSEQ] = seq
                    if not c2s and not fl[NHTTP]:  # 방향 추정이 틀렸으면 바로잡는다
                        fl[CIP], fl[CPORT], fl[SIP], fl[SPORT] = fl[SIP], fl[SPORT], fl[CIP], fl[CPORT]
                        fl[C2S], fl[S2C] = fl[S2C], fl[C2S]
                    head = p[:p.find(b"\r\n\r\n") + 2 if b"\r\n\r\n" in p else len(p)]
                    host, ctype, clen = RE_HOST.search(head), RE_CTYPE.search(head), RE_CLEN.search(head)
                    host = text(host.group(1), 255).strip().lower() if host else ""
                    uri = text(line[1])
                    fl[NHTTP] += 1
                    fl[APP] = "HTTP"
                    fl[INFO] = fl[INFO] or host
                    if fl[PEND] is None:
                        fl[PEND] = deque()
                    fl[PEND].append([fl[ID], fl[NHTTP], ts, text(line[0], 10), host, uri, uri.split("?", 1)[0],
                                     text(ctype.group(1), 200).strip() if ctype else "",
                                     content_length(clen), None, None, None, None, ""])
            elif b0 == 0x16 and fl[INFO] is None and c2s and data[ps + 1:ps + 2] == b"\x03":
                fl[APP] = "TLS"
                fl[INFO] = tls_sni(data[ps:pe]) or ""

    if progress:
        progress(size, size, count)
    for fl in flows.values():
        finish(fl)
        if len(chunk_rows) > 2000:
            flush()
    if pm_offs:
        pm_rows.append((pm_offs[0], pm_offs.tobytes(), pm_fids.tobytes()))
    flush()
    con.executescript("CREATE INDEX http_flow ON http(flow); CREATE INDEX http_host ON http(host);"
                      "CREATE INDEX http_ts ON http(ts, id);")
    stat = os.stat(pcap)
    meta.update(version=INDEX_VERSION, size=stat.st_size, mtime=stat.st_mtime, packets=count, other=other,
                first=first_ts, last=last_ts)
    con.executemany("INSERT INTO meta VALUES(?,?)", ((k, repr(v)) for k, v in meta.items()))
    con.commit()


def connect_ro(db_path):
    return sqlite3.connect(Path(db_path).resolve().as_uri() + "?mode=ro", uri=True)


def load_meta(db_path):
    """색인의 meta를 읽는다. 색인이 없거나 읽을 수 없으면 None."""
    try:
        con = connect_ro(db_path)
        try:
            return {k: ast.literal_eval(v) for k, v in con.execute("SELECT key, value FROM meta")}
        finally:
            con.close()
    except (sqlite3.Error, ValueError, SyntaxError):
        return None


def is_current(db_path, pcap):
    meta = load_meta(db_path) if os.path.exists(db_path) else None
    stat = os.stat(pcap)
    return bool(meta and meta.get("version") == INDEX_VERSION and meta.get("size") == stat.st_size
                and meta.get("mtime") == stat.st_mtime)


def flow_offsets(con, flow_id):
    offsets = array.array("Q")
    for (blob,) in con.execute("SELECT data FROM chunks WHERE flow=? ORDER BY seq", (flow_id,)):
        offsets.frombytes(blob)
    return offsets


def keyword_scan(pcap, meta, con, needles, max_packets, progress=None):
    """파일 전체를 큰 덩어리로 읽으며 needles(소문자 bytes들)를 찾는다. 대소문자는 가리지 않는다.
    찾은 위치가 패킷의 본문 안이면 (연결 번호, 시각, 보낸 IP, 보낸 포트)를 모은다.
    (찾은 패킷 목록, 한도에 걸려 멈췄는지)를 돌려준다. 패킷 경계에 걸친 글자는 찾지 못한다."""
    firsts = [r[0] for r in con.execute("SELECT first FROM pmap ORDER BY seq")]
    cache = {}

    def chunk(seq):
        if seq not in cache:
            cache.clear()
            offs, fids = array.array("Q"), array.array("I")
            row = con.execute("SELECT offs, fids FROM pmap ORDER BY seq LIMIT 1 OFFSET ?", (seq,)).fetchone()
            offs.frombytes(row[0])
            fids.frombytes(row[1])
            cache[seq] = (offs, fids)
        return cache[seq]

    head = 16 if meta["format"] == "pcap" else 28  # 레코드 머리말 길이
    block, keep = 32 << 20, max(len(n) for n in needles) - 1
    size, hits, seen = os.path.getsize(pcap), [], set()
    with open(pcap, "rb") as f, open(pcap, "rb") as g:
        base, tail = 0, b""
        while True:
            data = f.read(block)
            if not data:
                break
            hay = (tail + data).lower()
            start = base - len(tail)
            found = []
            for needle in needles:
                pos = hay.find(needle)
                while pos >= 0:
                    found.append((start + pos, len(needle)))
                    pos = hay.find(needle, pos + 1)
            for pos, length in sorted(found):
                seq = bisect.bisect_right(firsts, pos) - 1
                if seq < 0:
                    continue
                offs, fids = chunk(seq)
                i = bisect.bisect_right(offs, pos) - 1
                off, fid = offs[i], fids[i]
                if not fid or off in seen:
                    continue
                ts, _, linktype, pkt = read_packet(g, meta, off)
                r = dissect(linktype, pkt)
                rel = pos - off - head
                if r is None or not (r[7] <= rel and rel + length <= r[8]):
                    continue  # 머리말에서 우연히 맞았거나 다음 패킷에 걸친 경우
                seen.add(off)
                hits.append((fid, ts, r[1], r[3]))
                if len(hits) >= max_packets:
                    return hits, True
            base += len(data)
            tail = data[-keep:] if keep else b""
            if progress:
                progress(base, size)
    return hits, False
