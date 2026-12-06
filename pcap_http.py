"""연결 하나의 패킷을 직접 이어 붙여 HTTP/1.x 요청·응답과 본문을 꺼낸다(tshark 없이).

수만 건의 본문을 한꺼번에 읽을 때 쓴다. 순서가 뒤바뀐 패킷과 재전송은 순서번호로 바로잡고,
패킷이 빠진 자리부터는 읽지 않는다. 청크 전송과 gzip/deflate 압축은 풀어 준다.
"""

import contextlib
import ipaddress
import mmap
import struct
import tempfile
import zlib
from pathlib import Path

import pcap_index as pi

MAX_BODY = 64 << 20  # 압축을 풀었을 때 이보다 큰 본문은 자른다
NO_BODY_STATUS = {"204", "304"}


def tcp_streams(f, meta, offsets, cip, cport):
    """연결의 양방향 데이터를 이어 붙인다. {True: 출발지→목적지, False: 반대} = (bytes, 빠짐없이 이어졌는지)"""
    return streams_from_packets((pi.read_packet(f, meta, offset)[2:] for offset in offsets), cip, cport)


def read_flows(pcap, meta, flows):
    """여러 연결을 한꺼번에 읽는다. flows: [(cip, cport, 패킷 위치들)].
    모든 패킷을 파일 순서대로 한 번만 지나가며 읽어, 연결마다 디스크를 오가지 않게 한다.
    연결마다 (요청, 응답) 쌍 목록을 돌려주고, 읽다 문제가 난 연결은 None."""
    order = sorted((offset, i) for i, flow in enumerate(flows) for offset in flow[2])
    packets = [[] for _ in flows]
    with open(pcap, "rb", buffering=0) as raw:
        reader = pi.WindowReader(raw)
        for offset, i in order:
            try:
                packets[i].append(pi.read_packet(reader, meta, offset)[2:])
            except (struct.error, IndexError):  # 파일이 잘렸거나 색인과 맞지 않는 자리
                pass
    out = []
    for (cip, cport, _), items in zip(flows, packets):
        try:
            out.append(pair(streams_from_packets(items, cip, cport)))
        except Exception:  # 한 연결이 이상해도 나머지는 계속 읽는다
            out.append(None)
    return out


def streams_from_packets(packets, cip, cport):
    """packets: (링크 종류, 패킷 데이터)들. tcp_streams와 같은 것을 돌려준다."""
    client = ipaddress.ip_address(cip).packed
    segs, syn = {True: [], False: []}, {}
    for linktype, data in packets:
        r = pi.dissect(linktype, data)
        if r is None or r[0] != 6:
            continue
        side = r[1] == client and r[3] == cport
        if r[5] & 2:
            syn[side] = (r[6] + 1) & 0xFFFFFFFF
        if r[8] > r[7]:
            segs[side].append((r[6], data[r[7]:r[8]]))
    out = {}
    for side, items in segs.items():
        if not items:
            out[side] = (b"", True)
            continue
        base = syn.get(side)
        if base is None:  # 연결 중간부터 잡힌 경우: 가장 앞선 순서번호를 시작으로 본다
            first = items[0][0]
            base = (first + min((seq - first + 0x80000000) % 0x100000000 - 0x80000000 for seq, _ in items)) & 0xFFFFFFFF
        buf, complete = bytearray(), True
        for rel, chunk in sorted(((seq - base) & 0xFFFFFFFF, chunk) for seq, chunk in items):
            if rel >= 0x80000000:  # 시작보다 앞선(오래된) 조각
                continue
            if rel > len(buf):     # 중간 패킷이 없다
                complete = False
                break
            if rel + len(chunk) > len(buf):
                buf += chunk[len(buf) - rel:]
        out[side] = (bytes(buf), complete)
    return out


def _decode(body, encoding):
    """Content-Encoding을 푼다. 풀 수 없으면 None."""
    encoding = encoding.strip().lower()
    if not encoding or encoding == "identity":
        return body
    if encoding in ("gzip", "x-gzip", "deflate"):
        for wbits in (47, -15):  # 47: gzip/zlib 자동 판별, -15: 머리말 없는 deflate
            try:
                return zlib.decompressobj(wbits).decompress(body, MAX_BODY)
            except zlib.error:
                pass
    return None


def parse_messages(stream, is_request, methods=(), spans=False):
    """이어 붙인 데이터에서 HTTP 메시지를 차례로 꺼낸다.
    각 메시지: start(첫 줄), headers(원문 줄 목록), hmap(소문자 이름→값), body(bytes 또는 None), complete.
    spans=True면 큰 본문을 메모리에 올리지 않도록 본문 대신 위치 span=(시작, 끝)만 적는다(청크 전송은 제외)."""
    messages, pos, size = [], 0, len(stream)
    while pos < size:
        while stream[pos:pos + 2] == b"\r\n":
            pos += 2
        end = stream.find(b"\r\n\r\n", pos)
        if end < 0:
            break
        lines = stream[pos:end].split(b"\r\n")
        start = lines[0].decode("utf-8", "replace")
        parts = start.split(" ", 2)
        if is_request:
            if len(parts) != 3 or not parts[2].startswith("HTTP/") or not parts[0].isalpha():
                break
        elif not start.startswith("HTTP/") or len(parts) < 2:
            break
        hmap = {}
        for line in lines[1:]:
            name, _, value = line.partition(b":")
            hmap.setdefault(name.strip().lower().decode("latin-1"), value.strip().decode("utf-8", "replace"))
        body_start = end + 4
        complete, span = True, None
        if not is_request and parts[1].startswith("1"):  # 100 Continue 등은 건너뛴다
            pos = body_start
            continue
        index = len(messages)
        no_body = (not is_request and (parts[1] in NO_BODY_STATUS or
                                       (index < len(methods) and methods[index] == "HEAD")))
        if no_body:
            raw, pos = b"", body_start
        elif "chunked" in hmap.get("transfer-encoding", "").lower():
            chunks, p = [], body_start
            while True:
                eol = stream.find(b"\r\n", p)
                if eol < 0:
                    complete = False
                    break
                try:
                    n = int(stream[p:eol].split(b";")[0].strip() or b"0", 16)
                except ValueError:
                    complete = False
                    break
                if n < 0:  # 음수 크기는 깨진 데이터다(그대로 두면 같은 자리를 끝없이 다시 읽는다)
                    complete = False
                    break
                if n == 0:
                    tail = stream.find(b"\r\n\r\n", p)
                    p = tail + 4 if tail >= 0 else size
                    break
                chunks.append(stream[eol + 2:eol + 2 + n])
                if eol + 2 + n > size:
                    complete = False
                    break
                p = eol + 2 + n + 2
            raw, pos = b"".join(chunks), (p if complete else size)
        elif "content-length" in hmap:
            try:
                n = int(hmap["content-length"])
            except ValueError:
                break
            if n < 0:  # 음수 길이는 깨진 데이터다(그대로 두면 앞으로 되돌아가 끝없이 다시 읽는다)
                break
            complete = body_start + n <= size
            if spans:
                raw, span = b"", (body_start, min(body_start + n, size))
            else:
                raw = stream[body_start:body_start + n]
            pos = body_start + n
        elif is_request:
            raw, pos = b"", body_start
        else:  # 길이 표시가 없는 응답: 연결이 끝날 때까지가 본문
            if spans:
                raw, span = b"", (body_start, size)
            else:
                raw = stream[body_start:]
            pos = size
        messages.append({"start": start, "parts": parts,
                         "headers": [line.decode("utf-8", "replace") + "\r\n" for line in lines[1:]],
                         "hmap": hmap, "span": span,
                         "body": None if span else _decode(raw, hmap.get("content-encoding", "")),
                         "raw_size": span[1] - span[0] if span else len(raw), "complete": complete})
        if not complete:
            break
    return messages


def flow_transactions(f, meta, offsets, cip, cport):
    """연결 하나의 (요청, 응답 또는 None) 쌍을 순서대로 돌려준다."""
    return pair(tcp_streams(f, meta, offsets, cip, cport))


def pair(streams, spans=False):
    """이어 붙인 양방향 데이터에서 (요청, 응답 또는 None) 쌍을 만든다."""
    requests = parse_messages(streams[True][0], True)
    responses = parse_messages(streams[False][0], False, [r["parts"][0] for r in requests], spans)
    for message in responses:
        message["complete"] = message["complete"] and streams[False][1]
    return [(req, responses[i] if i < len(responses) else None) for i, req in enumerate(requests)]


def save_body(stream, message, path):
    """응답 본문을 파일로 쓴다. 압축되지 않은 큰 본문은 조금씩 옮겨 써서 메모리를 쓰지 않는다. 못 쓰면 False."""
    encoding = message["hmap"].get("content-encoding", "").strip().lower()
    if message["span"] is None or encoding not in ("", "identity"):
        body = message["body"]
        if message["span"] is not None:
            body = _decode(stream[message["span"][0]:message["span"][1]], encoding)
        if body is None:
            return False
        path.write_bytes(body)
        return True
    start, end = message["span"]
    with path.open("wb") as out:
        for pos in range(start, end, 1 << 20):
            out.write(stream[pos:min(pos + (1 << 20), end)])
    return True


@contextlib.contextmanager
def spooled_streams(f, meta, offsets, cip, cport, folder):
    """큰 연결용: 양방향 데이터를 메모리 대신 임시 파일의 제자리(순서번호 위치)에 써서 이어 붙인다.
    tcp_streams와 같은 모양 {방향: (데이터, 빠짐없이 이어졌는지)}을 주되 데이터는 mmap이다."""
    client = ipaddress.ip_address(cip).packed
    state = {}  # 방향 -> [파일, 시작 순서번호, 지금까지 쓴 가장 뒤 위치, 채워진 구간들]
    paths, maps = [], []
    try:
        for offset in offsets:
            _, _, linktype, data = pi.read_packet(f, meta, offset)
            r = pi.dissect(linktype, data)
            if r is None or r[0] != 6:
                continue
            side = r[1] == client and r[3] == cport
            st = state.get(side)
            if st is None:
                tmp = tempfile.NamedTemporaryFile(dir=folder, suffix=".stream", delete=False)
                paths.append(Path(tmp.name))
                st = state[side] = [tmp, (r[6] + 1) & 0xFFFFFFFF if r[5] & 2 else r[6], 0, []]
            if r[8] <= r[7]:
                continue
            rel = (r[6] - st[1]) & 0xFFFFFFFF
            pos = st[2] + ((rel - st[2] + 0x80000000) % 0x100000000 - 0x80000000)  # 4GB를 넘는 연결도 이어지게
            if pos < 0:
                continue
            end = pos + r[8] - r[7]
            st[0].seek(pos)
            st[0].write(data[r[7]:r[8]])
            st[2] = max(st[2], end)
            spans = st[3]
            if spans and spans[-1][0] <= pos <= spans[-1][1]:  # 보통은 바로 뒤에 이어진다
                spans[-1][1] = max(spans[-1][1], end)
            else:
                spans.append([pos, end])
        out = {True: (b"", True), False: (b"", True)}
        for side, st in state.items():
            st[0].close()
            if not st[2]:
                continue
            reach = 0
            for start, end in sorted(st[3]):
                if start > reach:
                    break
                reach = max(reach, end)
            handle = open(st[0].name, "rb")
            view = mmap.mmap(handle.fileno(), 0, access=mmap.ACCESS_READ)
            maps += [view, handle]
            out[side] = (view, reach >= st[2])
        yield out
    finally:
        for item in maps:
            item.close()
        for st in state.values():
            st[0].close()
        for path in paths:
            path.unlink(missing_ok=True)
