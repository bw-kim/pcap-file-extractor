"""pcap에서 파일과 HTTP 요청/응답을 추출한다 (Wireshark 화면 없이 tshark로 실행).

사용 예:
    python pcap_extract.py big.pcap --time-only
    python pcap_extract.py big.pcap -i 192.168.0.10
    python pcap_extract.py big.pcap -i 192.168.0.10 -i 10.0.0.0/24 -o result
    python pcap_extract.py big.pcap -m http --http-raw
"""

import argparse
import csv
import email
import hashlib
import ipaddress
import json
import re
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime
from email import policy
from pathlib import Path

PROTOCOLS = ["http", "smb", "ftp-data", "tftp", "imf", "dicom"]
HTTP_FIELDS = [
    "frame.number", "frame.time_epoch", "ip.src", "ip.dst", "ipv6.src", "ipv6.dst",
    "tcp.srcport", "tcp.dstport", "tcp.stream",
    "http.request.method", "http.request.uri", "http.request.version", "http.request.full_uri",
    "http.request.line", "http.response.version", "http.response.code", "http.response.phrase",
    "http.response.line", "http.request_in", "http.file_data",
]
HTTP_COLUMNS = [
    "ip", "time", "client_ip", "client_port", "server_ip", "server_port", "tcp_stream",
    "method", "host", "url", "user_agent", "referer", "req_content_type", "req_body_size",
    "status", "reason", "resp_content_type", "resp_body_size", "resp_time", "resp_sha256",
    "object_file", "request_frame", "response_frame", "raw_file",
]
RESERVED = re.compile(r"^(con|prn|aux|nul|com\d|lpt\d)(\.|$)", re.IGNORECASE)


def find_tshark(user_path):
    for cand in (user_path, shutil.which("tshark"), r"C:\Program Files\Wireshark\tshark.exe"):
        if cand and Path(cand).is_file():
            return str(cand)
    sys.exit("tshark를 찾을 수 없습니다. Wireshark를 설치하거나 --tshark 로 경로를 지정하세요.")


def ip_filter(net):
    field = "ip.addr" if net.version == 4 else "ipv6.addr"
    value = net.network_address if net.num_addresses == 1 else net
    return f"{field} == {value}"


def run(cmd, must_create=None):
    result = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace")
    if result.returncode != 0:
        # 캡처 파일 끝이 잘린 경우처럼, 오류가 나도 결과가 만들어지면 계속 진행한다.
        if must_create is None or not must_create.exists():
            sys.exit(f"tshark 실행 실패:\n{result.stderr}")
        print(f"[경고] {result.stderr.strip()}")
    return result.stdout


def show_time_range(tshark, pcap):
    """파일에 저장된 패킷의 시작/종료 시각을 출력한다. capinfos는 파일을 순서대로 읽기만 해서 큰 파일도 가능."""
    capinfos = Path(tshark).with_name("capinfos" + Path(tshark).suffix)
    if not capinfos.is_file():
        print("[경고] capinfos가 없어 저장 시간을 확인하지 못했습니다.")
        return False
    result = subprocess.run([str(capinfos), "-a", "-e", "-u", str(pcap)],
                            capture_output=True, text=True, encoding="utf-8", errors="replace")
    print(result.stdout.strip())
    if result.returncode != 0:
        print(f"[경고] {result.stderr.strip()}")
    return result.returncode == 0


def filter_pcap(tshark, src, dst, display_filter):
    # IP로 거르기만 하는 단계라 TCP 재조립을 꺼서 메모리를 아낀다.
    run([tshark, "-n", "-r", str(src),
         "-o", "tcp.desegment_tcp_streams:FALSE",
         "-o", "tcp.analyze_sequence_numbers:FALSE",
         "-Y", display_filter, "-w", str(dst)], must_create=dst)


def has_packets(tshark, pcap):
    return bool(run([tshark, "-n", "-r", str(pcap), "-c", "1", "-T", "fields", "-e", "frame.number"]).strip())


def export_objects(tshark, pcap, out_dir, protocols, keylog):
    cmd = [tshark, "-n", "-q", "-r", str(pcap)]
    if keylog:
        cmd += ["-o", f"tls.keylog_file:{Path(keylog).resolve()}"]
    for proto in protocols:
        proto_dir = out_dir / proto
        proto_dir.mkdir(parents=True, exist_ok=True)
        cmd += ["--export-objects", f"{proto},{proto_dir}"]
    run(cmd, must_create=out_dir)


def safe_name(name):
    name = re.sub(r'[<>:"/\\|?*\x00-\x1f]', "_", name).strip(" .") or "attachment"
    if len(name) > 150:
        suffix = Path(name).suffix[:20]
        name = name[:150 - len(suffix)] + suffix
    return "_" + name if RESERVED.match(name) else name


def unique_path(folder, name):
    path = folder / safe_name(name)
    stem, suffix, n = path.stem, path.suffix, 1
    while path.exists():
        path = folder / f"{stem}({n}){suffix}"
        n += 1
    return path


def decode_text(raw):
    for enc in ("utf-8", "cp949"):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            pass
    return raw.decode("latin-1")


def mail_attachments(data):
    """imf로 추출된 메일(.eml)에서 첨부파일을 꺼낸다."""
    for part in email.message_from_bytes(data, policy=policy.default).walk():
        name = part.get_filename()
        body = part.get_payload(decode=True) if name else None
        if body is not None:
            yield name, body


def multipart_attachments(data):
    """HTTP 업로드(multipart/form-data) 본문에서 파일 부분만 꺼낸다."""
    if not data.startswith(b"--"):
        return
    boundary = data.split(b"\r\n", 1)[0]
    if not 4 <= len(boundary) <= 200:
        return
    for chunk in (b"\r\n" + data).split(b"\r\n" + boundary)[1:]:
        head, found, body = chunk.partition(b"\r\n\r\n")
        match = re.search(rb'filename="([^"\r\n]+)"', head)
        if found and match:
            yield decode_text(match.group(1)), body


def unpack(ip_dir):
    """메일/업로드 본문 안의 첨부파일을 attachments 폴더에 풀고 {파일: 원본}을 돌려준다."""
    origins = {}
    targets = [("imf", mail_attachments), ("http", multipart_attachments)]
    for proto, parser in targets:
        for src in sorted((ip_dir / proto).glob("*")):
            try:
                for name, body in parser(src.read_bytes()):
                    folder = ip_dir / "attachments"
                    folder.mkdir(exist_ok=True)
                    dst = unique_path(folder, name)
                    dst.write_bytes(body)
                    origins[dst] = src
            except Exception as e:  # 파일 하나가 깨져 있어도 나머지는 계속 처리
                print(f"[경고] {src.name} 해석 실패: {e}")
    return origins


def first(layers, key, i=0):
    values = layers.get(key.replace(".", "_")) or []
    return values[i] if i < len(values) else ""


def local_time(epoch):
    try:
        return datetime.fromtimestamp(float(epoch)).strftime("%Y-%m-%d %H:%M:%S.%f")
    except (ValueError, OSError):
        return ""


def header_map(lines):
    headers = {}
    for line in lines:
        name, _, value = line.partition(":")
        headers.setdefault(name.strip().lower(), value.strip())
    return headers


def body_bytes(layers):
    try:
        return bytes.fromhex(first(layers, "http.file_data").replace(":", ""))
    except ValueError:
        return b""


class HttpLog:
    """tshark가 HTTP 메시지를 한 줄씩 내보내면 요청과 응답을 짝지어 기록한다.
    응답의 http.request_in(요청 프레임 번호)으로 짝을 맞추며, 본문은 메모리에 쌓지 않고 바로 파일로 쓴다."""

    def __init__(self, label, raw_dir):
        self.label, self.raw_dir = label, raw_dir
        self.rows = {}  # 요청 프레임 번호 -> 행 (응답 없는 요청, 요청 없는 응답 포함)

    def raw_path(self, frame, method, host, uri):
        self.raw_dir.mkdir(parents=True, exist_ok=True)
        hint = re.sub(r"[?#].*", "", f"{host}{uri}")[:80]
        return unique_path(self.raw_dir, f"{int(frame):07d}_{method}_{hint}.http")

    def request(self, layers):
        frame = first(layers, "frame.number")
        lines = layers.get("http_request_line") or []
        headers = header_map(lines)
        method, uri = first(layers, "http.request.method"), first(layers, "http.request.uri")
        body = body_bytes(layers)
        row = dict.fromkeys(HTTP_COLUMNS, "")
        row.update(
            ip=self.label, time=local_time(first(layers, "frame.time_epoch")),
            client_ip=first(layers, "ip.src") or first(layers, "ipv6.src"),
            client_port=first(layers, "tcp.srcport"),
            server_ip=first(layers, "ip.dst") or first(layers, "ipv6.dst"),
            server_port=first(layers, "tcp.dstport"), tcp_stream=first(layers, "tcp.stream"),
            method=method, host=headers.get("host", ""),
            url=first(layers, "http.request.full_uri") or uri,
            user_agent=headers.get("user-agent", ""), referer=headers.get("referer", ""),
            req_content_type=headers.get("content-type", ""),
            req_body_size=len(body) if body else "", request_frame=frame,
        )
        if self.raw_dir:
            path = self.raw_path(frame, method, row["host"], uri)
            head = f"{method} {uri} {first(layers, 'http.request.version')}\r\n" + "".join(lines) + "\r\n"
            path.write_bytes(head.encode("utf-8", "replace") + body)
            row["raw_file"] = path
        self.rows[frame] = row

    def response(self, layers):
        frame = first(layers, "frame.number")
        req_frame = first(layers, "http.request_in")
        row = self.rows.get(req_frame)
        if row is None:  # 요청이 캡처에 없는 응답
            row = dict.fromkeys(HTTP_COLUMNS, "")
            row.update(ip=self.label, client_ip=first(layers, "ip.dst") or first(layers, "ipv6.dst"),
                       client_port=first(layers, "tcp.dstport"),
                       server_ip=first(layers, "ip.src") or first(layers, "ipv6.src"),
                       server_port=first(layers, "tcp.srcport"), tcp_stream=first(layers, "tcp.stream"))
            self.rows[f"r{frame}"] = row
        lines = layers.get("http_response_line") or []
        body = body_bytes(layers)
        code = first(layers, "http.response.code")
        reason = first(layers, "http.response.phrase")
        row.update(status=code, reason=reason,
                   resp_content_type=header_map(lines).get("content-type", ""),
                   resp_body_size=len(body), resp_time=local_time(first(layers, "frame.time_epoch")),
                   resp_sha256=hashlib.sha256(body).hexdigest() if body else "",
                   response_frame=frame)
        if self.raw_dir:
            head = f"{first(layers, 'http.response.version')} {code} {reason}\r\n" + "".join(lines) + "\r\n"
            data = head.encode("utf-8", "replace") + body
            if row["raw_file"]:
                with row["raw_file"].open("ab") as f:
                    f.write(b"\r\n" + b"=" * 20 + b" RESPONSE " + b"=" * 20 + b"\r\n" + data)
            else:
                path = self.raw_path(frame, "RESPONSE", "", "")
                path.write_bytes(data)
                row["raw_file"] = path


def export_http_log(tshark, pcap, label, raw_dir, keylog):
    """HTTP 요청/응답 목록을 만든다. raw_dir가 있으면 거래마다 헤더+본문 원문을 저장한다."""
    cmd = [tshark, "-n", "-r", str(pcap), "-Y", "http.request || http.response", "-T", "ek"]
    if keylog:
        cmd += ["-o", f"tls.keylog_file:{Path(keylog).resolve()}"]
    for field in HTTP_FIELDS:
        cmd += ["-e", field]
    log = HttpLog(label, raw_dir)
    with tempfile.TemporaryFile() as err:  # stderr를 파이프로 받으면 버퍼가 차서 멈출 수 있다
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=err,
                                text=True, encoding="utf-8", errors="replace")
        for line in proc.stdout:
            if not line.startswith('{"timestamp"'):
                continue  # ek 형식의 색인 줄
            layers = json.loads(line).get("layers", {})
            try:
                if layers.get("http_request_method"):
                    log.request(layers)
                if layers.get("http_response_code"):
                    log.response(layers)
            except OSError as e:
                print(f"[경고] 프레임 {first(layers, 'frame.number')} 저장 실패: {e}")
        if proc.wait() != 0:
            err.seek(0)
            print(f"[경고] {err.read().decode('utf-8', 'replace').strip()}")
    return list(log.rows.values())


def http_transactions(tshark, pcap, keylog=None, bodies=True):
    """HTTP 요청·응답 쌍을 dict로 하나씩 내준다(뷰어용). 본문은 청크·압축을 푼 bytes.
    응답이 도착한 순서로 나오고, 응답이 없는 요청은 맨 끝에 나온다.
    bodies=False면 본문을 조립하지 않고 헤더만 본다(수백 MB짜리 연결에서 메모리를 아낀다)."""
    cmd = [tshark, "-n", "-r", str(pcap), "-Y", "http.request || http.response", "-T", "ek"]
    if keylog:
        cmd += ["-o", f"tls.keylog_file:{Path(keylog).resolve()}"]
    if not bodies:
        cmd += ["-o", "http.desegment_body:FALSE"]
    for field in HTTP_FIELDS:
        if bodies or field != "http.file_data":
            cmd += ["-e", field]
    pending = {}
    with tempfile.TemporaryFile() as err:
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=err,
                                text=True, encoding="utf-8", errors="replace")
        try:
            for line in proc.stdout:
                if not line.startswith('{"timestamp"'):
                    continue
                layers = json.loads(line).get("layers", {})
                frame = int(first(layers, "frame.number") or 0)
                ts = float(first(layers, "frame.time_epoch") or 0)
                if layers.get("http_request_method"):
                    lines = layers.get("http_request_line") or []
                    uri = first(layers, "http.request.uri")
                    pending[str(frame)] = {
                        "frame": frame, "time": ts, "stream": first(layers, "tcp.stream"),
                        "client_ip": first(layers, "ip.src") or first(layers, "ipv6.src"),
                        "client_port": first(layers, "tcp.srcport"),
                        "server_ip": first(layers, "ip.dst") or first(layers, "ipv6.dst"),
                        "server_port": first(layers, "tcp.dstport"),
                        "method": first(layers, "http.request.method"), "uri": uri,
                        "url": first(layers, "http.request.full_uri") or uri,
                        "version": first(layers, "http.request.version"),
                        "host": header_map(lines).get("host", "").lower(),
                        "req_headers": lines, "req_body": body_bytes(layers),
                    }
                if layers.get("http_response_code"):
                    tx = pending.pop(first(layers, "http.request_in"), None)
                    if tx is None:  # 요청이 캡처에 없는 응답
                        tx = {"frame": frame, "time": ts, "stream": first(layers, "tcp.stream"),
                              "client_ip": first(layers, "ip.dst") or first(layers, "ipv6.dst"),
                              "client_port": first(layers, "tcp.dstport"),
                              "server_ip": first(layers, "ip.src") or first(layers, "ipv6.src"),
                              "server_port": first(layers, "tcp.srcport"),
                              "method": "", "uri": "", "url": "", "version": "", "host": "",
                              "req_headers": [], "req_body": b""}
                    tx.update(status=first(layers, "http.response.code"),
                              reason=first(layers, "http.response.phrase"),
                              resp_version=first(layers, "http.response.version"),
                              resp_headers=layers.get("http_response_line") or [],
                              resp_body=body_bytes(layers), resp_time=ts, resp_frame=frame)
                    yield tx
            yield from pending.values()
        finally:
            proc.kill()
            proc.wait()


def file_sha256(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def main():
    if sys.version_info < (3, 11):  # hashlib.file_digest 등 3.11 기능을 쓴다
        sys.exit("파이썬 3.11 이상이 필요합니다(지금 %s). https://www.python.org/downloads/ 에서 받아 설치하세요."
                 % sys.version.split()[0])
    ap = argparse.ArgumentParser(description="pcap에서 파일과 HTTP 요청/응답을 추출")
    ap.add_argument("pcap", type=Path)
    ap.add_argument("-i", "--ip", action="append",
                    help="대상 IP 또는 대역(CIDR). 여러 번 지정 가능. 생략하면 파일 전체")
    ap.add_argument("-m", "--mode", choices=["all", "files", "http"], default="all",
                    help="files: 파일 추출, http: HTTP 요청/응답 목록, all: 둘 다 (기본: %(default)s)")
    ap.add_argument("--http-raw", action="store_true",
                    help="HTTP 거래마다 요청·응답 헤더와 본문 원문을 .http 파일로 저장")
    ap.add_argument("--time-only", action="store_true", help="저장 시간 범위만 확인하고 종료")
    ap.add_argument("-o", "--out", type=Path, help="결과 폴더 (기본: <pcap이름>_files)")
    ap.add_argument("-p", "--protocols", default=",".join(PROTOCOLS),
                    help="파일을 추출할 프로토콜, 쉼표 구분 (기본: %(default)s)")
    ap.add_argument("--keylog", help="HTTPS 복호화용 TLS key log 파일")
    ap.add_argument("--tshark", help="tshark 실행 파일 경로")
    ap.add_argument("--keep-pcap", action="store_true", help="IP로 거른 pcap을 지우지 않고 남김")
    args = ap.parse_args()

    if not args.pcap.is_file():
        sys.exit(f"파일이 없습니다: {args.pcap}")
    if args.time_only:
        sys.exit(0 if show_time_range(find_tshark(args.tshark), args.pcap) else 1)
    try:
        nets = list(dict.fromkeys(ipaddress.ip_network(v, strict=False) for v in args.ip or []))
    except ValueError as e:
        sys.exit(f"IP 형식 오류: {e}")
    protocols = [p.strip() for p in args.protocols.split(",") if p.strip()]
    unknown = set(protocols) - set(PROTOCOLS)
    if unknown:
        sys.exit(f"지원하지 않는 프로토콜: {', '.join(unknown)}")
    do_files = args.mode in ("all", "files")
    do_http = args.mode in ("all", "http")
    if args.http_raw and not do_http:
        ap.error("--http-raw 는 -m http 또는 -m all 과 함께 쓰세요")

    tshark = find_tshark(args.tshark)
    out = (args.out or Path(f"{args.pcap.stem}_files")).resolve()
    if out.exists() and any(out.iterdir()):
        sys.exit(f"결과 폴더가 비어 있지 않습니다. 다른 폴더를 지정하세요: {out}")
    out.mkdir(parents=True, exist_ok=True)

    show_time_range(tshark, args.pcap)
    merged = None
    if nets:
        print("[1/3] 대상 IP 패킷만 걸러내는 중... (큰 파일은 시간이 걸립니다)")
        merged = out / "_filtered.pcapng"
        filter_pcap(tshark, args.pcap, merged, " || ".join(ip_filter(n) for n in nets))
        if not has_packets(tshark, merged):
            merged.unlink()
            sys.exit("지정한 IP와 통신한 패킷이 없습니다.")
        targets = nets
    else:
        print("[1/3] IP 지정이 없어 파일 전체를 처리합니다. (큰 파일은 메모리를 많이 씁니다)")
        targets = [None]

    file_rows, http_rows = [], []
    for net in targets:
        if net is None:
            label, folder_name, ip_pcap = "all", "all", args.pcap
        else:
            label = str(net.network_address) if net.num_addresses == 1 else str(net)
            folder_name = label.replace(":", "-").replace("/", "_")
            ip_pcap = merged
            if len(nets) > 1:
                ip_pcap = out / f"_{folder_name}.pcapng"
                filter_pcap(tshark, merged, ip_pcap, ip_filter(net))
        ip_dir = out / folder_name
        ip_dir.mkdir(exist_ok=True)

        by_hash = {}  # 추출 파일과 HTTP 응답 본문을 sha256으로 잇는다
        if do_files:
            print(f"[2/3] {label}: 파일 추출 중...")
            export_objects(tshark, ip_pcap, ip_dir, protocols, args.keylog)
            print(f"      {label}: 메일/업로드 첨부파일 풀기...")
            origins = unpack(ip_dir)
            files = sorted(p for p in ip_dir.rglob("*") if p.is_file())
            for path in files:
                try:
                    digest, size = file_sha256(path), path.stat().st_size
                    by_hash.setdefault(digest, []).append(str(path.relative_to(out)))
                except OSError as e:  # 백신이 격리한 경우 등
                    digest, size = f"읽기 실패: {e.strerror}", ""
                origin = origins.get(path)
                file_rows.append([label, path.relative_to(out), size, digest,
                                  origin.relative_to(out) if origin else ""])
            print(f"      {label}: 파일 {len(files)}개")

        if do_http:
            print(f"[3/3] {label}: HTTP 요청/응답 정리 중...")
            raw_dir = ip_dir / "http_raw" if args.http_raw else None
            rows = export_http_log(tshark, ip_pcap, label, raw_dir, args.keylog)
            for row in rows:
                row["object_file"] = "; ".join(by_hash.get(row["resp_sha256"], []))
                if row["raw_file"]:
                    row["raw_file"] = row["raw_file"].relative_to(out)
            http_rows += rows
            print(f"      {label}: HTTP 거래 {len(rows)}건")

        for sub in [*ip_dir.iterdir(), ip_dir]:  # 결과 없는 폴더 정리
            if sub.is_dir() and not any(sub.iterdir()):
                sub.rmdir()
        if ip_pcap not in (merged, args.pcap) and not args.keep_pcap:
            ip_pcap.unlink()

    if merged and not args.keep_pcap:
        merged.unlink()
    summary = []
    if do_files:
        with (out / "files.csv").open("w", newline="", encoding="utf-8-sig") as f:
            writer = csv.writer(f)
            writer.writerow(["ip", "file", "size", "sha256", "extracted_from"])
            writer.writerows(file_rows)
        summary.append(f"파일 {len(file_rows)}개(files.csv)")
    if do_http:
        with (out / "http.csv").open("w", newline="", encoding="utf-8-sig") as f:
            writer = csv.DictWriter(f, fieldnames=HTTP_COLUMNS)
            writer.writeheader()
            writer.writerows(http_rows)
        summary.append(f"HTTP 거래 {len(http_rows)}건(http.csv)")
    print(f"완료: {', '.join(summary)} → {out}")


if __name__ == "__main__":
    main()
