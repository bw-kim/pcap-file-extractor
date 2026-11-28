"""pcap에서 지정한 IP가 통신한 파일만 추출한다 (Wireshark의 '객체 내보내기'를 tshark로 실행).

사용 예:
    python pcap_extract.py big.pcap --time-only
    python pcap_extract.py big.pcap -i 192.168.0.10
    python pcap_extract.py big.pcap -i 192.168.0.10 -i 10.0.0.0/24 -o result
"""

import argparse
import csv
import email
import hashlib
import ipaddress
import re
import shutil
import subprocess
import sys
from email import policy
from pathlib import Path

PROTOCOLS = ["http", "smb", "ftp-data", "tftp", "imf", "dicom"]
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


def main():
    ap = argparse.ArgumentParser(description="pcap에서 지정 IP가 주고받은 파일만 추출")
    ap.add_argument("pcap", type=Path)
    ap.add_argument("-i", "--ip", action="append",
                    help="대상 IP 또는 대역(CIDR). 여러 번 지정 가능")
    ap.add_argument("--time-only", action="store_true", help="저장 시간 범위만 확인하고 종료")
    ap.add_argument("-o", "--out", type=Path, help="결과 폴더 (기본: <pcap이름>_files)")
    ap.add_argument("-p", "--protocols", default=",".join(PROTOCOLS),
                    help="추출할 프로토콜, 쉼표 구분 (기본: %(default)s)")
    ap.add_argument("--keylog", help="HTTPS 복호화용 TLS key log 파일")
    ap.add_argument("--tshark", help="tshark 실행 파일 경로")
    ap.add_argument("--keep-pcap", action="store_true", help="IP로 거른 pcap을 지우지 않고 남김")
    args = ap.parse_args()

    if not args.pcap.is_file():
        sys.exit(f"파일이 없습니다: {args.pcap}")
    if args.time_only:
        sys.exit(0 if show_time_range(find_tshark(args.tshark), args.pcap) else 1)
    if not args.ip:
        ap.error("-i/--ip 를 지정하세요 (시간만 볼 때는 --time-only)")
    try:
        nets = list(dict.fromkeys(ipaddress.ip_network(v, strict=False) for v in args.ip))
    except ValueError as e:
        sys.exit(f"IP 형식 오류: {e}")
    protocols = [p.strip() for p in args.protocols.split(",") if p.strip()]
    if unknown := set(protocols) - set(PROTOCOLS):
        sys.exit(f"지원하지 않는 프로토콜: {', '.join(unknown)}")

    tshark = find_tshark(args.tshark)
    out = (args.out or Path(f"{args.pcap.stem}_files")).resolve()
    if out.exists() and any(out.iterdir()):
        sys.exit(f"결과 폴더가 비어 있지 않습니다. 다른 폴더를 지정하세요: {out}")
    out.mkdir(parents=True, exist_ok=True)

    show_time_range(tshark, args.pcap)
    print("[1/3] 대상 IP 패킷만 걸러내는 중... (큰 파일은 시간이 걸립니다)")
    merged = out / "_filtered.pcapng"
    filter_pcap(tshark, args.pcap, merged, " || ".join(ip_filter(n) for n in nets))
    if not has_packets(tshark, merged):
        merged.unlink()
        sys.exit("지정한 IP와 통신한 패킷이 없습니다.")

    rows = []
    for net in nets:
        label = str(net.network_address) if net.num_addresses == 1 else str(net)
        folder_name = label.replace(":", "-").replace("/", "_")
        ip_dir = out / folder_name
        ip_pcap = merged
        if len(nets) > 1:
            ip_pcap = out / f"_{folder_name}.pcapng"
            filter_pcap(tshark, merged, ip_pcap, ip_filter(net))

        print(f"[2/3] {label}: 파일 추출 중...")
        export_objects(tshark, ip_pcap, ip_dir, protocols, args.keylog)
        print(f"[3/3] {label}: 메일/업로드 첨부파일 풀기...")
        origins = unpack(ip_dir)

        files = sorted(p for p in ip_dir.rglob("*") if p.is_file())
        for path in files:
            try:
                with path.open("rb") as f:
                    digest = hashlib.file_digest(f, "sha256").hexdigest()
                size = path.stat().st_size
            except OSError as e:  # 백신이 격리한 경우 등
                digest, size = f"읽기 실패: {e.strerror}", ""
            origin = origins.get(path)
            rows.append([label, path.relative_to(out), size, digest,
                         origin.relative_to(out) if origin else ""])
        print(f"      {label}: {len(files)}개")

        for sub in ip_dir.iterdir():  # 결과 없는 프로토콜 폴더 정리
            if sub.is_dir() and not any(sub.iterdir()):
                sub.rmdir()
        if ip_pcap != merged and not args.keep_pcap:
            ip_pcap.unlink()

    if not args.keep_pcap:
        merged.unlink()
    with (out / "files.csv").open("w", newline="", encoding="utf-8-sig") as f:
        writer = csv.writer(f)
        writer.writerow(["ip", "file", "size", "sha256", "extracted_from"])
        writer.writerows(rows)
    print(f"완료: 총 {len(rows)}개 파일 → {out}")


if __name__ == "__main__":
    main()
