"""대용량 pcap을 2단계로 보는 로컬 뷰어 (침해사고 분석용).

1단계: 파일을 한 번 훑어 연결 목록과 HTTP 요청 목록을 만든다(색인은 pcap 옆에 저장해 다음부터 바로 연다).
2단계: 목록에서 고른 연결의 패킷만 꺼내 요청·응답 헤더와 본문을 보여준다.
요청·응답 JSON의 키를 목록의 열로 추가해 값으로 거르고, 그 결과를 CSV(분할 저장 가능)로 내보낸다.
전송된 파일을 목록으로 보고 골라서 추출한다.

사용 예:
    python pcap_viewer.py big.pcap
    python pcap_viewer.py big.pcap --port 9000 --keylog sslkeys.log
"""

import sys

# 옛 파이썬은 아래 모듈을 읽다가 알아보기 힘든 문법 오류로 멈추므로, 먼저 버전을 보고 이유를 알린다.
if sys.version_info < (3, 11):
    sys.exit("파이썬 3.11 이상이 필요합니다(지금 %s). https://www.python.org/downloads/ 에서 받아 설치하세요."
             % sys.version.split()[0])

import argparse
import array
import bisect
import csv
import functools
import importlib.util
import ipaddress
import json
import mimetypes
import os
import re
import shutil
import socket
import sqlite3
import subprocess
import tempfile
import threading
import time
import webbrowser
from collections import deque
from concurrent.futures import ProcessPoolExecutor
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, parse_qsl, quote, unquote, urlsplit

import pcap_extract as px
import pcap_http as ph
import pcap_index as pi
import pcap_query as pq

HERE = Path(__file__).resolve().parent
PROFILES = Path.home() / ".pcap-viewer" / "profiles.json"
RECENT_MAX = 10          # 빈 화면에 보여줄 최근에 연 pcap 수
DEFAULT_PORT = 8765      # 쓰고 있으면 다음 번호를 차례로 시도한다(뷰어를 여러 개 띄울 수 있게)
DETAIL_MAX = 300 << 20   # 상세 보기에서 한 연결을 해석할 최대 크기
BIG_FLOW = 20 << 20      # 이보다 큰 연결: 상세 보기는 헤더만, 본문 키 분석은 제외, 파일 추출은 디스크를 거쳐서
BIG_HEAD_PACKETS = 3000  # 큰 연결의 상세 보기에서 읽을 앞쪽 패킷 수
JSON_MAX = 2 << 20       # 이보다 큰 본문은 키 분석에서 뺀다
PREVIEW_PACKETS = 5000   # 원시 데이터 미리보기에 읽을 패킷 수
PREVIEW_BYTES = 100_000
BODY_TEXT_MAX = 200_000  # 화면에 보낼 본문 글자 수
PARALLEL_MIN = 3000      # 읽을 연결이 이보다 많으면 본문 읽기를 여러 프로세스로 나눈다
BATCH_FLOWS = 400        # 본문 읽기에서 한 번에 묶어 읽는 연결 수
BATCH_BYTES = 16 << 20   # 묶음 하나의 최대 크기(연결 크기의 합)
DB_MMAP = 0x7FFF0000     # 색인을 메모리에 비추는 최대 크기(SQLite 한도, 약 2GB). 실제 메모리는 읽은 만큼만 쓴다
DB_CACHE_KB = 65536      # 그보다 큰 색인을 위한 연결별 캐시(64MB)
BIG_SMALL_BODY = 1 << 20  # 큰 연결에서도 이 크기 이하의 응답 본문은 읽는다
STREAM_BODY = 64 << 10   # 스트림 보기에서 본문을 보여줄 기본 최대 크기
STREAM_BODY_MAX = 4 << 20
STREAM_TOTAL = 4 << 20   # 스트림 보기 한 번에 보낼 전체 글자 수
KEYWORD_MAX = 50_000     # 본문 검색에서 모을 최대 패킷 수(너무 흔한 글자 방지)
KEY_SAMPLE = 3000        # 어떤 키가 있는지 알아볼 때 살펴볼 요청 수
EXPORT_COLUMNS = ["time", "client_ip", "client_port", "server_ip", "server_port", "method", "host", "url",
                  "status", "resp_type", "resp_len"]
FLOW_SORT = {"first", "last", "pkts", "bytes", "cip", "cport", "sip", "sport", "app", "http", "c2s", "s2c", "info"}
HOST_SORT = {"ip", "flows", "pkts", "bytes", "peers", "ports", "http", "first", "last"}
HTTP_SORT = {"ts", "method", "host", "uri", "status", "resp_type", "req_len", "resp_len", "fname",
             "cip", "cport", "sip", "sport"}
# 열 필터(엑셀식)에서 고를 수 있는 열 -> SQL
FLOW_COLS = {k: "f." + k for k in ("cip", "cport", "sip", "sport", "app", "pkts", "bytes", "c2s", "s2c", "http", "info")}
HTTP_COLS = {"cip": "f.cip", "cport": "f.cport", "sip": "f.sip", "sport": "f.sport", "method": "h.method",
             "host": "h.host", "uri": "h.uri", "status": "h.status", "resp_type": "h.resp_type",
             "req_len": "h.req_len", "resp_len": "h.resp_len", "fname": "h.fname"}
VALUES_MAX = 500         # 열 필터에 보여줄 값 종류 수
# 파일 탭에서 '웹페이지·API·글자 응답 제외'를 켰을 때 빼는 형식(text/plain·빈 형식도 뺀다, 파일 이름이 있으면 남김)
WEB_TYPES = ("json", "html", "javascript", "css", "xml")
LONE_SURROGATE = re.compile("[\ud800-\udfff]")  # JSON 본문에 \\ud800처럼 짝 없이 적힌 대리 문자(저장소에 넣을 수 없다)


@functools.lru_cache(maxsize=64)
def _network(value):
    return ipaddress.ip_network(value, strict=False)


@functools.lru_cache(maxsize=64)
def _regex(pattern):
    return re.compile(pattern, re.I)


def regexp(pattern, value):
    return value is not None and _regex(pattern).search(str(value)) is not None


def in_net(ip, net):
    try:
        return ipaddress.ip_address(ip) in _network(net)
    except ValueError:
        return False


def needles_for(text):
    """찾을 글자가 패킷 안에서 나타날 수 있는 모양들(소문자 bytes).
    한글은 UTF-8, CP949, JSON의 \\uXXXX, URL 인코딩 네 가지로 찾는다."""
    low = text.lower()
    out = {low.encode("utf-8")}
    try:
        out.add(low.encode("cp949"))
    except UnicodeEncodeError:
        pass
    if not text.isascii():
        out.add(json.dumps(text)[1:-1].lower().encode("ascii"))
        out.add(quote(text).lower().encode("ascii"))
    return sorted(out)


class JobCancelled(Exception):
    """사용자가 작업을 중지했다."""


# ---------------------------------------------------------------- 본문 JSON 다루기

def body_json(message):
    """요청이나 응답의 본문이 JSON(또는 폼)이면 JSON 글자로 돌려준다. 아니면 None."""
    body = message["body"] if message else None
    if not body or len(body) > JSON_MAX:
        return None
    obj = None
    if body.lstrip()[:1] in (b"{", b"["):
        try:
            obj = json.loads(body.decode("utf-8-sig", "replace"))
        except ValueError:
            return None
    elif "x-www-form-urlencoded" in message["hmap"].get("content-type", "").lower():
        obj = dict(parse_qsl(px.decode_text(body), keep_blank_values=True))
    if not isinstance(obj, (dict, list)) or not obj:
        return None
    return LONE_SURROGATE.sub("\ufffd", json.dumps(obj, ensure_ascii=False))


def analyze_batch(pcap, meta, batch):
    """연결 묶음의 요청·응답 JSON 본문을 뽑는다(다른 프로세스에서도 돌린다).
    batch: [(cip, cport, 패킷 위치 bytes, [(요청 번호, method, uri)])] → [(요청 번호, 요청 JSON, 응답 JSON)]"""
    flows = []
    for cip, cport, offs, _ in batch:
        offsets = array.array("Q")
        offsets.frombytes(bytes(offs))
        flows.append((cip, cport, offsets))
    records = []
    for (_, _, _, rows), pairs in zip(batch, ph.read_flows(pcap, meta, flows)):
        try:
            mapped = Viewer.map_pairs(rows, pairs) if pairs else {}
        except Exception:
            mapped = {}
        for hid, _, _ in rows:
            req, resp = mapped.get(hid, (None, None))
            try:
                records.append((hid, body_json(req), body_json(resp)))
            except Exception:  # 본문 하나가 이상해도 '읽음'으로 남겨 다시 시도하지 않게 한다
                records.append((hid, None, None))
    return records


def flatten(obj, prefix, out):
    """중첩 객체를 {'resp.a.b': 값}으로 편다. 배열은 JSON 글자로 한 칸에 넣는다."""
    if isinstance(obj, dict):
        for key, value in obj.items():
            flatten(value, f"{prefix}.{key}", out)
    elif isinstance(obj, list):
        out[prefix] = json.dumps(obj, ensure_ascii=False)
    else:
        out[prefix] = "" if obj is None else obj
    return out


def array_paths(obj, prefix=""):
    """행으로 풀 수 있는 배열(객체가 든 배열)의 경로들. 맨 바깥이 배열이면 ''."""
    if isinstance(obj, list):
        if not prefix and any(isinstance(v, dict) for v in obj):
            yield ""
    elif isinstance(obj, dict):
        for key, value in obj.items():
            path = f"{prefix}.{key}" if prefix else str(key)
            if isinstance(value, list) and any(isinstance(v, dict) for v in value):
                yield path
            else:
                yield from array_paths(value, path)


def body_rows(obj, side, path):
    """본문 하나를 펼친 행들로. path가 None이 아니면 그 경로의 배열을 원소마다 한 행으로 푼다."""
    if path == "" and isinstance(obj, list):
        return [flatten(item, side, {}) for item in obj]
    if path and isinstance(obj, dict):
        parent, keys = obj, path.split(".")
        for key in keys[:-1]:
            parent = parent.get(key) if isinstance(parent, dict) else None
        items = parent.get(keys[-1]) if isinstance(parent, dict) else None
        if isinstance(items, list) and items:
            rows = []
            for item in items:
                parent[keys[-1]] = item
                rows.append(flatten(obj, side, {}))
            parent[keys[-1]] = items
            return rows
    return [flatten(obj, side, {})]


def csv_cell(value):
    """엑셀이 수식으로 실행하지 않도록, 수식처럼 시작하는 글자 앞에 작은따옴표를 붙인다."""
    if isinstance(value, str) and value[:1] in ("=", "@", "+", "-", "\t", "\r"):
        try:
            float(value)
        except ValueError:
            return "'" + value
    return "" if value is None else value


MIME = mimetypes.MimeTypes()  # 윈도우 레지스트리를 읽지 않는 기본 표: PC마다 확장자가 달라지지 않게
RE_DISPOSITION = re.compile(r"""filename\*?\s*=\s*(?:UTF-8'')?["']?([^"';]+)""", re.I)


def body_name(flow_id, n, side, tx):
    """상세 화면에서 본문을 저장할 이름. 응답은 받은 파일 이름(Content-Disposition) → 주소의 마지막 조각 순으로 쓰고,
    확장자가 없으면 형식(Content-Type)에 맞는 확장자를 붙인다. 앞에 연결 번호를 붙여 어디서 온 것인지 알게 한다."""
    headers = tx.get("resp_headers", []) if side == "resp" else tx.get("req_headers", [])

    def header(name):
        return next((h.split(":", 1)[1].strip() for h in headers if h.lower().startswith(name + ":")), "")

    name = ""
    if side == "resp":
        m = RE_DISPOSITION.search(header("content-disposition"))
        name = unquote(m.group(1)).strip() if m else ""
        name = name or unquote(tx.get("uri", "").split("?", 1)[0].rsplit("/", 1)[-1]).strip()
    name = name or ("response" if side == "resp" else "request")
    if not Path(name).suffix:
        ctype = header("content-type").split(";", 1)[0].strip().lower()
        ext = MIME.guess_extension(ctype) if ctype else None
        if not ext:  # 표에 없는 형식: 글자로 된 것은 열어 보기 쉽게
            ext = (".json" if ctype.endswith("+json") else ".xml" if ctype.endswith("+xml") else
                   ".txt" if ctype.startswith("text/") or ctype == "application/x-www-form-urlencoded" else ".bin")
        name += ext
    return px.safe_name(f"flow{flow_id}_{n}_{name}")


def load_profiles():
    try:
        profiles = json.loads(PROFILES.read_text(encoding="utf-8"))
        return profiles if isinstance(profiles, dict) else {}
    except (OSError, ValueError):
        return {}


def save_profiles(profiles):
    PROFILES.parent.mkdir(parents=True, exist_ok=True)
    PROFILES.write_text(json.dumps(profiles, ensure_ascii=False, indent=1), encoding="utf-8")


def remember_recent(pcap):
    """연 pcap을 최근 목록 맨 앞에 둔다. 빈 화면에서 다시 고를 수 있게 한다."""
    try:
        profiles = load_profiles()
        recent = [p for p in profiles.get("recent", []) if p != str(pcap)]
        profiles["recent"] = [str(pcap)] + recent[:RECENT_MAX - 1]
        save_profiles(profiles)
    except OSError:  # 기억하지 못해도 여는 데는 지장이 없다
        pass


def recent_files():
    return [p for p in load_profiles().get("recent", []) if isinstance(p, str) and os.path.isfile(p)]


def check_pcap(text):
    """열 pcap 경로를 확인해 돌려준다. 탐색기의 '경로로 복사'가 붙이는 따옴표는 뗀다."""
    text = str(text or "").strip().strip('"').strip("'").strip()
    if not text:
        raise ValueError("파일 경로를 넣으세요.")
    path = Path(os.path.expandvars(text)).expanduser()
    if not path.is_file():
        raise ValueError(f"파일이 없습니다: {path}")
    path = path.resolve()
    try:
        with path.open("rb") as f:
            pi.read_header(f)  # pcap·pcapng가 아니면 여기서 알린다
    except OSError as e:
        raise ValueError(f"파일을 열 수 없습니다: {e.strerror or e}")
    return path


# 파일 열기 창. tkinter는 한 스레드에서만 써야 해서, 서버 안이 아니라 따로 띄운 파이썬이 창을 그린다.
PICK_SCRIPT = """
import json, sys, tkinter
from tkinter import filedialog
root = tkinter.Tk()
root.withdraw()
root.attributes("-topmost", True)  # 브라우저 창 뒤에 숨지 않게
path = filedialog.askopenfilename(parent=root, title="pcap 열기", initialdir=sys.argv[1] or None,
                                  filetypes=[("캡처 파일", "*.pcap *.pcapng *.cap"), ("모든 파일", "*.*")])
print(json.dumps(path if isinstance(path, str) else ""))
"""
PICK_LOCK = threading.Lock()


@functools.lru_cache(maxsize=None)
def picker_available():
    """이 파이썬에 tkinter가 있는지. python.org 설치판에는 있고, 임베디드(포터블) 판에는 없다."""
    return bool(importlib.util.find_spec("tkinter") and importlib.util.find_spec("_tkinter"))


def pick_file(initial):
    """파일 열기 창을 띄워 고른 경로를 돌려준다. 취소하면 ""."""
    if not picker_available():
        raise ValueError("이 파이썬에는 파일 열기 창(tkinter)이 없습니다. 경로를 칸에 붙여 넣어 여세요.")
    if not PICK_LOCK.acquire(blocking=False):
        raise ValueError("파일 열기 창이 이미 떠 있습니다. 작업 표시줄에서 찾아 보세요.")
    try:
        done = subprocess.run([sys.executable, "-c", PICK_SCRIPT, initial or ""], capture_output=True,
                              encoding="utf-8", errors="replace",
                              creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    finally:
        PICK_LOCK.release()
    lines = done.stdout.strip().splitlines()
    if done.returncode or not lines:
        reason = (done.stderr.strip().splitlines() or ["알 수 없는 이유"])[-1]
        raise ValueError(f"파일 열기 창을 띄우지 못했습니다: {reason}")
    return json.loads(lines[-1])


def tz_label(ts):
    """이 PC의 시간대를 'UTC+09:00' 모양으로. 화면과 CSV의 시각은 모두 이 시간대다."""
    try:
        offset = datetime.fromtimestamp(ts or 0).astimezone().utcoffset()
    except (OSError, OverflowError, ValueError):  # 1970년 근처나 터무니없는 시각은 윈도우가 바꾸지 못한다
        offset = datetime.now().astimezone().utcoffset()
    minutes = int(offset.total_seconds() // 60)
    return f"UTC{'+' if minutes >= 0 else '-'}{abs(minutes) // 60:02d}:{abs(minutes) % 60:02d}"


def time_range(q, ctx):
    """기간 조건(tfrom, tto: 유닉스 초). 연결은 그 기간에 걸친 것, HTTP 요청은 요청 시각이 그 안인 것."""
    conds, params = [], []
    start, end = ("f.last", "f.first") if ctx == "flows" else ("h.ts", "h.ts")
    for key, col, op in (("tfrom", start, ">="), ("tto", end, "<=")):
        if q.get(key) not in (None, ""):
            conds.append(f"{col} {op} ?")
            params.append(float(q[key]))
    return " AND ".join(conds), params


def local_time(ts):
    if not ts:
        return ""
    try:
        return datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S.%f")
    except (OSError, OverflowError, ValueError):  # 시각이 깨진 패킷: 숫자 그대로 적는다
        return str(ts)


class CsvParts:
    """CSV를 쓰다가 행 수나 용량 한도를 넘으면 다음 파일로 넘어간다. 파일마다 제목 줄을 넣는다."""

    def __init__(self, folder, stem, header, max_rows=0, max_bytes=0):
        self.folder, self.stem, self.header = folder, stem, header
        self.max_rows, self.max_bytes = max_rows, max_bytes
        self.files, self.file, self.size = [], None, 0
        self.writer = csv.writer(self)

    def write(self, text):  # csv.writer가 부른다
        data = text.encode("utf-8")
        self.size += len(data)
        self.file.write(data)

    def _open(self):
        split = self.max_rows or self.max_bytes
        name = f"{self.stem}_{len(self.files) + 1:03d}.csv" if split else f"{self.stem}.csv"
        self.file = (self.folder / name).open("wb")
        self.file.write(b"\xef\xbb\xbf")  # 엑셀이 한글을 알아보게
        self.size = 3
        self.files.append({"name": name, "rows": 0, "size": 0})
        self.writer.writerow(self.header)

    def add(self, row):
        current = self.files[-1] if self.file else None
        if current is None or (self.max_rows and current["rows"] >= self.max_rows) \
                or (self.max_bytes and current["rows"] and self.size >= self.max_bytes):
            self.close()
            self._open()
            current = self.files[-1]
        self.writer.writerow([csv_cell(v) for v in row])
        current["rows"] += 1

    def close(self):
        if self.file:
            self.file.close()
            self.files[-1]["size"] = self.size
            self.file = None


# ---------------------------------------------------------------- 뷰어 본체

class Viewer:
    def __init__(self, pcap, db, tshark, keylog):
        self.pcap, self.db, self.tshark, self.keylog = pcap, db, tshark, keylog
        self.body_db = Path(str(db) + ".body")  # 읽어 둔 요청·응답 JSON 본문
        self.status = {"state": "indexing", "read": 0, "size": pcap.stat().st_size, "packets": 0, "error": ""}
        self.meta = None
        self.lock = threading.Lock()   # tshark는 한 번에 하나만 돌린다
        self.cache = (None, None)      # (연결 번호, 그 연결의 HTTP 거래 목록)
        self.search_lock = threading.Lock()
        self.searches = {}             # 찾은 글자 -> 본문 검색 결과
        self.job_lock = threading.Lock()
        self.job = None                # 진행 중이거나 방금 끝난 작업(본문 읽기, CSV 저장, 파일 추출)
        self.folders = set()           # 이 뷰어가 결과를 저장한 폴더(폴더 열기 허용 대상)
        self.counts = None             # (연결 수, HTTP 줄 수, 요청 수): 색인은 바뀌지 않으므로 한 번만 센다
        self.body_count = 0            # 본문을 읽어 둔 요청 수
        self.rev = 0                   # 본문 저장소가 바뀔 때마다 오른다(조회 결과 캐시를 버리는 기준)
        self.host_cache = {}           # 조건 → IP별 통계 결과
        self.totals = {}               # 조건 → 건수. 같은 조건으로 다음 쪽을 볼 때 다시 세지 않는다
        self.workers = max(1, min(6, (os.cpu_count() or 2) // 2))
        self.eager_bodies = True       # 색인할 때 본문도 같이 읽는다(러스트 색인기만)
        self.closed = False            # 화면에서 다른 pcap을 열어 이 뷰어는 더 쓰지 않는다
        self.tmp = Path(tempfile.mkdtemp(prefix="pcapviewer_"))

    def close(self):
        """다른 pcap을 열 때 부른다. 색인 중이면 멈추고(만들던 색인은 지운다), 진행 중인 작업도 멈춘다."""
        self.closed = True
        self.cancel_job()

    def check_open(self, *args):
        """색인·본문 읽기의 진행 알림 자리에 넣는다. 뷰어가 닫혔으면 멈추게 한다."""
        if self.closed:
            raise JobCancelled()

    def index(self, force):
        try:
            built = {}
            if force or not pi.is_current(self.db, self.pcap):
                def progress(read, size, packets):
                    self.check_open()
                    self.status.update(read=read, size=size, packets=packets)
                began = time.time()
                engine = pi.build_index(self.pcap, self.db, progress, bodies=self.eager_bodies, info=built)
                # 어느 색인기로 얼마나 걸렸는지 남긴다(러스트 색인기와 파이썬 색인기를 견줘 볼 수 있게)
                took = time.time() - began
                self.status.update(indexer=engine, index_seconds=round(took, 1), index_bodies=bool(built.get("bodies")))
                print(f"색인 완료: {took:.1f}초 ({'러스트' if engine == 'native' else '파이썬'} 색인기"
                      f"{', 본문 읽기 포함' if built.get('bodies') else ''})", flush=True)
            self.meta = pi.load_meta(self.db)
            self.init_body()
            if built.get("deferred"):  # 러스트 색인기가 파이썬에게 넘긴 드문 연결의 본문을 마저 읽는다
                self.analyze({}, self.check_open)
            self.status["state"] = "ready"
        except JobCancelled:  # 다른 pcap을 열었다
            self.status["state"] = "closed"
        except Exception as e:  # 화면에 이유를 보여준다
            self.status.update(state="error", error=str(e))

    def init_body(self):
        """본문 저장소를 준비한다. 다른 pcap이나 옛 색인의 것이면 비운다."""
        signature = pi.body_signature(self.meta)
        con = sqlite3.connect(self.body_db, timeout=60)
        try:
            con.execute("CREATE TABLE IF NOT EXISTS info(key TEXT PRIMARY KEY, value TEXT)")
            row = con.execute("SELECT value FROM info WHERE key = 'signature'").fetchone()
            if not row or row[0] != signature:
                con.execute("DROP TABLE IF EXISTS body")
                con.execute("INSERT OR REPLACE INTO info VALUES('signature', ?)", (signature,))
            con.execute("CREATE TABLE IF NOT EXISTS body(id INTEGER PRIMARY KEY, req TEXT, resp TEXT)")
            con.commit()
            self.body_count = con.execute("SELECT COUNT(*) FROM body").fetchone()[0]
        finally:
            con.close()
        con = self.connect()
        try:
            self.counts = con.execute("SELECT (SELECT COUNT(*) FROM flows), (SELECT COUNT(*) FROM http), "
                                      "(SELECT COUNT(*) FROM http WHERE method != '')").fetchone()[:]
        finally:
            con.close()

    def total(self, con, sql, params, results=(), body=False):
        """건수를 센다. 같은 조건의 건수는 기억해 둔다(다음 쪽 보기, 정렬 바꾸기)."""
        key = (sql, tuple(params), tuple((r["keyword"], side) for r, side in results), self.rev if body else -1)
        value = self.totals.get(key)
        if value is None:
            value = con.execute(sql, params).fetchone()[0]
            with self.job_lock:
                if len(self.totals) >= 64:
                    self.totals.clear()
                self.totals[key] = value
        return value

    def connect(self, results=()):
        con = pi.connect_ro(self.db)
        con.row_factory = sqlite3.Row
        con.execute("PRAGMA busy_timeout = 60000")
        con.execute("ATTACH DATABASE ? AS bd", (self.body_db.resolve().as_uri() + "?mode=ro",))
        # 색인이 수백 MB가 되면 기본 캐시(2MB)로는 조회마다 디스크를 다시 읽는다. 파일을 메모리에 비춰 OS 캐시를 쓴다.
        for name in ("main", "bd"):
            con.execute(f"PRAGMA {name}.mmap_size = {DB_MMAP}")
            con.execute(f"PRAGMA {name}.cache_size = {-DB_CACHE_KB}")
        con.create_function("in_net", 2, in_net, deterministic=True)
        con.create_function("regexp", 2, regexp, deterministic=True)
        con.create_function("kwhit", 3, lambda sid, level, key: key in results[sid][0][level][results[sid][1]])
        return con

    # ---- 검색 조건

    def keyword_search(self, text):
        """패킷 본문에서 글자를 찾아, 그 글자가 나온 연결과 HTTP 요청의 번호를 방향별로 모은다.
        파일 전체를 한 번 읽으므로 큰 파일에서는 시간이 걸린다. 결과는 기억해 둔다."""
        key = text.lower()
        with self.search_lock:
            if key in self.searches:
                return self.searches[key]
            if len(key.encode("utf-8")) < 2:
                raise pq.QueryError("본문 검색은 두 글자 이상으로 하세요.")
            con = self.connect()
            try:
                def progress(read, size):
                    self.status["search"] = {"read": read, "size": size, "keyword": text}
                progress(0, self.meta["size"])
                hits, truncated = pi.keyword_scan(self.pcap, self.meta, con, needles_for(text), KEYWORD_MAX, progress)
                clients, https = {}, {}
                flow_ids = sorted({h[0] for h in hits})
                for i in range(0, len(flow_ids), 500):
                    part = flow_ids[i:i + 500]
                    marks = ",".join("?" * len(part))
                    for fid, cip, cport in con.execute(f"SELECT id, cip, cport FROM flows WHERE id IN ({marks})", part):
                        clients[fid] = (cip, cport)
                    for hid, fid, ts in con.execute(
                            f"SELECT id, flow, ts FROM http WHERE flow IN ({marks}) ORDER BY flow, ts", part):
                        times, ids = https.setdefault(fid, ([], []))
                        times.append(ts or 0)
                        ids.append(hid)
            finally:
                con.close()
                self.status.pop("search", None)
            result = {"f": {"any": set(), "req": set(), "resp": set()}, "h": {"any": set(), "req": set(), "resp": set()},
                      "keyword": text, "packets": len(hits), "truncated": truncated}
            for fid, ts, src, sport in hits:
                client = clients.get(fid)
                # 출발지가 보낸 패킷이면 요청, 목적지가 보낸 패킷이면 응답으로 본다
                side = "req" if client and pi.ip_text(src) == client[0] and sport == client[1] else "resp"
                result["f"]["any"].add(fid)
                result["f"][side].add(fid)
                if fid in https:  # 그 시각 바로 앞의 요청에 딸린 것으로 본다
                    times, ids = https[fid]
                    hid = ids[max(bisect.bisect_right(times, ts) - 1, 0)]
                    result["h"]["any"].add(hid)
                    result["h"][side].add(hid)
            if len(self.searches) >= 8:
                self.searches.pop(next(iter(self.searches)))
            self.searches[key] = result
            return result

    def _finish(self, sql, params, searches, q, ctx):
        """본문 검색 칸을 조건에 더하고, 본문 검색을 실행해 안내 글을 만든다."""
        if q.get("kw"):
            searches.append((q["kw"], q.get("kwside") if q.get("kwside") in ("req", "resp") else "any"))
            atom = f"kwhit({len(searches) - 1}, 'h', h.id)" if ctx == "http" else f"kwhit({len(searches) - 1}, 'f', f.id)"
            sql = f"({sql} AND {atom})" if sql else atom
        results = [(self.keyword_search(text), side) for text, side in searches]
        notes = []
        for result, _ in results:
            note = f"본문 검색 '{result['keyword']}': 패킷 {result['packets']:,}개에서 찾음"
            if result["truncated"]:
                note += f" (너무 많아 앞쪽 {KEYWORD_MAX:,}개에서 멈췄습니다. 결과가 일부일 수 있습니다)"
            notes.append(note)
        if notes:  # 받은 그대로의 패킷만 훑는다: 없다고 나와도 압축·암호화된 본문에는 있을 수 있다
            notes[-1] += " · 압축(gzip)·암호화된 본문은 찾지 못합니다"
        return sql, params, results, notes

    @staticmethod
    def column_filters(q, ctx, explode=None, neutral=False, skip=None):
        """열 필터(고른 값만 values / 뺀 값 except, 포함하는 글자, 최소·최대)를 SQL로. (조건, 값들, 본문 키를 쓰는지)
        skip: 이 열의 필터는 뺀다(그 열의 값 목록을 뽑을 때)."""
        filters = q.get("filters") or []
        if isinstance(filters, str):
            filters = json.loads(filters)
        table = FLOW_COLS if ctx == "flows" else HTTP_COLS
        conds, params, uses_body = [], [], False
        when, more = time_range(q, ctx)
        if when:
            conds.append(when)
            params += more
        for item in filters[:40]:
            col = str(item["col"])
            if col == skip:
                continue
            if col in table:
                expr = table[col]
            elif ctx == "http" and col.startswith(("req.", "resp.")):
                uses_body = True
                if neutral:  # 본문을 아직 안 읽은 줄은 '모름'으로 둔다
                    conds.append("NULL")
                    continue
                expr = pq.body_expr(col, explode)
            else:
                raise ValueError(f"필터를 걸 수 없는 열입니다: {col}")
            parts = []
            values = item.get("values")
            if isinstance(values, list):
                plain = [v for v in values if v is not None and v != ""][:VALUES_MAX]
                picks = []
                if plain:
                    picks.append(f"{expr} IN ({','.join('?' * len(plain))})")
                    params += plain
                if len(plain) < len(values):
                    picks.append(f"({expr} IS NULL OR {expr} = '')")
                parts.append("(" + " OR ".join(picks) + ")" if picks else "0")
            skipped = item.get("except")  # 체크를 푼 값만 뺀다(목록에 다 못 보여 준 값은 남는다)
            if isinstance(skipped, list):
                plain = [v for v in skipped if v is not None and v != ""][:VALUES_MAX]
                if plain:
                    parts.append(f"({expr} IS NULL OR {expr} NOT IN ({','.join('?' * len(plain))}))")
                    params += plain
                if len(plain) < len(skipped):
                    parts.append(f"({expr} IS NOT NULL AND {expr} != '')")
            if item.get("contains"):
                parts.append(f"instr(lower(CAST({expr} AS TEXT)), lower(?)) > 0")
                params.append(str(item["contains"]))
            for key, op in (("min", ">="), ("max", "<=")):
                if item.get(key) not in (None, ""):
                    parts.append(f"{expr} {op} ?")
                    params.append(float(item[key]))
            if parts:
                conds.append("(" + " AND ".join(parts) + ")")
        return " AND ".join(conds), params, uses_body

    def where(self, q, skip=None):
        """연결 목록·IP별 통계용 조건. (WHERE 절, 값들, 본문 검색 결과들, 안내 글)"""
        sql, params, searches, _ = pq.compile_query(q.get("query", ""), "flows")
        sql, params, results, notes = self._finish(sql, params, searches, q, "flows")
        extra, more, _ = self.column_filters(q, "flows", skip=skip)
        if extra:
            sql, params = (f"({sql}) AND {extra}" if sql else extra), params + more
        return (" WHERE " + sql if sql else ""), params, results, notes

    @staticmethod
    def key_columns(q):
        """목록에 추가한 본문 키 열 이름들과, 행으로 풀 배열 (방향, 경로)."""
        cols = q.get("cols") or []
        if isinstance(cols, str):
            cols = json.loads(cols)
        cols = [str(c) for c in cols][:60]
        for name in cols:
            pq.body_expr(name)  # 이름 확인
        explode = None
        if q.get("explode"):
            side, _, path = str(q["explode"]).partition(":")
            if side in ("req", "resp"):
                explode = (side, path)
        return cols, explode

    def http_parts(self, q, files=False, neutral=False, skip=None):
        """HTTP 요청 목록(과 파일 목록)의 SQL 조각을 만든다.
        neutral=True면 본문 키 조건을 '아직 모름'으로 두어, 본문을 읽으면 맞을 수도 있는 줄까지 고른다."""
        cols, explode = self.key_columns(q)
        sql, params, searches, uses_body = pq.compile_query(q.get("query", ""), "http", explode, neutral)
        sql, params, results, notes = self._finish(sql, params, searches, q, "http")
        extra, more, filter_body = self.column_filters(q, "http", explode, neutral, skip)
        if extra:
            sql, params = (f"({sql}) AND {extra}" if sql else extra), params + more
        uses_body = uses_body or filter_body
        if files:
            cond = "(h.status BETWEEN 200 AND 299 AND (h.resp_len IS NULL OR h.resp_len > 0))"
            if q.get("webskip") in ("1", True, 1):
                web = " OR ".join(f"h.resp_type LIKE '%{t}%'" for t in WEB_TYPES)
                cond += f" AND (h.fname != '' OR NOT ({web} OR h.resp_type = 'text/plain' OR h.resp_type = ''))"
            sql = f"({sql} AND {cond})" if sql else cond
        need_body = bool(cols) or uses_body
        base = "FROM http h JOIN flows f ON f.id = h.flow"
        if need_body or neutral:
            base += " LEFT JOIN bd.body b ON b.id = h.id"
        if explode and need_body and not neutral:
            base += f" LEFT JOIN json_each(b.{explode[0]}, {pq.json_path(explode[1])}) e ON 1"
        exprs = [pq.body_expr(name, explode) for name in cols]
        return {"base": base, "sql": sql, "params": params, "results": results, "notes": notes,
                "cols": cols, "exprs": exprs, "need_body": need_body}

    # ---- 1단계: 목록

    def summary(self):
        flows, http = self.counts[:2]
        m = self.meta
        warnings = []
        if m.get("breaks"):
            warnings.append(f"파일 중간이 {m['breaks']:,}곳 깨져 있어 {m['skipped']:,}바이트를 건너뛰고 읽었습니다.")
        if m.get("read_to", m["size"]) < m["size"]:
            warnings.append(f"파일 끝 {m['size'] - m['read_to']:,}바이트는 읽지 못했습니다(잘렸거나 깨진 파일). "
                            "그 앞까지의 내용만 보입니다.")
        return {"file": self.pcap.name, "size": m["size"], "packets": m["packets"], "other": m["other"],
                "first": m["first"], "last": m["last"], "flows": flows, "http": http,
                "tshark": bool(self.tshark), "keylog": bool(self.keylog), "tz": tz_label(m["first"]),
                "warnings": warnings,
                "export_folder": str(self.default_folder())}

    def host_rows(self, q):
        """IP별 요약: 연결 수, 크기, 상대 IP 수, 상대 포트 수. side=s면 목적지 기준."""
        cond, params, results, notes = self.where(q)
        me, peer = ("f.sip", "f.cip") if q.get("side") == "s" else ("f.cip", "f.sip")
        sort = q.get("sort") if q.get("sort") in HOST_SORT else "flows"
        direction = "ASC" if q.get("dir") == "asc" else "DESC"
        limit, offset = min(int(q.get("limit", 200)), 1000), int(q.get("offset", 0))
        con = self.connect(results)
        try:
            total = self.total(con, f"SELECT COUNT(DISTINCT {me}) FROM flows f{cond}", params, results, True)
            # 연결 전체를 묶어 세는 무거운 조회라, 같은 조건의 결과는 기억해 둔다
            sql = (f"SELECT {me} AS ip, {me} AS id, COUNT(*) AS flows, SUM(f.pkts) AS pkts, SUM(f.bytes) AS bytes, "
                   f"COUNT(DISTINCT {peer}) AS peers, COUNT(DISTINCT f.sport) AS ports, SUM(f.http) AS http, "
                   f"MIN(f.first) AS first, MAX(f.last) AS last FROM flows f{cond} GROUP BY {me} "
                   f"ORDER BY {sort} {direction}, 1 LIMIT ? OFFSET ?")
            key = (sql, tuple(params), limit, offset, tuple((r["keyword"], side) for r, side in results), self.rev)
            rows = self.host_cache.get(key)
            if rows is None:
                rows = [dict(r) for r in con.execute(sql, params + [limit, offset])]
                with self.job_lock:
                    if len(self.host_cache) >= 16:
                        self.host_cache.clear()
                    self.host_cache[key] = rows
        finally:
            con.close()
        return {"total": total, "rows": rows, "notes": notes}

    def flow_rows(self, q):
        cond, params, results, notes = self.where(q)
        sort = q.get("sort") if q.get("sort") in FLOW_SORT else "first"
        direction = "DESC" if q.get("dir") == "desc" else "ASC"
        limit, offset = min(int(q.get("limit", 200)), 1000), int(q.get("offset", 0))
        con = self.connect(results)
        try:
            total = self.total(con, f"SELECT COUNT(*) FROM flows f{cond}", params, results, True)
            rows = con.execute(f"SELECT f.* FROM flows f{cond} ORDER BY f.{sort} {direction}, 1 LIMIT ? OFFSET ?",
                               params + [limit, offset]).fetchall()
        finally:
            con.close()
        return {"total": total, "rows": [dict(r) for r in rows], "notes": notes}

    def pending(self, q, files=False):
        """본문을 아직 읽지 않아 조건에 맞는지 알 수 없는 요청 수."""
        if self.body_count >= self.counts[2]:  # 모든 요청의 본문을 이미 읽었다
            return 0
        p = self.http_parts(q, files, neutral=True)
        cond = f" AND (({p['sql']}) IS NOT FALSE)" if p["sql"] else ""
        con = self.connect(p["results"])
        try:
            return self.total(con, f"SELECT COUNT(*) {p['base']} WHERE b.id IS NULL AND h.method != ''{cond}",
                              p["params"], p["results"], True)
        finally:
            con.close()

    def http_rows(self, q, files=False):
        p = self.http_parts(q, files)
        cond = " WHERE " + p["sql"] if p["sql"] else ""
        sort = q.get("sort", "")
        if re.fullmatch(r"c\d+", sort) and int(sort[1:]) < len(p["cols"]):
            order = sort
        else:
            sort = sort if sort in HTTP_SORT else "ts"
            order = f"f.{sort}" if sort in ("cip", "cport", "sip", "sport") else f"h.{sort}"
        direction = "DESC" if q.get("dir") == "desc" else "ASC"
        limit, offset = min(int(q.get("limit", 200)), 1000), int(q.get("offset", 0))
        select = ("h.*, f.cip, f.cport, f.sip, f.sport, f.bytes AS flow_bytes"
                  + "".join(f", {e} AS c{i}" for i, e in enumerate(p["exprs"])))
        con = self.connect(p["results"])
        hidden = 0
        try:
            total = self.total(con, f"SELECT COUNT(*) {p['base']}{cond}", p["params"], p["results"], True)
            rows = con.execute(f"SELECT {select} {p['base']}{cond} ORDER BY {order} {direction}, h.id LIMIT ? OFFSET ?",
                               p["params"] + [limit, offset]).fetchall()
            if files and q.get("webskip") in ("1", True, 1) and not offset:  # 웹페이지·글자 응답 제외로 숨은 수
                every = self.http_parts(dict(q, webskip=""), files)
                where = " WHERE " + every["sql"] if every["sql"] else ""
                hidden = self.total(con, f"SELECT COUNT(*) {every['base']}{where}", every["params"],
                                    every["results"], True) - total
        finally:
            con.close()
        out = []
        for r in rows:
            row = dict(r)
            row["c"] = [row.pop(f"c{i}") for i in range(len(p["cols"]))]
            out.append(row)
        return {"total": total, "rows": out, "notes": p["notes"], "webhidden": hidden,
                "pending": self.pending(q, files) if p["need_body"] else 0}

    def values(self, q):
        """열 필터용: 지금 조건(이 열의 필터만 빼고)에서 그 열에 어떤 값이 몇 건씩 있는지."""
        col, tab = q["col"], q.get("tab")
        if tab == "flows":
            cond, params, results, _ = self.where(q, skip=col)
            base, expr = "FROM flows f", FLOW_COLS[col]
        else:
            if col not in HTTP_COLS:  # 본문 키 열: 본문 저장소를 붙이도록 열 목록에 넣는다
                cols, _ = self.key_columns(q)
                q = dict(q, cols=cols + [col])
            p = self.http_parts(q, files=tab == "files", skip=col)
            _, explode = self.key_columns(q)
            base, params, results = p["base"], p["params"], p["results"]
            cond = " WHERE " + p["sql"] if p["sql"] else ""
            expr = HTTP_COLS.get(col) or pq.body_expr(col, explode)
        con = self.connect(results)
        try:
            rows = con.execute(f"SELECT {expr} AS v, COUNT(*) AS n {base}{cond} GROUP BY v ORDER BY n DESC, v "
                               f"LIMIT {VALUES_MAX + 1}", params).fetchall()
        finally:
            con.close()
        return {"values": [[r["v"], r["n"]] for r in rows[:VALUES_MAX]], "more": len(rows) > VALUES_MAX}

    def keys(self, q):
        """현재 조건에 맞는 요청들의 본문에 어떤 키가 있는지(앞쪽 일부를 살펴서) 알려준다."""
        p = self.http_parts(q)
        _, explode = self.key_columns(q)
        base = p["base"] if "bd.body" in p["base"] else p["base"] + " LEFT JOIN bd.body b ON b.id = h.id"
        cond = f" AND ({p['sql']})" if p["sql"] else ""
        con = self.connect(p["results"])
        try:
            rows = con.execute(f"SELECT b.req, b.resp {base} WHERE (b.req IS NOT NULL OR b.resp IS NOT NULL){cond} "
                               f"GROUP BY h.id LIMIT {KEY_SAMPLE}", p["params"]).fetchall()
        finally:
            con.close()
        keys, arrays = {}, {"req": [], "resp": []}
        for row in rows:
            for side in ("req", "resp"):
                if row[side] is None:
                    continue
                obj = json.loads(row[side])
                for path in array_paths(obj):
                    if path not in arrays[side]:
                        arrays[side].append(path)
                path = explode[1] if explode and explode[0] == side else None
                seen = set()
                for flat in body_rows(obj, side, path):
                    for key, value in flat.items():
                        info = keys.setdefault(key, {"key": key, "count": 0, "sample": ""})
                        if key not in seen:
                            seen.add(key)
                            info["count"] += 1
                        if info["sample"] == "" and value != "":
                            info["sample"] = str(value)[:80]
        return {"keys": list(keys.values()), "arrays": arrays, "sampled": len(rows), "pending": self.pending(q)}

    # ---- 작업(본문 읽기, CSV 저장, 파일 추출): 오래 걸릴 수 있어 따로 돌리고 진행률을 알린다

    def start_job(self, kind, func, opts):
        with self.job_lock:
            if self.job and self.job["state"] == "running":
                raise ValueError("다른 작업이 진행 중입니다. 끝난 뒤 다시 하세요.")
            job = self.job = {"kind": kind, "state": "running", "text": "준비 중…", "done": 0, "total": 0,
                              "result": None, "error": "", "cancel": False}

        def progress(text, done=0, total=0):
            if job["cancel"]:
                raise JobCancelled()
            job.update(text=text, done=done, total=total)

        def run():
            try:
                job["result"] = func(opts, progress)
                job["state"] = "done"
            except JobCancelled:
                job.update(state="cancelled", text="중지했습니다. 그때까지 읽은 본문은 남아 있습니다."
                           if kind == "analyze" else "중지했습니다.")
            except Exception as e:
                job.update(state="error", error=str(e))
            finally:
                self.rev += 1

        threading.Thread(target=run, daemon=True).start()
        return {"started": kind}

    def cancel_job(self):
        with self.job_lock:
            if self.job and self.job["state"] == "running":
                self.job["cancel"] = True
                return {"cancelling": True}
        return {"cancelling": False}

    def default_folder(self):
        return self.pcap.parent / f"{self.pcap.stem}_export"

    def out_folder(self, opts, sub=""):
        folder = Path(str(opts.get("folder") or "").strip() or self.default_folder())
        if sub:
            folder = folder / sub
        folder.mkdir(parents=True, exist_ok=True)
        self.folders.add(str(folder))
        return folder

    @staticmethod
    def map_pairs(rows, pairs):
        """다시 읽어낸 (요청, 응답) 쌍을 색인의 요청 줄(id, method, uri)과 순서대로 맞춘다. {요청 번호: 쌍}"""
        if len(rows) == len(pairs):
            return {row[0]: pair for row, pair in zip(rows, pairs)}
        mapped, j = {}, 0
        for pair in pairs:
            method, uri = pair[0]["parts"][0], pair[0]["parts"][1]
            for k in range(j, len(rows)):
                if rows[k][1] == method and (rows[k][2] or "")[:200] == uri[:200]:
                    mapped[rows[k][0]] = pair
                    j = k + 1
                    break
        return mapped

    @staticmethod
    def request_rows(con, flow_id):
        return con.execute("SELECT id, method, uri FROM http WHERE flow = ? AND method != '' ORDER BY n, id",
                           (flow_id,)).fetchall()

    def analyze(self, q, progress):
        """조건에 맞을 수 있는 요청 중 아직 안 읽은 것들의 JSON 본문을 읽어 저장한다.
        연결을 번호 순(= 파일 순)으로 묶어 묶음마다 파일을 한 번만 지나가고, 양이 많으면 여러 프로세스로 나눈다."""
        p = self.http_parts(q, neutral=True)
        cond = f" AND (({p['sql']}) IS NOT FALSE)" if p["sql"] else ""
        con = self.connect(p["results"])
        out = sqlite3.connect(self.body_db, timeout=60)
        pool, waiting = None, deque()
        try:
            flows = con.execute(f"SELECT h.flow, f.cip, f.cport, f.bytes, COUNT(*) {p['base']} "
                                f"WHERE b.id IS NULL AND h.method != ''{cond} GROUP BY h.flow ORDER BY h.flow",
                                p["params"]).fetchall()
            total, done, saved = sum(r[4] for r in flows), 0, 0
            progress(f"본문 읽는 중… 0 / {total:,}건", 0, total)
            if self.workers > 1 and len(flows) >= PARALLEL_MIN:
                try:
                    pool = ProcessPoolExecutor(self.workers)
                except (OSError, ValueError):
                    pool = None

            def store(records, count):
                nonlocal done, saved
                out.executemany("INSERT OR REPLACE INTO body VALUES(?,?,?)", records)
                out.commit()
                self.body_count += len(records)
                self.rev += 1
                saved += sum(1 for r in records if r[1] or r[2])
                done += count
                progress(f"본문 읽는 중… {done:,} / {total:,}건", done, total)

            def collect(everything):
                nonlocal pool
                while waiting and (everything or len(waiting) >= self.workers * 2 or waiting[0][0].done()):
                    future, batch, skipped, count = waiting.popleft()
                    try:
                        records = future.result()
                    except Exception:  # 작업 프로세스가 죽었으면 여기서 직접 읽고, 남은 것도 직접 읽는다
                        if pool:
                            pool.shutdown(wait=False, cancel_futures=True)
                            pool = None
                        records = analyze_batch(self.pcap, self.meta, batch)
                    store(records + skipped, count)

            i = 0
            while i < len(flows):
                part, size = [], 0
                while i < len(flows) and len(part) < BATCH_FLOWS and (not part or size + flows[i][3] <= BATCH_BYTES):
                    part.append(flows[i])
                    size += min(flows[i][3], BIG_FLOW)
                    i += 1
                ids = [r[0] for r in part]
                marks = ",".join("?" * len(ids))
                rows = {fid: [] for fid in ids}
                for fid, hid, method, uri in con.execute(
                        f"SELECT flow, id, method, uri FROM http WHERE flow IN ({marks}) AND method != '' "
                        "ORDER BY flow, n, id", ids):
                    rows[fid].append((hid, method, uri))
                small = [r[0] for r in part if r[3] <= BIG_FLOW]  # 큰 다운로드 연결은 읽지 않고 '읽음' 표시만 한다
                offs = {fid: bytearray() for fid in small}
                if small:
                    for fid, data in con.execute(f"SELECT flow, data FROM chunks WHERE flow IN ({','.join('?' * len(small))}) "
                                                 "ORDER BY flow, seq", small):
                        offs[fid] += data
                batch = [(r[1], r[2], bytes(offs[r[0]]), rows[r[0]]) for r in part if r[0] in offs]
                skipped = [(hid, None, None) for r in part if r[0] not in offs for hid, _, _ in rows[r[0]]]
                count = sum(r[4] for r in part)
                if pool:
                    try:
                        waiting.append((pool.submit(analyze_batch, self.pcap, self.meta, batch), batch, skipped, count))
                    except Exception:
                        pool = None
                if not pool and not (waiting and waiting[-1][1] is batch):
                    collect(True)
                    store(analyze_batch(self.pcap, self.meta, batch) + skipped, count)
                collect(False)
            collect(True)
        finally:
            if pool:
                pool.shutdown(wait=True, cancel_futures=True)
            self.body_count = out.execute("SELECT COUNT(*) FROM body").fetchone()[0]
            self.rev += 1
            out.close()
            con.close()
        return {"text": f"요청 {total:,}건의 본문을 읽었습니다. JSON 본문이 있는 것 {saved:,}건."}

    def export(self, opts, progress):
        """현재 조건과 열 그대로 CSV로 저장한다. 행 수나 용량 기준으로 나눠 저장할 수 있다."""
        p = self.http_parts(opts)
        if p["need_body"] and self.pending(opts):
            self.analyze(opts, progress)
        cond = " WHERE " + p["sql"] if p["sql"] else ""
        select = ("h.id, h.ts, f.cip, f.cport, f.sip, f.sport, h.method, h.host, h.uri, h.status, h.resp_type, "
                  "h.resp_len" + "".join(f", {e}" for e in p["exprs"]))
        folder = self.out_folder(opts)
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        stem = f"{px.safe_name(str(opts.get('prefix') or '').strip() or self.pcap.stem)}_{stamp}"
        zone = tz_label(self.meta["first"])
        parts = CsvParts(folder, stem, [f"time ({zone})"] + EXPORT_COLUMNS[1:] + p["cols"],
                         int(opts.get("split_rows") or 0), int(float(opts.get("split_mb") or 0) * 1e6))
        by_ip, last_id, count = {}, None, 0
        con = self.connect(p["results"])
        try:
            total = con.execute(f"SELECT COUNT(*) {p['base']}{cond}", p["params"]).fetchone()[0]
            for row in con.execute(f"SELECT {select} {p['base']}{cond} ORDER BY h.ts, h.id", p["params"]):
                hid, ts, cip, cport, sip, sport, method, host, uri = row[:9]
                parts.add([local_time(ts), cip, cport, sip, sport, method, host,
                           f"http://{host}{uri}" if host else uri, *row[9:]])
                stat = by_ip.setdefault(cip, [0, 0, ts, ts])  # [요청 수, 행 수, 처음, 마지막]
                stat[1] += 1
                stat[3] = ts
                if hid != last_id:
                    stat[0] += 1
                    last_id = hid
                count += 1
                if not count % 5000:
                    progress(f"CSV 쓰는 중… {count:,} / {total:,}행", count, total)
        except BaseException:  # 중지했거나 실패하면 쓰다 만 CSV를 남기지 않는다(일부만 든 파일을 전체로 오해하지 않게)
            parts.close()
            for item in parts.files:
                (folder / item["name"]).unlink(missing_ok=True)
            raise
        finally:
            parts.close()
            con.close()
        summary = f"{stem}_요약_IP별.csv"
        with (folder / summary).open("w", newline="", encoding="utf-8-sig") as f:
            writer = csv.writer(f)
            writer.writerow(["client_ip", "requests", "rows", f"first ({zone})", f"last ({zone})"])
            for ip, stat in sorted(by_ip.items(), key=lambda kv: -kv[1][1]):
                writer.writerow([ip, stat[0], stat[1], local_time(stat[2]), local_time(stat[3])])
        files = parts.files + [{"name": summary, "rows": len(by_ip), "size": (folder / summary).stat().st_size}]
        return {"folder": str(folder), "files": files, "rows": count,
                "text": f"CSV {count:,}행을 파일 {len(parts.files)}개로 저장했습니다. 출발지 IP {len(by_ip):,}개."}

    def extract(self, opts, progress):
        """파일 탭에서 고른(또는 조건에 맞는) 응답 본문을 파일로 저장하고 목록(files.csv)을 남긴다."""
        cols = ("h.id, h.flow, h.ts, h.host, h.uri, h.path, h.fname, h.resp_type, "
                "f.cip, f.cport, f.sip, f.sport, f.bytes")
        ids = [int(i) for i in opts.get("ids") or []]
        if ids:
            con = self.connect()
            rows = []
            for i in range(0, len(ids), 500):
                marks = ",".join("?" * len(ids[i:i + 500]))
                rows += con.execute(f"SELECT {cols} FROM http h JOIN flows f ON f.id = h.flow "
                                    f"WHERE h.id IN ({marks})", ids[i:i + 500]).fetchall()
        else:
            p = self.http_parts(opts, files=True)
            con = self.connect(p["results"])
            rows = con.execute(f"SELECT {cols} {p['base']} WHERE {p['sql']} GROUP BY h.id", p["params"]).fetchall()
        rows.sort(key=lambda r: (r["flow"], r["id"]))
        folder = self.out_folder(opts, f"files_{datetime.now():%Y%m%d_%H%M%S}")
        manifest, saved, total_size = [], 0, 0

        def save(row, stream, resp):
            nonlocal saved, total_size
            name, size, digest = "", "", ""
            if resp is None:
                note = "응답을 찾지 못함"
            else:
                path = px.unique_path(folder, f"{row['id']:07d}_" + (
                    row["fname"] or unquote(row["path"].rsplit("/", 1)[-1]) or "response"))
                if ph.save_body(stream, resp, path):
                    name, size, digest = path.name, path.stat().st_size, px.file_sha256(path)
                    saved += 1
                    total_size += size
                    note = "" if resp["complete"] else "불완전(패킷이 빠져 끝까지 받지 못함)"
                else:
                    note = "압축을 풀지 못함"
            manifest.append([name, size, digest, local_time(row["ts"]), row["cip"], row["cport"],
                             row["sip"], row["sport"], row["host"], row["uri"], row["resp_type"], note])

        try:
            with open(self.pcap, "rb") as f:
                i = 0
                while i < len(rows):
                    j = i
                    while j < len(rows) and rows[j]["flow"] == rows[i]["flow"]:
                        j += 1
                    first = rows[i]
                    progress(f"파일 추출 중… {i:,} / {len(rows):,}건", i, len(rows))
                    requests = self.request_rows(con, first["flow"])
                    args = (f, self.meta, pi.flow_offsets(con, first["flow"]), first["cip"], first["cport"])
                    if first["bytes"] > BIG_FLOW:  # 큰 연결은 임시 파일에 이어 붙여 메모리를 쓰지 않는다
                        with ph.spooled_streams(*args, self.tmp) as streams:
                            mapped = self.map_pairs(requests, ph.pair(streams, spans=True))
                            for row in rows[i:j]:
                                save(row, streams[False][0], mapped.get(row["id"], (None, None))[1])
                    else:
                        mapped = self.map_pairs(requests, ph.flow_transactions(*args))
                        for row in rows[i:j]:
                            save(row, None, mapped.get(row["id"], (None, None))[1])
                    i = j
        finally:
            con.close()
        with (folder / "files.csv").open("w", newline="", encoding="utf-8-sig") as f:
            writer = csv.writer(f)
            writer.writerow(["saved_as", "size", "sha256", f"time ({tz_label(self.meta['first'])})", "client_ip", "client_port", "server_ip",
                             "server_port", "host", "url", "content_type", "note"])
            writer.writerows([csv_cell(v) for v in line] for line in manifest)
        return {"folder": str(folder), "rows": saved,
                "files": [{"name": "files.csv", "rows": len(manifest), "size": (folder / "files.csv").stat().st_size}],
                "text": f"파일 {saved:,}개({total_size / 1e6:,.1f} MB)를 저장했습니다. "
                        f"저장하지 못한 것 {len(manifest) - saved:,}건. 목록은 files.csv에 있습니다."}

    def open_folder(self, path):
        if path not in self.folders:
            raise ValueError("이 뷰어가 저장한 폴더만 열 수 있습니다.")
        os.startfile(path)
        return {"opened": path}

    def presets(self, save=None):
        """본문 키 열 설정을 이름으로 저장해 두고 다른 pcap에서도 불러 쓴다."""
        profiles = load_profiles()
        presets = profiles.setdefault("presets", {})
        if save:
            name = str(save.get("name") or "").strip()
            if not name:
                raise ValueError("설정 이름을 넣으세요.")
            cols, explode = self.key_columns(save)
            presets[name] = {"cols": cols, "explode": f"{explode[0]}:{explode[1]}" if explode else "",
                             "query": str(save.get("query") or "")}
            save_profiles(profiles)
        return presets

    # ---- 2단계: 상세

    def flow_row(self, con, flow_id):
        row = con.execute("SELECT * FROM flows WHERE id = ?", (flow_id,)).fetchone()
        if row is None:
            raise ValueError("그런 연결이 없습니다.")
        return dict(row)

    def transactions(self, flow_ids, bodies=True):
        """고른 연결들의 패킷만 작은 pcap으로 모아 tshark로 HTTP 거래를 해석한다. (거래, 끝까지 읽었는지)"""
        con = self.connect()
        try:
            offsets = []
            for flow_id in flow_ids:
                offsets.extend(pi.flow_offsets(con, flow_id))
        finally:
            con.close()
        offsets.sort()
        with tempfile.NamedTemporaryFile(dir=self.tmp, suffix=".pcap", delete=False) as tmp:
            small = Path(tmp.name)
        try:
            complete = pi.write_pcap(self.pcap, self.meta, offsets, small, DETAIL_MAX)
            for tx in px.http_transactions(self.tshark, small, self.keylog, bodies):
                yield tx, complete
        finally:
            small.unlink(missing_ok=True)

    def fast_http(self, flow):
        """연결의 요청·응답을 tshark 없이 직접 해석한다(평문 HTTP). 큰 연결은 헤더만."""
        con = self.connect()
        try:
            rows = con.execute("SELECT id, method, uri, ts, resp_ts FROM http WHERE flow = ? AND method != '' "
                               "ORDER BY n, id", (flow["id"],)).fetchall()
            offsets = pi.flow_offsets(con, flow["id"])
        finally:
            con.close()
        with open(self.pcap, "rb") as f:
            args = (f, self.meta, offsets, flow["cip"], flow["cport"])
            if flow["bytes"] > BIG_FLOW:  # 헤더만 보여주므로 앞쪽 패킷만 읽는다
                streams = ph.tcp_streams(f, self.meta, offsets[:BIG_HEAD_PACKETS], flow["cip"], flow["cport"])
                pairs = ph.pair(streams, spans=True)
                for _, resp in pairs:  # 작은 응답(JSON 등)은 큰 연결에서도 본문을 읽는다
                    if resp and resp["span"] and resp["complete"] and resp["raw_size"] <= BIG_SMALL_BODY:
                        start, end = resp["span"]
                        resp["body"] = ph._decode(streams[False][0][start:end], resp["hmap"].get("content-encoding", ""))
            else:
                pairs = ph.flow_transactions(*args)
        row_of = {id(pair[0]): rid for rid, pair in self.map_pairs(rows, pairs).items()}
        by_id = {row["id"]: row for row in rows}
        txs = []
        for i, (req, resp) in enumerate(pairs):
            row = by_id.get(row_of.get(id(req)))
            method, uri, version = req["parts"]
            host = req["hmap"].get("host", "")
            tx = {"frame": i, "hid": row["id"] if row else None, "time": row["ts"] if row else None,
                  "method": method, "uri": uri, "url": f"http://{host}{uri}", "version": version, "host": host,
                  "req_headers": req["headers"], "req_body": req["body"] or b""}
            if resp:
                tx.update(status=resp["parts"][1], reason=resp["parts"][2] if len(resp["parts"]) > 2 else "",
                          resp_version=resp["parts"][0], resp_time=row["resp_ts"] if row else None,
                          resp_headers=resp["headers"], resp_body=resp["body"] or b"",
                          resp_size=resp["raw_size"])
            txs.append(tx)
        return txs

    def flow_http(self, flow):
        """연결의 HTTP 거래 목록. 평문은 직접 해석하고(빠름), 키로 푸는 HTTPS만 tshark를 쓴다."""
        with self.lock:
            if self.cache[0] != flow["id"]:
                txs, complete = [], True
                if not (self.keylog and flow["app"] == "TLS"):
                    txs = self.fast_http(flow)
                if not txs and self.tshark:
                    for tx, complete in self.transactions([flow["id"]], flow["bytes"] <= BIG_FLOW):
                        txs.append(tx)
                    txs.sort(key=lambda t: t["frame"])
                self.cache = (flow["id"], (txs, complete))
            return self.cache[1]

    def preview(self, con, flow):
        """연결의 본문을 주고받은 순서대로 이어 붙인 미리보기(와이어샤크의 '스트림 따라가기'와 비슷)."""
        segments, total, truncated = [], 0, False
        offsets = pi.flow_offsets(con, flow["id"])
        with open(self.pcap, "rb") as f:
            for i, offset in enumerate(offsets):
                if i >= PREVIEW_PACKETS or total >= PREVIEW_BYTES:
                    truncated = True
                    break
                ts, _, linktype, data = pi.read_packet(f, self.meta, offset)
                r = pi.dissect(linktype, data)
                if r is None or r[8] <= r[7]:
                    continue
                side = "c" if pi.ip_text(r[1]) == flow["cip"] and r[3] == flow["cport"] else "s"
                chunk = data[r[7]:r[8]][:PREVIEW_BYTES - total]
                total += len(chunk)
                if segments and segments[-1]["side"] == side:
                    segments[-1]["raw"] += chunk
                else:
                    segments.append({"side": side, "ts": ts, "raw": bytearray(chunk)})
        for seg in segments:
            raw = seg.pop("raw")
            seg["len"] = len(raw)
            seg["text"] = "".join(chr(b) if 32 <= b < 127 or b in (9, 10, 13) else "\u00b7" for b in raw)
        return {"segments": segments, "truncated": truncated}

    @staticmethod
    def body_view(body):
        view = {"size": len(body), "text": None, "truncated": False, "hex": None}
        if not body:
            return view
        text = None
        for enc in ("utf-8", "cp949"):
            try:
                text = body[:BODY_TEXT_MAX * 4].decode(enc)
                break
            except UnicodeDecodeError as e:
                if enc == "utf-8" and e.start > len(body[:BODY_TEXT_MAX * 4]) - 4:  # 자른 자리에서 글자가 끊긴 경우
                    text = body[:e.start].decode(enc)
                    break
        if text is not None and sum(ch < " " and ch not in "\r\n\t" for ch in text[:2000]) < 20:
            view["text"] = text[:BODY_TEXT_MAX]
            view["truncated"] = len(text) > BODY_TEXT_MAX or len(body) > BODY_TEXT_MAX * 4
        else:
            view["hex"] = body[:512].hex(" ")
        return view

    def detail(self, flow_id):
        con = self.connect()
        try:
            flow = self.flow_row(con, flow_id)
            result = {"flow": flow, "preview": self.preview(con, flow), "http": [], "note": "",
                      "big": flow["bytes"] > BIG_FLOW}
        finally:
            con.close()
        if flow["http"] or (self.keylog and flow["app"] == "TLS"):
            txs, complete = self.flow_http(flow)
            if flow["app"] == "TLS" and not self.tshark:
                result["note"] = "tshark를 찾지 못해 HTTPS를 풀지 못했습니다. Wireshark를 설치하거나 --tshark로 지정하세요."
            elif result["big"]:
                result["note"] = (f"{BIG_FLOW >> 20}MB가 넘는 연결이라 앞부분만 읽었고 "
                                  f"{BIG_SMALL_BODY >> 20}MB가 넘는 본문은 생략합니다. "
                                  "본문 파일은 '파일' 탭에서 골라 추출하세요.")
            if not complete:
                result["note"] += f" 앞쪽 {DETAIL_MAX >> 20}MB까지만 해석했습니다."
            for n, tx in enumerate(txs, 1):
                result["http"].append({
                    "n": n, "hid": tx.get("hid"), "time": tx["time"], "method": tx["method"], "uri": tx["uri"], "url": tx["url"],
                    "version": tx["version"], "host": tx["host"], "path": tx["uri"].split("?", 1)[0],
                    "req_headers": tx["req_headers"], "req_body": self.body_view(tx["req_body"]),
                    "status": tx.get("status", ""), "reason": tx.get("reason", ""),
                    "resp_version": tx.get("resp_version", ""), "resp_time": tx.get("resp_time"),
                    "resp_headers": tx.get("resp_headers", []),
                    "resp_body": self.body_view(tx.get("resp_body", b"")),
                })
        return result

    @classmethod
    def stream_body(cls, body, headers, limit, raw_size=0):
        """스트림 보기용 본문. 글자이고 limit 이하일 때만 싣고, 아니면 왜 뺐는지 적는다."""
        ctype = next((h.split(":", 1)[1].strip() for h in headers if h.lower().startswith("content-type:")), "")
        out = {"size": len(body) or raw_size, "type": ctype.split(";")[0], "text": None, "why": ""}
        if not body:
            out["why"] = "읽지 않음" if raw_size else ""
            clen = next((h.split(":", 1)[1].strip() for h in headers if h.lower().startswith("content-length:")), "")
            if raw_size and clen.isdigit():  # 앞부분만 읽은 연결: 실제 크기는 헤더에 적힌 값
                out["size"] = int(clen)
        elif len(body) > limit:
            out["why"] = "크기 초과"
        else:
            view = cls.body_view(body)
            if view["text"] is None or view["truncated"]:
                out["why"] = "글자가 아님"
            else:
                out["text"] = view["text"]
        return out

    def stream(self, flow_id, limit):
        """연결 하나의 HTTP 요청·응답을 주고받은 순서대로(와이어샤크의 Follow HTTP Stream). 큰 본문은 뺀다."""
        limit = max(0, min(limit, STREAM_BODY_MAX))
        con = self.connect()
        try:
            flow = self.flow_row(con, flow_id)
        finally:
            con.close()
        txs, complete = self.flow_http(flow)
        items, total, notes = [], 0, []
        for n, tx in enumerate(txs, 1):
            if total > STREAM_TOTAL:
                notes.append(f"요청이 많아 앞쪽 {len(items):,}건만 표시합니다(전체 {len(txs):,}건).")
                break
            item = {"n": n, "hid": tx.get("hid"), "time": tx["time"], "method": tx["method"], "uri": tx["uri"],
                    "status": tx.get("status", ""), "resp_time": tx.get("resp_time"),
                    "req": f"{tx['method']} {tx['uri']} {tx['version']}\r\n" + "".join(tx["req_headers"]),
                    "req_body": self.stream_body(tx["req_body"], tx["req_headers"], limit), "resp": None}
            if item["status"]:
                item["resp"] = (f"{tx.get('resp_version', '')} {tx['status']} {tx.get('reason', '')}".rstrip() + "\r\n"
                                + "".join(tx.get("resp_headers", [])))
                item["resp_body"] = self.stream_body(tx.get("resp_body", b""), tx.get("resp_headers", []), limit,
                                                     tx.get("resp_size", 0))
            total += len(item["req"]) + len(item["resp"] or "") + sum(
                len(item[k]["text"] or "") for k in ("req_body", "resp_body") if k in item)
            items.append(item)
        if flow["bytes"] > BIG_FLOW:
            notes.append(f"{BIG_FLOW >> 20}MB가 넘는 연결이라 앞부분만 읽었습니다.")
        if not complete:
            notes.append(f"앞쪽 {DETAIL_MAX >> 20}MB까지만 해석했습니다.")
        return {"flow": flow, "items": items, "limit": limit, "note": " ".join(notes)}

    def body(self, flow_id, n, side):
        """상세 화면의 '본문 저장': (본문, 저장할 이름)."""
        con = self.connect()
        try:
            flow = self.flow_row(con, flow_id)
        finally:
            con.close()
        txs, _ = self.flow_http(flow)
        tx = txs[n - 1]
        return tx.get("resp_body" if side == "resp" else "req_body", b""), body_name(flow_id, n, side, tx)

    def flow_pcap(self, flow_id):
        con = self.connect()
        try:
            self.flow_row(con, flow_id)
            offsets = pi.flow_offsets(con, flow_id)
        finally:
            con.close()
        with tempfile.NamedTemporaryFile(dir=self.tmp, suffix=".pcap", delete=False) as tmp:
            path = Path(tmp.name)
        pi.write_pcap(self.pcap, self.meta, offsets, path)
        return path


# ---------------------------------------------------------------- HTTP 서버

class Opener:
    """pcap을 열어 뷰어를 만든다. 화면에서 다른 pcap을 열면 지금 뷰어를 닫고 새 뷰어로 바꾼다."""

    def __init__(self, tshark, keylog, eager_bodies):
        self.tshark, self.keylog, self.eager_bodies = tshark, keylog, eager_bodies
        self.lock = threading.Lock()
        self.viewers = []  # 지금까지 만든 뷰어(끝낼 때 임시 폴더를 지운다)

    def open(self, pcap, index=None, force=False):
        with self.lock:
            old = Handler.viewer
            if old and old.pcap == pcap and old.status["state"] in ("indexing", "ready") and not force:
                return old  # 이미 열려 있거나 색인을 만드는 중
            viewer = Viewer(pcap, index_path(pcap, index), self.tshark, self.keylog)
            viewer.eager_bodies = self.eager_bodies
            if old:
                old.close()
            self.viewers.append(viewer)
            Handler.viewer = viewer
        threading.Thread(target=viewer.index, args=(force,), daemon=True).start()
        remember_recent(pcap)
        print(f"pcap: {pcap}\n색인 파일: {viewer.db}", flush=True)
        return viewer


class Server(ThreadingHTTPServer):
    # 윈도우의 SO_REUSEADDR는 다른 프로그램이 쓰는 포트도 같이 열어 버린다(뷰어 둘이 한 포트를 나눠 써서
    # 어느 쪽이 답할지 모르게 된다). 윈도우에서는 끄고, 포트를 혼자 쓰겠다고 한다.
    allow_reuse_address = os.name != "nt"

    def server_bind(self):
        if os.name == "nt":
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()


class Handler(BaseHTTPRequestHandler):
    viewer = None
    opener = None
    allowed_hosts = ()

    def log_message(self, *args):
        pass

    def send_bytes(self, data, ctype, code=200, download=None):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        if download:
            self.send_header("Content-Disposition", f"attachment; filename*=UTF-8''{quote(download)}")
        self.end_headers()
        self.wfile.write(data)

    def send_json(self, obj, code=200):
        self.send_bytes(json.dumps(obj, ensure_ascii=False).encode("utf-8"), "application/json; charset=utf-8", code)

    def guard(self):
        """다른 사이트가 이 서버를 몰래 부르지 못하게 Host와 Origin(보낸 페이지)을 확인한다."""
        origin = self.headers.get("Origin")
        if self.headers.get("Host") in self.allowed_hosts and (
                not origin or origin in tuple(f"http://{h}" for h in self.allowed_hosts)):
            return True
        self.send_json({"error": "허용되지 않은 접근입니다."}, 403)
        return False

    def handle_errors(self, work):
        try:
            return work()
        except pq.QueryError as e:
            self.send_json({"error": f"검색식 오류: {e}"}, 400)
        except (KeyError, ValueError, IndexError, TypeError) as e:
            self.send_json({"error": f"요청을 처리하지 못했습니다: {e}"}, 400)
        except sqlite3.Error as e:
            self.send_json({"error": f"검색식을 실행하지 못했습니다: {e}"}, 400)
        except (BrokenPipeError, ConnectionError):
            pass
        except Exception as e:
            self.send_json({"error": f"오류: {e}"}, 500)

    def do_GET(self):
        if self.guard():
            self.handle_errors(self.get)

    def do_POST(self):
        if self.guard():
            self.handle_errors(self.post)

    def get(self):
        url = urlsplit(self.path)
        q = {k: v[0].strip() for k, v in parse_qs(url.query).items() if v[0].strip()}
        v = self.viewer
        if url.path == "/":
            return self.send_bytes((HERE / "pcap_viewer.html").read_bytes(), "text/html; charset=utf-8")
        if url.path == "/api/status":
            if v is None:  # 파일 없이 띄웠다: 화면에서 고른다
                return self.send_json({"state": "empty", "recent": recent_files(), "picker": picker_available()})
            status = dict(v.status)
            status.update(job=v.job, path=str(v.pcap), picker=picker_available())
            if status["state"] == "ready":
                status["summary"] = v.summary()
            return self.send_json(status)
        if v is None:
            return self.send_json({"error": "pcap 파일을 먼저 여세요."}, 409)
        if v.status["state"] != "ready":
            return self.send_json({"error": "아직 색인을 만드는 중입니다."}, 409)
        if url.path == "/api/flows":
            return self.send_json(v.flow_rows(q))
        if url.path == "/api/hosts":
            return self.send_json(v.host_rows(q))
        if url.path == "/api/http":
            return self.send_json(v.http_rows(q))
        if url.path == "/api/files":
            return self.send_json(v.http_rows(q, files=True))
        if url.path == "/api/values":
            return self.send_json(v.values(q))
        if url.path == "/api/keys":
            return self.send_json(v.keys(q))
        if url.path == "/api/presets":
            return self.send_json(v.presets())
        if url.path == "/api/flow":
            return self.send_json(v.detail(int(q["id"])))
        if url.path == "/api/stream":
            return self.send_json(v.stream(int(q["id"]), int(q.get("max", STREAM_BODY))))
        if url.path == "/api/body":
            data, name = v.body(int(q["id"]), int(q["n"]), q["side"])
            return self.send_bytes(data, "application/octet-stream", download=name)
        if url.path == "/api/flow.pcap":
            path = v.flow_pcap(int(q["id"]))
            try:  # 큰 연결도 메모리에 올리지 않도록 파일에서 바로 흘려보낸다
                self.send_response(200)
                self.send_header("Content-Type", "application/vnd.tcpdump.pcap")
                self.send_header("Content-Length", str(path.stat().st_size))
                self.send_header("X-Content-Type-Options", "nosniff")
                name = quote(f"{v.pcap.stem}_flow{q['id']}.pcap")
                self.send_header("Content-Disposition", f"attachment; filename*=UTF-8''{name}")
                self.end_headers()
                with path.open("rb") as f:
                    shutil.copyfileobj(f, self.wfile, 1 << 20)
                return
            finally:
                path.unlink(missing_ok=True)
        self.send_json({"error": "없는 주소입니다."}, 404)

    def post(self):
        v = self.viewer
        # 다른 사이트의 폼 전송을 막는다. "text/plain; x=application/json"처럼 꾸민 것도 걸러지게 형식만 본다
        if self.headers.get_content_type() != "application/json":
            return self.send_json({"error": "없는 주소입니다."}, 404)
        opts = json.loads(self.rfile.read(min(int(self.headers.get("Content-Length", 0)), 4 << 20)) or b"{}")
        if not isinstance(opts, dict):
            raise ValueError("형식이 잘못됐습니다.")
        if self.path in ("/api/pick", "/api/load"):
            try:
                if self.path == "/api/pick":  # 파일 열기 창(고를 때까지 기다린다). 지금 pcap이나 최근 pcap의 폴더에서 연다
                    recent = recent_files()
                    near = v.pcap if v else Path(recent[0]) if recent else None
                    return self.send_json({"path": pick_file(str(near.parent) if near else "")})
                pcap = check_pcap(opts.get("path"))  # 다른 pcap 열기
            except ValueError as e:  # 이유만 짧게 보여준다
                return self.send_json({"error": str(e)}, 400)
            self.opener.open(pcap)
            return self.send_json({"loaded": str(pcap)})
        if v is None:
            return self.send_json({"error": "pcap 파일을 먼저 여세요."}, 409)
        if v.status["state"] != "ready":
            return self.send_json({"error": "아직 색인을 만드는 중입니다."}, 409)
        if self.path == "/api/analyze":
            v.http_parts(opts)  # 검색식 오류는 시작 전에 알린다
            return self.send_json(v.start_job("analyze", v.analyze, opts))
        if self.path == "/api/export":
            v.http_parts(opts)
            return self.send_json(v.start_job("export", v.export, opts))
        if self.path == "/api/extract":
            return self.send_json(v.start_job("extract", v.extract, opts))
        if self.path == "/api/cancel":
            return self.send_json(v.cancel_job())
        if self.path == "/api/open":
            return self.send_json(v.open_folder(str(opts["path"])))
        if self.path == "/api/presets":
            return self.send_json(v.presets(opts))
        self.send_json({"error": "없는 주소입니다."}, 404)


def find_tshark(user_path):
    for cand in (user_path, shutil.which("tshark"), r"C:\Program Files\Wireshark\tshark.exe"):
        if cand and Path(cand).is_file():
            return str(cand)
    return None


def index_path(pcap, user_path):
    """색인 파일 위치. pcap 옆에 쓸 수 없으면 임시 폴더를 쓴다."""
    if user_path:
        return Path(user_path)
    beside = pcap.with_name(pcap.name + ".pvidx")
    if beside.exists() or os.access(pcap.parent, os.W_OK):
        return beside
    return Path(tempfile.gettempdir()) / (pcap.name + ".pvidx")


def main():
    ap = argparse.ArgumentParser(description="대용량 pcap을 연결 목록 → 상세 보기 2단계로 보는 로컬 뷰어")
    ap.add_argument("pcap", nargs="?", help="열 pcap/pcapng 파일. 주지 않으면 화면의 'pcap 열기'로 고른다")
    ap.add_argument("--port", type=int,
                    help=f"뷰어 포트 (기본: {DEFAULT_PORT}. 다른 뷰어가 쓰고 있으면 다음 번호를 쓴다)")
    ap.add_argument("--keylog", help="HTTPS 복호화용 TLS key log 파일 (상세 보기에 적용)")
    ap.add_argument("--tshark", help="tshark 실행 파일 경로")
    ap.add_argument("--index", help="색인 파일 경로 (기본: <pcap>.pvidx)")
    ap.add_argument("--reindex", action="store_true", help="색인을 다시 만든다")
    ap.add_argument("--python-index", action="store_true",
                    help="러스트 색인기(pvindex)가 있어도 파이썬으로 색인한다(속도 비교용)")
    ap.add_argument("--lazy-bodies", action="store_true",
                    help="색인할 때 본문을 미리 읽지 않는다(본문 조건을 쓸 때 읽는다). 러스트 색인기에만 해당")
    ap.add_argument("--no-browser", action="store_true", help="브라우저를 자동으로 열지 않는다")
    args = ap.parse_args()
    if args.python_index:
        os.environ["PCAP_INDEXER"] = "python"
    try:
        pcap = check_pcap(args.pcap) if args.pcap else None
    except ValueError as e:
        sys.exit(str(e))
    tshark = find_tshark(args.tshark)
    if not tshark:
        print("[안내] tshark가 없어 --keylog로 HTTPS를 푸는 기능만 쓸 수 없습니다. 나머지는 모두 됩니다.")

    server = error = None
    for port in [args.port] if args.port else range(DEFAULT_PORT, DEFAULT_PORT + 10):
        try:
            server = Server(("127.0.0.1", port), Handler)
            break
        except OSError as e:
            error = e
    if not server:
        tried = args.port or f"{DEFAULT_PORT}~{DEFAULT_PORT + 9}"
        sys.exit(f"포트 {tried}를 열 수 없습니다({error.strerror or error}). --port로 다른 포트를 지정하세요.")
    port = server.server_address[1]
    if not args.port and port != DEFAULT_PORT:
        print(f"포트 {DEFAULT_PORT}은(는) 다른 뷰어나 프로그램이 쓰고 있어 {port}을(를) 씁니다.")
    Handler.allowed_hosts = (f"127.0.0.1:{port}", f"localhost:{port}")
    opener = Handler.opener = Opener(tshark, args.keylog, not args.lazy_bodies)
    url = f"http://127.0.0.1:{port}/"
    print(f"뷰어 주소: {url}\n끝내려면 이 창을 닫거나 Ctrl+C", flush=True)
    if os.name == "nt" and os.environ.get("PCAP_VIEWER_LAUNCHER"):  # pcap_viewer.bat으로 띄운 창의 제목
        import ctypes
        ctypes.windll.kernel32.SetConsoleTitleW(f"pcap 뷰어 {url} - 이 창을 닫으면 뷰어가 꺼집니다")
    if pcap:
        opener.open(pcap, args.index, args.reindex)
    if not args.no_browser:
        webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        for viewer in opener.viewers:
            shutil.rmtree(viewer.tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
