"""와이어샤크 표시 필터와 비슷한 검색식을 색인(SQLite) 조건으로 바꾼다.

예:
    ip.addr == 10.0.0.5 && tcp.port == 80
    http.response.code >= 500 || http.request.method == POST
    !(ip.src == 192.168.0.0/16) && tls
    http.request.uri contains "login" && response contains "token"

와이어샤크와 다른 점: contains와 문자열 ==는 대소문자를 가리지 않는다. != 는 "어느 쪽도 같지 않다"는 뜻이다.
"""

import ipaddress
import re

from pcap_index import IP_PROTOS, PORT_APPS

TOKEN = re.compile(r"""\s*(?:
    (?P<str>"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*')
  | (?P<op>&&|\|\||==|!=|>=|<=|=|[!<>(){}~,])
  | (?P<word>[^\s()&|!=<>{}~,"']+)
)""", re.X)
WORD_OPS = {"and": "&&", "or": "||", "not": "!", "eq": "==", "ne": "!=", "gt": ">", "ge": ">=", "lt": "<",
            "le": "<=", "contains": "contains", "matches": "matches", "in": "in"}
COMPARE = {"==", "!=", ">", ">=", "<", "<=", "contains", "matches", "~", "in"}

# 이름: (단계, 종류, 열들, 덧붙일 조건).  단계 f=연결, h=HTTP 요청
FIELDS = {}


def _add(names, level, kind, cols, extra=""):
    for name in names.split():
        FIELDS[name] = (level, kind, cols, extra)


_add("ip.addr ipv6.addr addr", "f", "ip", ["f.cip", "f.sip"])
_add("ip.src ipv6.src src", "f", "ip", ["f.cip"])
_add("ip.dst ipv6.dst dst", "f", "ip", ["f.sip"])
_add("port", "f", "int", ["f.cport", "f.sport"])
_add("srcport", "f", "int", ["f.cport"])
_add("dstport", "f", "int", ["f.sport"])
_add("tcp.port", "f", "int", ["f.cport", "f.sport"], "f.proto = 6")
_add("tcp.srcport", "f", "int", ["f.cport"], "f.proto = 6")
_add("tcp.dstport", "f", "int", ["f.sport"], "f.proto = 6")
_add("udp.port", "f", "int", ["f.cport", "f.sport"], "f.proto = 17")
_add("udp.srcport", "f", "int", ["f.cport"], "f.proto = 17")
_add("udp.dstport", "f", "int", ["f.sport"], "f.proto = 17")
_add("proto protocol app", "f", "str", ["f.app"])
_add("bytes size len frame.len", "f", "int", ["f.bytes"])
_add("pkts packets", "f", "int", ["f.pkts"])
_add("duration", "f", "int", ["(f.last - f.first)"])
_add("host", "f", "str", ["f.info"])
_add("tls.sni sni tls.handshake.extensions_server_name", "f", "str", ["f.info"], "f.app = 'TLS'")
_add("http.host", "h", "str", ["h.host"])
_add("http.request.method http.method method", "h", "str", ["h.method"])
_add("http.request.uri http.uri uri", "h", "str", ["h.uri"])
_add("http.request.full_uri http.url url", "h", "str", ["(h.host || h.uri)"])
_add("http.response.code http.status status", "h", "status", ["h.status"])
_add("http.content_type content_type", "h", "str", ["h.resp_type", "h.req_type"])
_add("http.content_length http.response.len", "h", "int", ["h.resp_len"])
_add("http.request.len", "h", "int", ["h.req_len"])
_add("http.file file filename", "h", "str", ["h.fname"])
BARE = {"http.request": ("h", "(h.method != '')"), "http.response": ("h", "(h.status IS NOT NULL)")}
# 본문 검색 대상: 뒤에 contains가 올 때만 이 뜻으로 읽는다
PAYLOAD = {"request": "req", "req": "req", "response": "resp", "resp": "resp", "payload": "any", "frame": "any",
           "data": "any", "tcp": "any", "udp": "any", "http": "any", "body": "any"}
SIZE_SUFFIX = {"k": 1 << 10, "kb": 1 << 10, "m": 1 << 20, "mb": 1 << 20, "g": 1 << 30, "gb": 1 << 30}
# 이름만 써서 찾을 수 있는 프로토콜: 색인기가 연결에 붙이는 이름들(그 밖에는 IP-47 같은 번호 이름)
APP_NAMES = {a.lower() for a in PORT_APPS.values()} | {p.lower() for p in IP_PROTOS.values()}
FIELD_HEADS = {"http", "ip", "ipv6", "tcp", "udp", "tls", "dns", "frame", "req", "resp"}


class QueryError(ValueError):
    pass


def bare_hint(name):
    """항목 이름도 프로토콜 이름도 아닌 낱말 하나만 쓴 경우, 무엇을 찾으려 했을지 짐작해 쓰는 법을 알려 준다."""
    try:
        ipaddress.ip_network(name, strict=False)
        return f"IP만 써서는 찾을 수 없습니다. ip.addr == {name} 처럼 쓰세요."
    except ValueError:
        pass
    if name.isdigit():
        return f"숫자만 써서는 찾을 수 없습니다. 포트라면 port == {name} 처럼 쓰세요."
    if "." in name and name.split(".", 1)[0].lower() in FIELD_HEADS:
        return f"모르는 항목입니다: {name}  (쓸 수 있는 항목은 검색식 칸을 누르거나 ? 도움말에서 보세요)"
    if "." in name:
        return f"주소 이름이면 host contains \"{name}\" 처럼 쓰세요. (낱말만 쓰면 프로토콜 이름으로 읽습니다)"
    return (f"모르는 프로토콜 이름입니다: {name}. 주소(URL)에서 찾으려면 uri contains \"{name}\", "
            f"본문에서 찾으려면 payload contains \"{name}\" 처럼 쓰세요.")


def json_path(key):
    """'a.b.0.c' -> SQLite JSON 경로 글자 '$."a"."b"[0]."c"' (SQL 문자열로 따옴표까지 붙여서)."""
    path = "$" + "".join(f"[{seg}]" if seg.isdigit() else '."%s"' % seg.replace('"', "")
                         for seg in key.split(".") if seg)
    return "'" + path.replace("'", "''") + "'"


def body_expr(name, explode=None):
    """본문 키 이름(req.a.b / resp.a.b)을 값을 꺼내는 SQL로 바꾼다.
    explode=(방향, 배열 경로)면 그 배열 아래의 키는 풀어낸 원소(e)에서 꺼낸다."""
    side, _, key = name.partition(".")
    if side not in ("req", "resp"):
        raise QueryError(f"본문 키는 req. 또는 resp. 로 시작해야 합니다: {name}")
    if explode and explode[0] == side:
        path = explode[1]
        if not path:
            return f"json_extract(e.value, {json_path(key)})"
        if key == path:
            return "e.value"
        if key.startswith(path + "."):
            return f"json_extract(e.value, {json_path(key[len(path) + 1:])})"
    return f"json_extract(b.{side}, {json_path(key)})"


def tokenize(text):
    tokens, pos = [], 0
    while pos < len(text):
        if not text[pos:].strip():
            break
        m = TOKEN.match(text, pos)
        if not m:
            rest = text[pos:].lstrip()
            if rest[:1] in ("&", "|"):
                raise QueryError(f"'{rest[0]}' 하나만은 쓸 수 없습니다. '그리고'는 &&, '또는'은 || 로 씁니다.")
            raise QueryError(f"{pos + 1}번째 글자부터 읽을 수 없습니다: {text[pos:pos + 15]!r}")
        pos = m.end()
        if m.group("str"):
            # \" 와 \' 만 푼다. 정규식의 \. 같은 표기는 그대로 둔다.
            tokens.append(("str", re.sub(r"""\\(["'])""", r"\1", m.group("str")[1:-1])))
        elif m.group("op"):
            tokens.append(("op", "==" if m.group("op") == "=" else m.group("op")))  # = 하나도 같다는 뜻으로 받는다
        else:
            word = m.group("word")
            tokens.append(("op", WORD_OPS[word.lower()]) if word.lower() in WORD_OPS else ("word", word))
    return tokens


class Compiler:
    """ctx: 'flows'(연결 목록·IP별 통계) 또는 'http'(HTTP 요청 목록)."""

    def __init__(self, text, ctx, explode=None, neutral=False):
        self.tokens, self.i, self.ctx = tokenize(text), 0, ctx
        self.params, self.searches = [], []
        self.explode = explode    # (방향, 배열 경로): 그 배열을 행으로 풀어 보는 중
        self.neutral = neutral    # True면 본문 키 조건을 '아직 모름'(NULL)으로 둔다
        self.uses_body = False

    def peek(self):
        return self.tokens[self.i] if self.i < len(self.tokens) else (None, None)

    def take(self):
        token = self.peek()
        self.i += 1
        return token

    def compile(self):
        if not self.tokens:
            return "", [], []
        sql = self.parse_or()
        if self.i < len(self.tokens):
            raise QueryError(f"'{self.peek()[1]}' 앞에 && 나 || 가 필요합니다.")
        return sql, self.params, self.searches

    def parse_or(self):
        parts = [self.parse_and()]
        while self.peek() == ("op", "||"):
            self.take()
            parts.append(self.parse_and())
        return "(" + " OR ".join(parts) + ")" if len(parts) > 1 else parts[0]

    def parse_and(self):
        parts = [self.parse_not()]
        while self.peek() == ("op", "&&"):
            self.take()
            parts.append(self.parse_not())
        return "(" + " AND ".join(parts) + ")" if len(parts) > 1 else parts[0]

    def parse_not(self):
        if self.peek() == ("op", "!"):
            self.take()
            return f"(NOT {self.parse_not()})"
        if self.peek() == ("op", "("):
            self.take()
            sql = self.parse_or()
            if self.take() != ("op", ")"):
                raise QueryError("닫는 괄호 ')'가 빠졌습니다.")
            return sql
        return self.parse_atom()

    def value(self):
        kind, value = self.take()
        if kind not in ("word", "str"):
            raise QueryError("비교할 값이 빠졌습니다.")
        return value

    def parse_atom(self):
        kind, name = self.take()
        if kind is None:
            raise QueryError("식이 중간에 끝났습니다.")
        if kind != "word":
            raise QueryError(f"'{name}' 자리에 항목 이름이 와야 합니다.")
        key = name.lower()
        op = self.peek()[1] if self.peek()[0] == "op" and self.peek()[1] in COMPARE else None
        if key.startswith(("req.", "resp.")) and key not in FIELDS:
            return self.body_atom(name, op)
        if op is None:  # 이름만 쓴 경우
            if key in BARE:
                return self.wrap(*BARE[key])
            if key in FIELDS:
                level, _, cols, extra = FIELDS[key]
                cond = "(" + " OR ".join(f"({c} IS NOT NULL AND {c} != '')" for c in cols) + ")"
                return self.wrap(level, f"({cond} AND {extra})" if extra else cond)
            if key not in APP_NAMES and not re.fullmatch(r"ip-\d+", key):
                raise QueryError(bare_hint(name))
            self.params += [name, {"tcp": 6, "udp": 17, "icmp": 1, "icmpv6": 58}.get(key, -1)]
            return "(f.app = ? COLLATE NOCASE OR f.proto = ?)"
        self.take()
        if key in PAYLOAD and key not in FIELDS:
            if op != "contains":
                raise QueryError(f"'{name}'에는 contains만 쓸 수 있습니다. 예: {name} contains \"글자\"")
            return self.keyword(self.value(), PAYLOAD[key])
        if key not in FIELDS:
            raise QueryError(f"모르는 항목입니다: {name}")
        level, ftype, cols, extra = FIELDS[key]
        if op == "in":
            if self.take() != ("op", "{"):
                raise QueryError("in 뒤에는 {값 값 ...} 을 씁니다.")
            values = []
            while self.peek() != ("op", "}"):
                if self.peek()[0] is None:
                    raise QueryError("닫는 중괄호 '}'가 빠졌습니다.")
                if self.peek() == ("op", ","):
                    self.take()
                    continue
                values.append(self.value())
            self.take()
            if not values:
                raise QueryError("in { } 안에 값이 없습니다.")
            cond = "(" + " OR ".join(self.compare(ftype, cols, "==", v) for v in values) + ")"
        else:
            cond = self.compare(ftype, cols, op, self.value())
        return self.wrap(level, f"({cond} AND {extra})" if extra else cond)

    def compare(self, ftype, cols, op, value):
        if op == "!=":
            return f"(NOT {self.compare(ftype, cols, '==', value)})"
        parts = []
        for col in cols:
            if op == "contains":
                parts.append(f"instr(lower({col}), lower(?)) > 0")
                self.params.append(value)
            elif op in ("matches", "~"):
                try:
                    re.compile(value)
                except re.error as e:
                    raise QueryError(f"정규식이 잘못됐습니다: {e}")
                parts.append(f"{col} REGEXP ?")
                self.params.append(value)
            elif ftype == "ip":
                if op != "==":
                    raise QueryError("IP에는 ==, !=, contains, in 만 쓸 수 있습니다.")
                if "/" in value:
                    try:
                        ipaddress.ip_network(value, strict=False)
                    except ValueError:
                        raise QueryError(f"IP 대역이 잘못됐습니다: {value}")
                    parts.append(f"in_net({col}, ?)")
                    self.params.append(value)
                elif value.endswith("*"):
                    parts.append(f"{col} LIKE ?")
                    self.params.append(value[:-1] + "%")
                else:
                    parts.append(f"{col} = ?")
                    self.params.append(value)
            elif ftype == "status" and op == "==" and re.fullmatch(r"\dxx", value.lower()):
                parts.append(f"{col} / 100 = ?")
                self.params.append(int(value[0]))
            elif ftype in ("int", "status"):
                m = re.fullmatch(r"(\d+(?:\.\d+)?)\s*([a-z]*)", value.lower())
                if not m or (m.group(2) and m.group(2) not in SIZE_SUFFIX):
                    raise QueryError(f"숫자가 와야 합니다: {value}")
                parts.append(f"{col} {'=' if op == '==' else op} ?")
                self.params.append(float(m.group(1)) * SIZE_SUFFIX.get(m.group(2), 1))
            else:
                if op != "==":
                    raise QueryError("글자 항목에는 ==, !=, contains, matches, in 만 쓸 수 있습니다.")
                parts.append(f"{col} = ? COLLATE NOCASE")
                self.params.append(value)
        return "((" + " OR ".join(parts) + ") IS TRUE)"

    def body_atom(self, name, op):
        """본문 키 조건. 예: resp.customer.name contains "김", req.username == admin, resp.amount > 100000"""
        self.uses_body = True
        name = name[:name.index(".")].lower() + name[name.index("."):]
        if op is None:
            values = []
        else:
            self.take()
            if op == "in":
                raise QueryError("본문 키에는 in 을 쓸 수 없습니다. || 로 이어 쓰세요.")
            values = [self.value()]
        if self.neutral:
            return "NULL"
        in_http = self.ctx == "http"
        expr = body_expr(name, self.explode if in_http else None)
        if op is None:
            cond = f"({expr} IS NOT NULL)"
        elif op == "!=":
            cond = f"((CAST({expr} AS TEXT) = ? COLLATE NOCASE) IS NOT TRUE)"
        elif op == "==":
            cond = f"((CAST({expr} AS TEXT) = ? COLLATE NOCASE) IS TRUE)"
        elif op == "contains":
            cond = f"((instr(lower(CAST({expr} AS TEXT)), lower(?)) > 0) IS TRUE)"
        elif op in ("matches", "~"):
            try:
                re.compile(values[0])
            except re.error as e:
                raise QueryError(f"정규식이 잘못됐습니다: {e}")
            cond = f"((CAST({expr} AS TEXT) REGEXP ?) IS TRUE)"
        else:
            try:
                values = [float(values[0])]
            except ValueError:
                raise QueryError(f"크기 비교에는 숫자가 와야 합니다: {values[0]}")
            cond = f"((CAST({expr} AS REAL) {op} ?) IS TRUE)"
        self.params += values
        if in_http:
            return cond
        return f"EXISTS (SELECT 1 FROM http h JOIN bd.body b ON b.id = h.id WHERE h.flow = f.id AND {cond})"

    def keyword(self, text, side):
        if not text:
            raise QueryError("찾을 글자가 비어 있습니다.")
        self.searches.append((text, side))
        sid = len(self.searches) - 1
        return f"kwhit({sid}, 'h', h.id)" if self.ctx == "http" else f"kwhit({sid}, 'f', f.id)"

    def wrap(self, level, cond):
        """HTTP 항목을 연결 목록에서 쓰면 '그런 요청이 하나라도 있는 연결'로 읽는다."""
        if level == "h" and self.ctx != "http":
            return f"EXISTS (SELECT 1 FROM http h WHERE h.flow = f.id AND {cond})"
        return cond


def compile_query(text, ctx, explode=None, neutral=False):
    """검색식을 (SQL 조건, 값들, [(찾을 글자, 방향)], 본문 키를 쓰는지)로 바꾼다. 빈 식이면 조건이 ''."""
    compiler = Compiler(text or "", ctx, explode, neutral)
    sql, params, searches = compiler.compile()
    return sql, params, searches, compiler.uses_body
