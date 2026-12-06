//! pcap/pcapng를 한 번 훑어 연결 단위 색인(SQLite)을 만든다.
//!
//! pcap_index.py의 build_index를 그대로 옮긴 것이라 flows·http·chunks·pmap 표의 내용이 한 건도 다르지 않아야 한다.
//! 연결 번호와 HTTP 줄 번호는 "만들어진 순서"로 매겨지므로, 연결을 내보내는 시점과 순서도 파이썬과 같게 맞춘다.
//! 파일 읽기, 패킷 해석, 색인 파일(SQLite) 쓰기를 스레드 셋이 나눠 맡아 동시에 돈다.
//! meta 표는 파이썬 쪽이 쓴다(표준 출력의 마지막 줄 "M {json}"을 받아서).
//!
//! 본문 저장소 경로를 함께 주면 HTTP 요청·응답의 JSON 본문도 같이 읽어 둔다(body.rs). 연결이 끝날 때마다 그 연결의
//! 패킷을 다시 읽어 이어 붙이는 일을 본문 읽기 스레드들이 맡고, 결과는 또 다른 스레드가 본문 저장소에 쓴다.
//!
//! 사용: pvindex <pcap> <만들 색인 파일> [<만들 본문 저장소>]
//! 환경변수 PVINDEX_SQLITE: 불러 쓸 sqlite3 라이브러리 경로. PVINDEX_STATS: 단계별 걸린 시간을 표준 오류에 적는다.
//!          PVINDEX_WORKERS: 본문 읽기 스레드 수. PVINDEX_FAULT: 시험용으로 본문 읽기를 일부러 실패시킨다(body.rs).
//! 표준 출력: "P <읽은 바이트> <전체> <패킷 수>" 진행 줄, "B {...}" 본문 읽기 결과, "M {...}" 결과,
//!            "E <이유>" 형식 오류(종료 코드 2).
//! 표준 오류: 예상하지 못한 실패(panic)를 "<스레드>: <이유> (<파일>:<줄>)" 한 줄로 적는다. 파이썬 쪽이 실패 이유로 보여 준다.
//!            본문을 읽다 난 실패는 그 연결만 파이썬에게 넘기고 계속하며("B"의 failed), 그 밖의 실패는 0이 아닌 코드로 끝난다.

use std::collections::hash_map::{Entry, RandomState};
use std::collections::{HashMap, VecDeque};
use std::ffi::{c_char, c_int, c_void, CString};
use std::fs::File;
use std::hash::{BuildHasher, BuildHasherDefault, Hash, Hasher};
use std::io::{Read, Seek, SeekFrom, Write};
use std::sync::mpsc::{Receiver, Sender, SyncSender, TryRecvError};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

mod body;

const MAX_PACKET: u32 = 0x400_0000; // 패킷 하나가 이보다 크다고 적혀 있으면 깨진 레코드로 본다
const PMAP_CHUNK: usize = 65536; // 패킷 위치 지도를 이만큼씩 묶어 저장한다
const CHUNK: usize = 4096; // 연결 하나의 패킷 위치를 이만큼 모이면 디스크로 내보낸다
const MAX_LIVE: usize = 300_000; // 동시에 들고 있는 연결이 이보다 많아지면 오래된 것부터 내보낸다
const READ_BLOCK: usize = 512 << 10; // 파일을 이만큼씩 읽는다. CPU 캐시에 들어가는 크기라야 해석이 빠르다(4MB로 하면 해석이 30% 느려진다)
const RESYNC_BLOCK: usize = 8 << 20;
const HEADROOM: usize = 512 << 10; // 읽은 덩어리 앞에 비워 두는 자리(덩어리 경계에 걸친 레코드의 앞부분을 옮겨 붙인다)
const IDLE_SECONDS: f64 = 120.0; // 이 시간 동안 패킷이 없으면 끝난 연결로 본다
const METHODS: [&[u8]; 9] =
    [b"GET ", b"POST ", b"PUT ", b"DELETE ", b"HEAD ", b"OPTIONS ", b"PATCH ", b"CONNECT ", b"TRACE "];

const SCHEMA: &str = "
PRAGMA journal_mode=OFF; PRAGMA synchronous=OFF; PRAGMA cache_size=-32768; PRAGMA temp_store=MEMORY;
CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE flows(id INTEGER PRIMARY KEY, proto INT, app TEXT, cip TEXT, cport INT, sip TEXT, sport INT,
                   first REAL, last REAL, pkts INT, bytes INT, c2s INT, s2c INT, info TEXT, http INT);
CREATE TABLE http(id INTEGER PRIMARY KEY, flow INT, n INT, ts REAL, method TEXT, host TEXT, uri TEXT,
                  path TEXT, req_type TEXT, req_len INT, status INT, resp_type TEXT, resp_len INT, resp_ts REAL,
                  fname TEXT);
CREATE TABLE chunks(flow INT, seq INT, data BLOB, PRIMARY KEY(flow, seq)) WITHOUT ROWID;
CREATE TABLE pmap(seq INTEGER PRIMARY KEY, first INT, offs BLOB, fids BLOB);
BEGIN;
";

// ---------------------------------------------------------------- SQLite (실행할 때 sqlite3 라이브러리를 불러 쓴다)

/// 운영체제의 "라이브러리 불러오기". 링커가 sqlite3를 몰라도 되므로 C 컴파일러 없이 빌드되고,
/// 라이브러리가 없을 때도 오류 창 없이 조용히 실패한다(그러면 파이썬 색인기가 대신 돈다).
#[cfg(windows)]
mod dl {
    use std::ffi::c_void;

    #[link(name = "kernel32")]
    extern "system" {
        fn LoadLibraryW(name: *const u16) -> *mut c_void;
        fn GetProcAddress(lib: *mut c_void, name: *const u8) -> *mut c_void;
    }

    pub const NAMES: &[&str] = &["sqlite3.dll"];

    pub fn open(name: &str) -> *mut c_void {
        let wide: Vec<u16> = name.encode_utf16().chain([0]).collect();
        unsafe { LoadLibraryW(wide.as_ptr()) }
    }

    /// name은 NUL로 끝나야 한다.
    pub fn sym(lib: *mut c_void, name: &[u8]) -> *mut c_void {
        unsafe { GetProcAddress(lib, name.as_ptr()) }
    }
}

#[cfg(not(windows))]
mod dl {
    use std::ffi::{c_char, c_int, c_void, CString};

    extern "C" {
        fn dlopen(name: *const c_char, flag: c_int) -> *mut c_void;
        fn dlsym(lib: *mut c_void, name: *const c_char) -> *mut c_void;
    }

    pub const NAMES: &[&str] = &["libsqlite3.so.0", "libsqlite3.so", "libsqlite3.dylib"];

    pub fn open(name: &str) -> *mut c_void {
        let name = CString::new(name).unwrap();
        unsafe { dlopen(name.as_ptr(), 2) }
    }

    pub fn sym(lib: *mut c_void, name: &[u8]) -> *mut c_void {
        unsafe { dlsym(lib, name.as_ptr() as *const c_char) }
    }
}

macro_rules! sqlite_api {
    ($($field:ident = $name:literal: fn($($arg:ty),*) -> $ret:ty;)*) => {
        struct Api {
            $($field: unsafe extern "C" fn($($arg),*) -> $ret,)*
        }

        impl Api {
            /// 환경변수 PVINDEX_SQLITE에 적힌 파일, 없으면 기본 이름으로 찾는다.
            fn load() -> Option<Api> {
                let named = std::env::var("PVINDEX_SQLITE").ok();
                let lib = named.iter().map(String::as_str).chain(dl::NAMES.iter().copied())
                    .map(dl::open).find(|lib| !lib.is_null())?;
                Some(Api {
                    $($field: {
                        let p = dl::sym(lib, concat!($name, "\0").as_bytes());
                        if p.is_null() {
                            return None;
                        }
                        unsafe { std::mem::transmute::<*mut c_void, unsafe extern "C" fn($($arg),*) -> $ret>(p) }
                    },)*
                })
            }
        }
    };
}

sqlite_api! {
    initialize = "sqlite3_initialize": fn() -> c_int;
    open = "sqlite3_open": fn(*const c_char, *mut *mut c_void) -> c_int;
    close = "sqlite3_close": fn(*mut c_void) -> c_int;
    exec = "sqlite3_exec": fn(*mut c_void, *const c_char, *const c_void, *mut c_void, *mut *mut c_char) -> c_int;
    prepare = "sqlite3_prepare_v2": fn(*mut c_void, *const c_char, c_int, *mut *mut c_void, *mut *const c_char) -> c_int;
    bind_int64 = "sqlite3_bind_int64": fn(*mut c_void, c_int, i64) -> c_int;
    bind_double = "sqlite3_bind_double": fn(*mut c_void, c_int, f64) -> c_int;
    bind_text = "sqlite3_bind_text": fn(*mut c_void, c_int, *const c_char, c_int, isize) -> c_int;
    bind_blob = "sqlite3_bind_blob": fn(*mut c_void, c_int, *const c_void, c_int, isize) -> c_int;
    bind_null = "sqlite3_bind_null": fn(*mut c_void, c_int) -> c_int;
    step = "sqlite3_step": fn(*mut c_void) -> c_int;
    reset = "sqlite3_reset": fn(*mut c_void) -> c_int;
    finalize = "sqlite3_finalize": fn(*mut c_void) -> c_int;
    errmsg = "sqlite3_errmsg": fn(*mut c_void) -> *const c_char;
}

static API: std::sync::OnceLock<Api> = std::sync::OnceLock::new();

fn api() -> &'static Api {
    API.get().expect("sqlite3를 아직 불러오지 않았습니다")
}

struct Db(*mut c_void);

impl Db {
    fn open(path: &str) -> Db {
        let name = CString::new(path).expect("경로에 NUL 문자가 있습니다");
        let mut h = std::ptr::null_mut();
        let rc = unsafe { (api().open)(name.as_ptr(), &mut h) };
        let db = Db(h);
        if rc != 0 {
            panic!("색인 파일을 만들 수 없습니다: {}", db.error());
        }
        db
    }

    fn error(&self) -> String {
        unsafe { std::ffi::CStr::from_ptr((api().errmsg)(self.0)).to_string_lossy().into_owned() }
    }

    fn exec(&self, sql: &str) {
        let sql = CString::new(sql).unwrap();
        let rc = unsafe { (api().exec)(self.0, sql.as_ptr(), std::ptr::null(), std::ptr::null_mut(), std::ptr::null_mut()) };
        if rc != 0 {
            panic!("SQLite 오류: {}", self.error());
        }
    }

    fn prepare(&self, sql: &str) -> Stmt {
        let c = CString::new(sql).unwrap();
        let mut h = std::ptr::null_mut();
        let rc = unsafe { (api().prepare)(self.0, c.as_ptr(), -1, &mut h, std::ptr::null_mut()) };
        if rc != 0 {
            panic!("SQLite 오류: {}", self.error());
        }
        Stmt { h, api: api() }
    }

    fn close(self) {
        if unsafe { (api().close)(self.0) } != 0 {
            panic!("색인 파일을 닫지 못했습니다: {}", self.error());
        }
    }
}

/// 준비해 둔 INSERT 문. 값을 묶고 run()으로 한 줄을 넣는다.
/// 묶은 글자·바이트는 복사하지 않으므로 run()이 끝날 때까지 살아 있어야 한다(같은 함수 안에서만 쓴다).
struct Stmt {
    h: *mut c_void,
    api: &'static Api,
}

impl Stmt {
    fn int(&self, i: c_int, v: i64) {
        unsafe { (self.api.bind_int64)(self.h, i, v) };
    }
    fn opt_int(&self, i: c_int, v: Option<i64>) {
        match v {
            Some(v) => self.int(i, v),
            None => self.null(i),
        }
    }
    fn real(&self, i: c_int, v: f64) {
        unsafe { (self.api.bind_double)(self.h, i, v) };
    }
    fn text(&self, i: c_int, s: &str) {
        unsafe { (self.api.bind_text)(self.h, i, s.as_ptr() as *const c_char, s.len() as c_int, 0) };
    }
    fn blob(&self, i: c_int, b: &[u8]) {
        unsafe { (self.api.bind_blob)(self.h, i, b.as_ptr() as *const c_void, b.len() as c_int, 0) };
    }
    fn null(&self, i: c_int) {
        unsafe { (self.api.bind_null)(self.h, i) };
    }
    fn run(&self) {
        let rc = unsafe { (self.api.step)(self.h) };
        unsafe { (self.api.reset)(self.h) };
        if rc != 101 {
            panic!("SQLite에 쓰지 못했습니다(코드 {rc})");
        }
    }
    fn finalize(&self) {
        unsafe { (self.api.finalize)(self.h) };
    }
}

fn bytes_of<T>(v: &[T]) -> &[u8] {
    // 파이썬 array.tobytes()와 같은 모양(이 CPU의 바이트 순서 그대로)
    unsafe { std::slice::from_raw_parts(v.as_ptr() as *const u8, std::mem::size_of_val(v)) }
}

// ---------------------------------------------------------------- 자료 구조

#[derive(Clone, Copy, PartialEq, Eq)]
struct Addr {
    b: [u8; 16],
    len: u8,
}

impl Addr {
    fn new(raw: &[u8]) -> Addr {
        let mut b = [0u8; 16];
        b[..raw.len()].copy_from_slice(raw);
        Addr { b, len: raw.len() as u8 }
    }
    fn bytes(&self) -> &[u8] {
        &self.b[..self.len as usize]
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Key {
    proto: u8,
    a: Addr,
    ap: u16,
    b: Addr,
    bp: u16,
}

impl Hash for Key {
    fn hash<H: Hasher>(&self, h: &mut H) {
        const K: u64 = 0x9E37_79B9_7F4A_7C15;
        let w = |b: &[u8; 16], i: usize| u64::from_le_bytes(b[i..i + 8].try_into().unwrap());
        let mut x = w(&self.a.b, 0).wrapping_mul(K);
        for v in [w(&self.a.b, 8), w(&self.b.b, 0), w(&self.b.b, 8),
                  (self.ap as u64) << 32 | (self.bp as u64) << 16 | (self.a.len as u64) << 8 | self.proto as u64] {
            x = (x.rotate_left(31) ^ v).wrapping_mul(K);
        }
        h.write_u64(x);
    }
}

/// Key가 이미 섞어 준 값에 실행할 때마다 달라지는 씨앗만 더한다(충돌을 노린 패킷으로 느려지게 만들 수 없게).
#[derive(Default)]
struct KeyHasher(u64);

impl Hasher for KeyHasher {
    fn finish(&self) -> u64 {
        self.0
    }
    fn write(&mut self, _: &[u8]) {
        unreachable!()
    }
    fn write_u64(&mut self, v: u64) {
        let mut x = v ^ seed();
        x ^= x >> 32;
        x = x.wrapping_mul(0xD6E8_FEB8_6659_FD93);
        x ^= x >> 32;
        self.0 = x;
    }
}

fn seed() -> u64 {
    static SEED: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    *SEED.get_or_init(|| RandomState::new().build_hasher().finish())
}

struct HttpRow {
    flow: u32,
    n: Option<u32>,
    ts: f64,
    method: String,
    host: String,
    uri: String,
    path: String,
    req_type: String,
    req_len: Option<i64>,
    status: Option<i64>,
    resp_type: Option<String>,
    resp_len: Option<i64>,
    resp_ts: Option<f64>,
    fname: String,
}

struct Flow {
    id: u32,
    proto: u8,
    cip: Addr,
    cport: u16,
    sip: Addr,
    sport: u16,
    first: f64,
    last: f64,
    pkts: u64,
    bytes: u64,
    c2s: u64,
    s2c: u64,
    app: Option<&'static str>,
    info: Option<String>, // None: 아직 모름, Some(""): 알아봤지만 없음
    offs: Vec<u64>,
    seq: u32,
    pend: Option<VecDeque<HttpRow>>, // 응답을 기다리는 요청들
    nhttp: u32,
    rseq: i64, // 마지막으로 본 요청·응답의 순서번호(재전송을 두 번 세지 않게)
    pseq: i64,
    reqs: Vec<body::Req>, // 색인에 들어간 요청 줄(본문을 읽을 때 짝을 맞춘다)
    sent: u32,            // offs 중 이미 색인에 내보낸 개수(본문을 읽을 연결은 내보낸 뒤에도 들고 있는다)
    keep: bool,           // 첫 패킷부터의 위치를 빠짐없이 들고 있다
}

// ---------------------------------------------------------------- 색인에 쓰기

/// 색인 파일에 쓸 것 하나. 패킷을 읽는 쪽이 만든 순서 그대로 쓰는 쪽에 전해진다(HTTP 줄 번호가 이 순서로 매겨진다).
enum Msg {
    Chunk(u32, u32, Vec<u64>),
    Pmap(Vec<u64>, Vec<u32>),
    Http(HttpRow),
    Flow(Box<Flow>),
}

const BATCH: usize = 512; // 이만큼 모아서 한 번에 넘긴다

/// 패킷을 읽는 쪽이 쥐는 끝. 쓸 것을 모았다가 묶음으로 쓰는 스레드에 넘긴다.
/// 쓰는 쪽이 밀리면 여기서 기다리므로 메모리에 끝없이 쌓이지 않는다.
struct Out {
    tx: SyncSender<Vec<Msg>>,
    batch: Vec<Msg>,
    blocked: Duration, // 쓰는 쪽이 밀려 기다린 시간
}

impl Out {
    fn push(&mut self, msg: Msg) {
        self.batch.push(msg);
        if self.batch.len() >= BATCH {
            self.flush();
        }
    }

    fn flush(&mut self) {
        let batch = std::mem::replace(&mut self.batch, Vec::with_capacity(BATCH));
        let began = Instant::now();
        if !batch.is_empty() && self.tx.send(batch).is_err() {
            std::process::exit(1); // 쓰는 스레드가 죽었다(이유는 그쪽이 표준 오류에 적었다)
        }
        self.blocked += began.elapsed();
    }
}

/// 색인 파일에 쓰는 쪽. 쓰는 스레드 안에서만 쓴다.
struct Sink {
    flow: Stmt,
    pmap: Stmt,
    chunk: Stmt,
    http: Stmt,
}

impl Sink {
    fn chunk(&self, flow: u32, seq: u32, offs: &[u64]) {
        self.chunk.int(1, flow as i64);
        self.chunk.int(2, seq as i64);
        self.chunk.blob(3, bytes_of(offs));
        self.chunk.run();
    }

    fn pmap(&self, offs: &[u64], fids: &[u32]) {
        self.pmap.int(1, offs[0] as i64);
        self.pmap.blob(2, bytes_of(offs));
        self.pmap.blob(3, bytes_of(fids));
        self.pmap.run();
    }

    fn http(&self, r: &HttpRow) {
        let s = &self.http;
        s.int(1, r.flow as i64);
        s.opt_int(2, r.n.map(|n| n as i64));
        s.real(3, r.ts);
        s.text(4, &r.method);
        s.text(5, &r.host);
        s.text(6, &r.uri);
        s.text(7, &r.path);
        s.text(8, &r.req_type);
        s.opt_int(9, r.req_len);
        s.opt_int(10, r.status);
        match &r.resp_type {
            Some(t) => s.text(11, t),
            None => s.null(11),
        }
        s.opt_int(12, r.resp_len);
        match r.resp_ts {
            Some(t) => s.real(13, t),
            None => s.null(13),
        }
        s.text(14, &r.fname);
        s.run();
    }

    /// 끝난 연결을 색인에 쓴다.
    fn finish(&self, fl: Flow) {
        if !fl.offs.is_empty() {
            self.chunk(fl.id, fl.seq, &fl.offs);
        }
        if let Some(pend) = &fl.pend {
            for row in pend {
                self.http(row); // 응답이 없는 요청
            }
        }
        let other;
        let app = match fl.app {
            Some(a) => a,
            None => match ip_proto(fl.proto) {
                Some(a) => a,
                None => {
                    other = format!("IP-{}", fl.proto);
                    &other
                }
            },
        };
        let (cip, sip) = (ip_text(&fl.cip), ip_text(&fl.sip));
        let s = &self.flow;
        s.int(1, fl.id as i64);
        s.int(2, fl.proto as i64);
        s.text(3, app);
        s.text(4, &cip);
        s.int(5, fl.cport as i64);
        s.text(6, &sip);
        s.int(7, fl.sport as i64);
        s.real(8, fl.first);
        s.real(9, fl.last);
        s.int(10, fl.pkts as i64);
        s.int(11, fl.bytes as i64);
        s.int(12, fl.c2s as i64);
        s.int(13, fl.s2c as i64);
        s.text(14, fl.info.as_deref().unwrap_or(""));
        s.int(15, fl.nhttp as i64);
        s.run();
    }
}

/// 쓰는 스레드: 받은 순서대로 색인 파일에 넣고, 다 받으면 색인을 만들고 닫는다.
fn writer(path: String, rx: Receiver<Vec<Msg>>) {
    let db = Db::open(&path);
    db.exec(SCHEMA);
    let sink = Sink {
        flow: db.prepare("INSERT INTO flows VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)"),
        pmap: db.prepare("INSERT INTO pmap(first, offs, fids) VALUES(?,?,?)"),
        chunk: db.prepare("INSERT INTO chunks VALUES(?,?,?)"),
        http: db.prepare("INSERT INTO http(flow,n,ts,method,host,uri,path,req_type,req_len,status,resp_type,                          resp_len,resp_ts,fname) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)"),
    };
    for batch in rx {
        for msg in batch {
            match msg {
                Msg::Chunk(flow, seq, offs) => sink.chunk(flow, seq, &offs),
                Msg::Pmap(offs, fids) => sink.pmap(&offs, &fids),
                Msg::Http(row) => sink.http(&row),
                Msg::Flow(fl) => sink.finish(*fl),
            }
        }
    }
    for stmt in [&sink.flow, &sink.pmap, &sink.chunk, &sink.http] {
        stmt.finalize();
    }
    db.exec("COMMIT; CREATE INDEX http_flow ON http(flow); CREATE INDEX http_host ON http(host);             CREATE INDEX http_ts ON http(ts, id);");
    db.close();
}

fn port_app(port: u16) -> Option<&'static str> {
    Some(match port {
        20 => "FTP-DATA", 21 => "FTP", 22 => "SSH", 23 => "TELNET", 25 => "SMTP", 53 => "DNS", 67 | 68 => "DHCP",
        69 => "TFTP", 80 => "HTTP", 110 => "POP3", 123 => "NTP", 137 => "NBNS", 138 => "NBDS", 139 => "NETBIOS",
        143 => "IMAP", 161 => "SNMP", 389 => "LDAP", 443 => "TLS", 445 => "SMB", 465 => "SMTPS", 514 => "SYSLOG",
        587 => "SMTP", 636 => "LDAPS", 993 => "IMAPS", 995 => "POP3S", 1433 => "MSSQL", 1521 => "ORACLE",
        1883 => "MQTT", 1900 => "SSDP", 3306 => "MYSQL", 3389 => "RDP", 5353 => "MDNS", 5432 => "POSTGRES",
        6379 => "REDIS", 8080 => "HTTP", 8443 => "TLS",
        _ => return None,
    })
}

fn ip_proto(proto: u8) -> Option<&'static str> {
    Some(match proto {
        1 => "ICMP", 2 => "IGMP", 6 => "TCP", 17 => "UDP", 47 => "GRE", 50 => "ESP", 58 => "ICMPv6", 89 => "OSPF",
        132 => "SCTP",
        _ => return None,
    })
}

/// 파이썬 3.12의 ip_text와 같은 글자: IPv4는 점 표기, IPv6는 0이 가장 길게 이어진 곳(둘 이상)을 ::로 줄인다.
fn ip_text(a: &Addr) -> String {
    let b = a.bytes();
    if b.len() == 4 {
        return format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3]);
    }
    let h: Vec<u16> = (0..8).map(|i| (b[2 * i] as u16) << 8 | b[2 * i + 1] as u16).collect();
    let (mut best, mut best_len, mut run, mut run_len) = (0usize, 0usize, 0usize, 0usize);
    for (i, &v) in h.iter().enumerate() {
        if v == 0 {
            if run_len == 0 {
                run = i;
            }
            run_len += 1;
            if run_len > best_len {
                (best, best_len) = (run, run_len);
            }
        } else {
            run_len = 0;
        }
    }
    let hex = |part: &[u16]| part.iter().map(|v| format!("{v:x}")).collect::<Vec<_>>().join(":");
    if best_len > 1 {
        format!("{}::{}", hex(&h[..best]), hex(&h[best + best_len..]))
    } else {
        hex(&h)
    }
}

// ---------------------------------------------------------------- 패킷 해석

struct Dis {
    proto: u8,
    src: Addr,
    dst: Addr,
    sp: u16,
    dp: u16,
    flags: u8,
    seq: u32,
    ps: usize, // 본문 시작
    pe: usize, // 본문 끝
}

#[inline]
fn be16(d: &[u8], i: usize) -> usize {
    (d[i] as usize) << 8 | d[i + 1] as usize
}

#[inline]
fn rd32(d: &[u8], i: usize, le: bool) -> u32 {
    let b: [u8; 4] = d[i..i + 4].try_into().unwrap();
    if le { u32::from_le_bytes(b) } else { u32::from_be_bytes(b) }
}

/// IP 패킷이 아니거나 너무 짧으면 None.
#[inline]
fn dissect(linktype: u32, d: &[u8]) -> Option<Dis> {
    let n = d.len();
    let (et, o);
    match linktype {
        1 => { // 이더넷
            if n < 14 {
                return None;
            }
            let (mut e, mut p) = (be16(d, 12), 14);
            while (e == 0x8100 || e == 0x88A8 || e == 0x9100) && n >= p + 4 { // VLAN
                e = be16(d, p + 2);
                p += 4;
            }
            (et, o) = (e, p);
        }
        113 => { // Linux cooked
            if n < 16 {
                return None;
            }
            (et, o) = (be16(d, 14), 16);
        }
        276 => { // Linux cooked v2
            if n < 20 {
                return None;
            }
            (et, o) = (be16(d, 0), 20);
        }
        101 | 12 | 228 | 229 | 0 | 108 => { // raw IP, loopback
            o = if linktype == 0 || linktype == 108 { 4 } else { 0 };
            if n <= o {
                return None;
            }
            et = match d[o] >> 4 {
                4 => 0x0800,
                6 => 0x86DD,
                _ => 0,
            };
        }
        _ => return None,
    }

    let (mut proto, src, dst, end, mut t, mut frag);
    if et == 0x0800 {
        if n < o + 20 {
            return None;
        }
        proto = d[o + 9];
        src = Addr::new(&d[o + 12..o + 16]);
        dst = Addr::new(&d[o + 16..o + 20]);
        frag = (d[o + 6] as usize & 0x1F) << 8 | d[o + 7] as usize;
        let total = be16(d, o + 2);
        end = if 0 < total && total <= n - o { o + total } else { n }; // 이더넷 패딩 제외
        t = o + (d[o] as usize & 15) * 4;
    } else if et == 0x86DD {
        if n < o + 40 {
            return None;
        }
        proto = d[o + 6];
        src = Addr::new(&d[o + 8..o + 24]);
        dst = Addr::new(&d[o + 24..o + 40]);
        let plen = be16(d, o + 4);
        end = if 0 < plen && plen <= n - o - 40 { o + 40 + plen } else { n };
        t = o + 40;
        frag = 0;
        while matches!(proto, 0 | 43 | 60 | 44) && t + 8 <= n { // 확장 헤더
            if proto == 44 {
                frag = be16(d, t + 2) >> 3;
                proto = d[t];
                t += 8;
            } else {
                let next = t + (d[t + 1] as usize + 1) * 8;
                proto = d[t];
                t = next;
            }
        }
    } else {
        return None;
    }

    let mut r = Dis { proto, src, dst, sp: 0, dp: 0, flags: 0, seq: 0, ps: end, pe: end };
    if frag != 0 { // 조각의 뒷부분은 포트를 알 수 없다
        return Some(r);
    }
    if proto == 6 && t + 20 <= n {
        let start = t + (d[t + 12] as usize >> 4) * 4;
        r.sp = be16(d, t) as u16;
        r.dp = be16(d, t + 2) as u16;
        r.flags = d[t + 13];
        r.seq = rd32(d, t + 4, false);
        r.ps = start.min(end);
    } else if proto == 17 && t + 8 <= n {
        r.sp = be16(d, t) as u16;
        r.dp = be16(d, t + 2) as u16;
        r.ps = (t + 8).min(end);
    } else {
        r.ps = t.min(end);
    }
    Some(r)
}

/// TLS ClientHello에서 접속 도메인(SNI)을 꺼낸다.
fn tls_sni(p: &[u8]) -> Option<String> {
    let g = |i: usize| p.get(i).map(|&v| v as usize);
    if g(5)? != 1 {
        return None;
    }
    let mut pos = 43;
    pos += 1 + g(pos)?;
    pos += 2 + (g(pos)? << 8 | g(pos + 1)?);
    pos += 1 + g(pos)?;
    let end = pos + 2 + (g(pos)? << 8 | g(pos + 1)?);
    pos += 2;
    while pos + 4 <= end {
        let etype = g(pos)? << 8 | g(pos + 1)?;
        let elen = g(pos + 2)? << 8 | g(pos + 3)?;
        if etype == 0 {
            let nlen = g(pos + 7)? << 8 | g(pos + 8)?;
            let (a, b) = ((pos + 9).min(p.len()), (pos + 9 + nlen).min(p.len()));
            return Some(p[a..b].iter().map(|&c| if c < 0x80 { c as char } else { '\u{FFFD}' }).collect());
        }
        pos += 4 + elen;
    }
    None
}

// ---------------------------------------------------------------- 파이썬과 같은 글자 처리

/// raw[:limit].decode("utf-8", "replace")
fn text(raw: &[u8], limit: usize) -> String {
    String::from_utf8_lossy(&raw[..raw.len().min(limit)]).into_owned()
}

/// str.strip(): 파이썬이 공백으로 보는 글자(유니코드 공백 + 0x1c~0x1f)를 양끝에서 뗀다.
fn strip(s: &str) -> &str {
    s.trim_matches(|c: char| {
        matches!(c, '\t'..='\r' | '\x1c'..='\x1f' | ' ' | '\u{85}' | '\u{a0}' | '\u{1680}' | '\u{2000}'..='\u{200a}'
                    | '\u{2028}' | '\u{2029}' | '\u{202f}' | '\u{205f}' | '\u{3000}')
    })
}

/// urllib.parse.unquote(): ASCII 구간의 %XX를 바이트로 바꿔 UTF-8로 읽는다. 잘못된 %는 그대로 둔다.
fn unquote(s: &str) -> String {
    if !s.contains('%') {
        return s.to_string();
    }
    let b = s.as_bytes();
    let (mut out, mut i) = (String::with_capacity(s.len()), 0);
    while i < b.len() {
        let start = i;
        let ascii = b[i] < 0x80;
        while i < b.len() && (b[i] < 0x80) == ascii {
            i += 1;
        }
        if !ascii {
            out.push_str(&s[start..i]);
            continue;
        }
        let mut parts = b[start..i].split(|&c| c == b'%');
        let mut raw = parts.next().unwrap().to_vec();
        for item in parts {
            let hex = |c: u8| (c as char).to_digit(16).map(|v| v as u8);
            match (item.first().copied().and_then(hex), item.get(1).copied().and_then(hex)) {
                (Some(h), Some(l)) => {
                    raw.push(h << 4 | l);
                    raw.extend_from_slice(&item[2..]);
                }
                _ => {
                    raw.push(b'%');
                    raw.extend_from_slice(item);
                }
            }
        }
        out.push_str(&String::from_utf8_lossy(&raw));
    }
    out
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    let n = needle.len();
    if hay.len() < n {
        return None;
    }
    (0..=hay.len() - n).find(|&i| hay[i] == needle[0] && &hay[i..i + n] == needle)
}

/// from 이후에서 "\r\n" + name(대소문자 무시)이 처음 나오는 곳. (그 줄의 시작 위치, 값이 시작하는 위치)
fn find_header(head: &[u8], name: &[u8], from: usize) -> Option<(usize, usize)> {
    let n = name.len() + 2;
    if head.len() < n {
        return None;
    }
    (from..=head.len() - n)
        .find(|&i| head[i] == b'\r' && head[i + 1] == b'\n' && head[i + 2..i + n].eq_ignore_ascii_case(name))
        .map(|i| (i, i + n))
}

fn skip_blank(head: &[u8], mut i: usize) -> usize {
    while i < head.len() && (head[i] == b' ' || head[i] == b'\t') {
        i += 1;
    }
    i
}

fn run_until<'a>(head: &'a [u8], start: usize, stop: &[u8]) -> &'a [u8] {
    let len = head[start..].iter().position(|c| stop.contains(c)).unwrap_or(head.len() - start);
    &head[start..start + len]
}

/// \r\nhost:[ \t]*([^\r\n]*)
fn hdr_host(head: &[u8]) -> Option<&[u8]> {
    let (_, v) = find_header(head, b"host:", 0)?;
    Some(run_until(head, skip_blank(head, v), b"\r\n"))
}

/// \r\ncontent-type:[ \t]*([^\r\n;]*)
fn hdr_ctype(head: &[u8]) -> Option<&[u8]> {
    let (_, v) = find_header(head, b"content-type:", 0)?;
    Some(run_until(head, skip_blank(head, v), b"\r\n;"))
}

/// \r\ncontent-length:[ \t]*(\d+)  숫자가 따라오지 않는 줄은 건너뛰고 다음 줄을 본다.
fn hdr_clen(head: &[u8]) -> Option<i64> {
    let mut from = 0;
    while let Some((at, v)) = find_header(head, b"content-length:", from) {
        let s = skip_blank(head, v);
        let len = head[s..].iter().position(|c| !c.is_ascii_digit()).unwrap_or(head.len() - s);
        if len > 0 {
            return std::str::from_utf8(&head[s..s + len]).ok()?.parse().ok();
        }
        from = at + 1;
    }
    None
}

/// \r\ncontent-disposition:[^\r\n]*?filename\*?=(?:UTF-8'')?"?([^";\r\n]+)
fn hdr_fname(head: &[u8]) -> Option<&[u8]> {
    const STOP: &[u8] = b"\";\r\n";
    let at = |i: usize| head.get(i).copied();
    let mut from = 0;
    while let Some((line, v)) = find_header(head, b"content-disposition:", from) {
        let end = v + run_until(head, v, b"\r\n").len();
        for q in v..end.saturating_sub(7) {
            if !head[q..q + 8].eq_ignore_ascii_case(b"filename") {
                continue;
            }
            let mut e = q + 8;
            if at(e) == Some(b'*') {
                e += 1;
            }
            if at(e) != Some(b'=') {
                continue;
            }
            e += 1;
            // 앞의 UTF-8''와 따옴표는 있으면 떼되, 뗀 뒤 이름이 비면 떼지 않은 것으로 다시 본다(정규식의 되돌아가기와 같다)
            let mut starts = [None, Some(e)];
            if head.len() >= e + 7 && head[e..e + 7].eq_ignore_ascii_case(b"utf-8''") {
                starts[0] = Some(e + 7);
            }
            for s in starts.into_iter().flatten() {
                let s = if at(s) == Some(b'"') { s + 1 } else { s };
                let name = run_until(head, s, STOP);
                if !name.is_empty() {
                    return Some(name);
                }
            }
        }
        from = line + 1;
    }
    None
}

// ---------------------------------------------------------------- 색인 만들기

// 연결 정보는 힙에 따로 둔다. 표 자체가 작아져, 연결이 몰릴 때(스캔·SYN 폭주) 표를 키우는 순간의 메모리가 크게 준다
// ---------------------------------------------------------------- 본문 읽기로 넘기기

const BODY_FLOWS: usize = 400; // 본문 읽기 한 묶음의 연결 수
const BODY_BYTES: u64 = 16 << 20; // 한 묶음의 최대 크기(연결 크기의 합)

/// 패킷을 읽는 쪽이 쥐는 본문 읽기의 끝. 끝난 연결을 묶어 본문 읽기 스레드에 넘긴다.
struct Bodies {
    jobs: SyncSender<body::Batch>,
    recs: SyncSender<Vec<body::Rec>>,
    batch: Vec<body::Job>,
    bytes: u64,
    nulls: Vec<body::Rec>, // 읽지 않고 '읽음'으로만 적을 요청(큰 연결)
    hid: u32,              // 지금까지 색인에 들어간 HTTP 줄 수(= 마지막 줄 번호)
    ng: Option<Arc<body::Ng>>,
    late: u64,             // 앞쪽 패킷 위치를 이미 내보내 여기서 읽지 못한 연결 수
}

impl Bodies {
    /// HTTP 줄 하나가 색인에 들어갈 때 부른다(부르는 순서가 곧 줄 번호).
    fn row(&mut self, fl: &mut Flow, method: &str, uri: &str) {
        self.hid += 1;
        if method.is_empty() { // 요청 없이 응답만 잡힌 줄
            return;
        }
        if fl.bytes > body::BIG_FLOW {
            self.null(self.hid);
            for r in std::mem::take(&mut fl.reqs) {
                self.null(r.hid);
            }
            return;
        }
        let end = uri.char_indices().nth(200).map_or(uri.len(), |(i, _)| i);
        fl.reqs.push(body::Req { hid: self.hid, method: method.into(), uri: uri[..end].into() });
    }

    fn null(&mut self, hid: u32) {
        self.nulls.push((hid, None, None));
        if self.nulls.len() >= 1024 {
            self.flush_nulls();
        }
    }

    fn flush_nulls(&mut self) {
        if !self.nulls.is_empty() && self.recs.send(std::mem::take(&mut self.nulls)).is_err() {
            std::process::exit(1);
        }
    }

    fn send(&mut self) {
        self.bytes = 0;
        let batch = body::Batch { jobs: std::mem::take(&mut self.batch), ng: self.ng.clone() };
        if !batch.jobs.is_empty() && self.jobs.send(batch).is_err() {
            std::process::exit(1);
        }
    }

    /// 연결이 끝날 때: 응답을 못 받은 요청에 줄 번호를 매기고, 본문을 읽을 연결이면 묶음에 넣는다.
    fn finish(&mut self, fl: &mut Flow) {
        if let Some(pend) = fl.pend.take() {
            for row in &pend {
                self.row(fl, &row.method, &row.uri);
            }
            fl.pend = Some(pend);
        }
        if fl.reqs.is_empty() {
            return;
        }
        let reqs = std::mem::take(&mut fl.reqs);
        if fl.bytes > body::BIG_FLOW {
            reqs.iter().for_each(|r| self.null(r.hid));
        } else if !fl.keep {
            self.late += 1;
        } else {
            let tail = fl.offs[fl.sent as usize..].to_vec();
            let offs = std::mem::replace(&mut fl.offs, tail);
            fl.sent = 0;
            self.batch.push(body::Job { cip: fl.cip, cport: fl.cport, offs, reqs });
            self.bytes += fl.bytes;
            if self.batch.len() >= BODY_FLOWS || self.bytes >= BODY_BYTES {
                self.send();
            }
        }
    }
}

/// 본문 저장소에 쓰는 스레드: (요청 번호, 요청 JSON, 응답 JSON)을 받는 대로 넣는다. 넣은 줄 수를 돌려준다.
fn body_writer(path: String, rx: Receiver<Vec<body::Rec>>) -> u64 {
    let db = Db::open(&path);
    db.exec("PRAGMA journal_mode=OFF; PRAGMA synchronous=OFF; PRAGMA cache_size=-16384;              CREATE TABLE body(id INTEGER PRIMARY KEY, req TEXT, resp TEXT); BEGIN;");
    let st = db.prepare("INSERT OR REPLACE INTO body VALUES(?,?,?)");
    let mut n = 0;
    for batch in rx {
        for (id, req, resp) in batch {
            st.int(1, id as i64);
            for (i, v) in [(2, &req), (3, &resp)] {
                match v {
                    Some(t) => st.text(i, t),
                    None => st.null(i),
                }
            }
            st.run();
            n += 1;
        }
    }
    st.finalize();
    db.exec("COMMIT");
    db.close();
    n
}

type Flows = HashMap<Key, Box<Flow>, BuildHasherDefault<KeyHasher>>;

struct Indexer {
    flows: Flows,
    out: Out,
    made: u32,
    count: u64,
    other: u64,
    first_ts: Option<f64>,
    last_ts: f64,
    pm_offs: Vec<u64>, // 패킷 위치 → 연결 번호 지도(파일 순서)
    pm_fids: Vec<u32>,
    size: u64,
    reported: Instant,
    body: Option<Bodies>,
}

impl Indexer {
    /// 끝난 연결을 색인(과 본문 읽기)에 넘긴다.
    fn finish(&mut self, mut fl: Box<Flow>) {
        if let Some(b) = self.body.as_mut() {
            b.finish(&mut fl);
        }
        if fl.sent > 0 { // 이미 내보낸 위치는 빼고 남은 것만 마지막 묶음으로 쓴다
            fl.offs.drain(..fl.sent as usize);
            fl.sent = 0;
        }
        self.out.push(Msg::Flow(fl));
    }

    /// pcapng의 섹션·인터페이스 표가 바뀌면 본문 읽기 쪽이 쓸 사본을 새로 만든다.
    fn set_ng(&mut self, m: &Meta) {
        if let Some(b) = self.body.as_mut() {
            b.ng = Some(Arc::new(body::Ng { starts: m.section_starts.clone(), sections: m.sections.clone(),
                                            interfaces: m.interfaces.clone(), le: m.le }));
        }
    }

    fn progress(&mut self, off: u64, force: bool) {
        if force || self.reported.elapsed().as_millis() >= 200 {
            self.reported = Instant::now();
            println!("P {} {} {}", off, self.size, self.count);
        }
    }

    /// 한동안 조용한 연결은 끝난 것으로 보고 내보낸다. 그래도 너무 많으면 가장 오래 조용했던 것부터 절반만 남긴다.
    /// 내보내는 순서는 파이썬 dict의 순서(= 연결이 만들어진 순서)와 같아야 HTTP 줄 번호가 같아진다.
    fn evict(&mut self, ts: f64) {
        self.drop_flows(|fl| ts - fl.last > IDLE_SECONDS);
        if self.flows.len() > MAX_LIVE {
            let mut lasts: Vec<f64> = self.flows.values().map(|fl| fl.last).collect();
            lasts.sort_unstable_by(f64::total_cmp);
            let cut = lasts[self.flows.len() - MAX_LIVE / 2];
            self.drop_flows(|fl| fl.last < cut);
        }
    }

    fn drop_flows(&mut self, gone: impl Fn(&Flow) -> bool) {
        let mut keys: Vec<(u32, Key)> = self.flows.iter().filter(|(_, fl)| gone(fl)).map(|(k, fl)| (fl.id, *k)).collect();
        keys.sort_unstable_by_key(|k| k.0);
        for (_, key) in keys {
            let fl = self.flows.remove(&key).unwrap();
            self.finish(fl);
        }
    }

    fn send_pmap(&mut self) {
        let offs = std::mem::replace(&mut self.pm_offs, Vec::with_capacity(PMAP_CHUNK));
        let fids = std::mem::replace(&mut self.pm_fids, Vec::with_capacity(PMAP_CHUNK));
        self.out.push(Msg::Pmap(offs, fids));
    }

    fn packet(&mut self, off: u64, ts: f64, wirelen: u32, linktype: u32, data: &[u8]) {
        self.count += 1;
        if self.first_ts.is_none() {
            self.first_ts = Some(ts);
        }
        self.last_ts = ts;
        if self.count % 50000 == 0 {
            self.progress(off, false);
            if self.count % 200000 == 0 {
                self.evict(ts);
            }
        }
        if self.pm_offs.len() >= PMAP_CHUNK {
            self.send_pmap();
        }
        self.pm_offs.push(off);
        let Some(r) = dissect(linktype, data) else {
            self.other += 1;
            self.pm_fids.push(0);
            return;
        };
        // 양방향이 같은 열쇠가 되도록 주소가 작은 쪽을 앞에 둔다
        let forward = r.src.bytes() < r.dst.bytes() || (r.src == r.dst && r.sp <= r.dp);
        let key = if forward {
            Key { proto: r.proto, a: r.src, ap: r.sp, b: r.dst, bp: r.dp }
        } else {
            Key { proto: r.proto, a: r.dst, ap: r.dp, b: r.src, bp: r.sp }
        };
        let (out, body) = (&mut self.out, &mut self.body);
        let fl = match self.flows.entry(key) {
            Entry::Occupied(e) => e.into_mut(),
            Entry::Vacant(e) => {
                // 먼저 보낸 쪽을 클라이언트로 본다. SYN+ACK로 시작했거나, 연결 중간부터 잡혀
                // 잘 알려진 포트가 출발지면 뒤집는다.
                let swap = if r.proto == 6 && r.flags & 2 != 0 {
                    r.flags & 0x12 == 0x12
                } else {
                    (port_app(r.sp).is_some() && port_app(r.dp).is_none()) || (r.sp < 1024 && r.dp >= 1024)
                };
                let (a, ap, b, bp) = if swap { (r.dst, r.dp, r.src, r.sp) } else { (r.src, r.sp, r.dst, r.dp) };
                self.made += 1;
                e.insert(Box::new(Flow {
                    id: self.made, proto: r.proto, cip: a, cport: ap, sip: b, sport: bp, first: ts, last: ts,
                    pkts: 0, bytes: 0, c2s: 0, s2c: 0, app: port_app(bp).or(port_app(ap)), info: None,
                    offs: Vec::new(), seq: 0, pend: None, nhttp: 0, rseq: -1, pseq: -1,
                    reqs: Vec::new(), sent: 0, keep: r.proto == 6 && body.is_some(),
                }))
            }
        };
        self.pm_fids.push(fl.id);
        fl.last = ts;
        fl.pkts += 1;
        fl.bytes += wirelen as u64;
        fl.offs.push(off);
        if fl.offs.len() - fl.sent as usize >= CHUNK {
            out.push(Msg::Chunk(fl.id, fl.seq, fl.offs[fl.sent as usize..].to_vec()));
            fl.seq += 1;
            // 본문을 읽을 수 있는 연결(HTTP 요청이 있고 너무 크지 않은 것)만 패킷 위치를 끝까지 들고 있는다
            if fl.keep && fl.nhttp > 0 && fl.bytes <= body::BIG_FLOW {
                fl.sent = fl.offs.len() as u32;
            } else {
                fl.keep = false;
                if fl.sent > 0 {
                    fl.offs = Vec::with_capacity(CHUNK);
                } else {
                    fl.offs.clear();
                }
                fl.sent = 0;
            }
        }
        if r.pe <= r.ps {
            return;
        }
        let c2s = r.src == fl.cip && r.sp == fl.cport;
        if c2s {
            fl.c2s += (r.pe - r.ps) as u64;
        } else {
            fl.s2c += (r.pe - r.ps) as u64;
        }
        if r.proto != 6 {
            return;
        }
        let b0 = data[r.ps];
        let seq = r.seq as i64;
        if matches!(b0, b'G' | b'P' | b'D' | b'H' | b'O' | b'C' | b'T') { // 'H'는 HEAD와 응답(HTTP/1.x) 둘 다
            let p = &data[r.ps..r.pe];
            let head_of = |p: &'_ [u8]| find(p, b"\r\n\r\n").map_or(p.len(), |i| i + 2);
            if p.starts_with(b"HTTP/1.") {
                if fl.pseq == seq { // 재전송
                    return;
                }
                fl.pseq = seq;
                let head = &p[..head_of(p)];
                let code = &p[p.len().min(9)..p.len().min(12)];
                let status = if !code.is_empty() && code.iter().all(u8::is_ascii_digit) {
                    Some(code.iter().fold(0i64, |v, &c| v * 10 + (c - b'0') as i64))
                } else {
                    None
                };
                let mut row = fl.pend.as_mut().and_then(|q| q.pop_front()).unwrap_or_else(|| HttpRow {
                    // 요청이 캡처에 없는 응답
                    flow: fl.id, n: None, ts, method: String::new(), host: fl.info.clone().unwrap_or_default(),
                    uri: String::new(), path: String::new(), req_type: String::new(), req_len: None, status: None,
                    resp_type: None, resp_len: None, resp_ts: None, fname: String::new(),
                });
                row.status = status;
                row.resp_type = Some(hdr_ctype(head).map(|v| strip(&text(v, 200)).to_string()).unwrap_or_default());
                row.resp_len = hdr_clen(head);
                row.resp_ts = Some(ts);
                row.fname = hdr_fname(head).map(|v| strip(&unquote(&text(v, 300))).to_string()).unwrap_or_default();
                if let Some(b) = body.as_mut() {
                    b.row(fl, &row.method, &row.uri);
                }
                out.push(Msg::Http(row));
            } else if METHODS.iter().any(|m| p.starts_with(m)) {
                // 파이썬의 p[:p.find(b"\r\n")]: 줄 끝이 없으면 마지막 한 바이트를 뺀 것이 된다
                let line = &p[..find(p, b"\r\n").unwrap_or(p.len() - 1)];
                let mut parts = line.split(|&c| c == b' ');
                let (Some(method), Some(target), Some(version), None) =
                    (parts.next(), parts.next(), parts.next(), parts.next()) else { return };
                if !version.starts_with(b"HTTP/") || fl.rseq == seq {
                    return;
                }
                fl.rseq = seq;
                if !c2s && fl.nhttp == 0 { // 방향 추정이 틀렸으면 바로잡는다
                    std::mem::swap(&mut fl.cip, &mut fl.sip);
                    std::mem::swap(&mut fl.cport, &mut fl.sport);
                    std::mem::swap(&mut fl.c2s, &mut fl.s2c);
                }
                let head = &p[..head_of(p)];
                let host = hdr_host(head).map(|v| strip(&text(v, 255)).to_lowercase()).unwrap_or_default();
                let uri = text(target, 2000);
                fl.nhttp += 1;
                fl.app = Some("HTTP");
                if fl.info.as_deref().map_or(true, str::is_empty) {
                    fl.info = Some(host.clone());
                }
                let row = HttpRow {
                    flow: fl.id, n: Some(fl.nhttp), ts, method: text(method, 10), host,
                    path: uri.split('?').next().unwrap().to_string(), uri,
                    req_type: hdr_ctype(head).map(|v| strip(&text(v, 200)).to_string()).unwrap_or_default(),
                    req_len: hdr_clen(head), status: None, resp_type: None, resp_len: None, resp_ts: None,
                    fname: String::new(),
                };
                fl.pend.get_or_insert_with(VecDeque::new).push_back(row);
            }
        } else if b0 == 0x16 && fl.info.is_none() && c2s && data.get(r.ps + 1) == Some(&3) {
            fl.app = Some("TLS");
            fl.info = Some(tls_sni(&data[r.ps..r.pe]).unwrap_or_default());
        }
    }
}

// ---------------------------------------------------------------- 캡처 파일 읽기

struct Meta {
    pcapng: bool,
    le: bool,
    div: f64,
    linktype: Option<u32>,
    limit: u32,
    interfaces: Vec<(u32, f64)>,
    base: usize,
    section_starts: Vec<u64>,
    sections: Vec<(usize, bool)>,
    read_to: u64,
    breaks: u64,
    skipped: u64,
}

fn read_some(f: &mut File, buf: &mut [u8]) -> usize {
    let mut got = 0;
    while got < buf.len() {
        match f.read(&mut buf[got..]) {
            Ok(0) => break,
            Ok(n) => got += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => panic!("파일을 읽지 못했습니다: {e}"),
        }
    }
    got
}

fn read_at(f: &mut File, pos: u64, buf: &mut [u8]) -> usize {
    f.seek(SeekFrom::Start(pos)).expect("seek");
    read_some(f, buf)
}

/// 읽는 스레드: 파일을 앞에서 뒤로 READ_BLOCK씩 읽어 넘긴다. 덩어리는 버퍼의 HEADROOM 뒤에 담는다.
/// (위치, 세대) 명령을 받으면 그 위치부터 다시 읽고, 넘기는 덩어리마다 세대를 붙여 옛 덩어리와 구분한다.
/// READ_BLOCK보다 짧은 덩어리는 파일 끝이라는 뜻이고, 그 뒤로는 다음 명령을 기다린다.
fn reader(mut f: File, cmd: Receiver<(u64, u64)>, data: SyncSender<(u64, Vec<u8>, usize)>, spare: Receiver<Vec<u8>>) {
    let (mut gen, mut idle) = (0, true);
    loop {
        let order = if idle {
            match cmd.recv() {
                Ok(order) => Some(order),
                Err(_) => return,
            }
        } else {
            match cmd.try_recv() {
                Ok(order) => Some(order),
                Err(TryRecvError::Empty) => None,
                Err(TryRecvError::Disconnected) => return,
            }
        };
        if let Some((pos, new)) = order {
            f.seek(SeekFrom::Start(pos)).expect("seek");
            (gen, idle) = (new, false);
            continue;
        }
        let mut buf = spare.try_recv().unwrap_or_else(|_| vec![0u8; HEADROOM + READ_BLOCK]);
        let got = read_some(&mut f, &mut buf[HEADROOM..]);
        idle = got < READ_BLOCK;
        if data.send((gen, buf, HEADROOM + got)).is_err() {
            return;
        }
    }
}

/// 읽는 스레드가 넘긴 덩어리를 이어 받아, 지금 위치에서 n바이트를 조각 그대로 내준다(파일을 순서대로 읽는 것과 같다).
struct Seq {
    f: File, // 깨진 자리 뒤를 찾을 때 쓰는 따로 연 파일
    cmd: Sender<(u64, u64)>,
    data: Receiver<(u64, Vec<u8>, usize)>,
    spare: Sender<Vec<u8>>, // 다 쓴 버퍼를 읽는 스레드에 돌려준다
    gen: u64,
    eof: bool,
    buf: Vec<u8>, // buf[lo..hi]가 아직 안 쓴 부분
    lo: usize,
    hi: usize,
    at: u64, // buf[lo]의 파일 내 위치
    starved: Duration, // 읽는 쪽을 기다린 시간
}

impl Seq {
    fn pos(&self) -> u64 {
        self.at
    }

    fn skip(&mut self, n: usize) {
        self.lo += n;
        self.at += n as u64;
    }

    /// 지금 위치에서 n바이트가 버퍼에 있게 한다. 파일 끝이면 있는 만큼만. 쓸 수 있는 크기를 돌려준다.
    fn avail(&mut self, n: usize) -> usize {
        while self.hi - self.lo < n && !self.eof {
            let began = Instant::now();
            let (gen, mut next, end) = self.data.recv().expect("파일을 읽는 스레드가 멈췄습니다");
            self.starved += began.elapsed();
            if gen != self.gen { // 위치를 옮기기 전에 읽어 둔 덩어리
                self.spare.send(next).ok();
                continue;
            }
            self.eof = end - HEADROOM < READ_BLOCK;
            let left = self.hi - self.lo;
            if left <= HEADROOM { // 남은 조각을 새 덩어리 앞자리로 옮겨 붙인다(큰 복사가 없다)
                next[HEADROOM - left..HEADROOM].copy_from_slice(&self.buf[self.lo..self.hi]);
                (self.lo, self.hi) = (HEADROOM - left, end);
            } else { // 덩어리 여러 개에 걸친 아주 큰 레코드: 이어 붙인 버퍼를 새로 만든다
                let mut joined = Vec::with_capacity(left + end - HEADROOM);
                joined.extend_from_slice(&self.buf[self.lo..self.hi]);
                joined.extend_from_slice(&next[HEADROOM..end]);
                self.spare.send(next).ok();
                (self.lo, self.hi) = (0, joined.len());
                next = joined;
            }
            let old = std::mem::replace(&mut self.buf, next);
            if old.len() == HEADROOM + READ_BLOCK {
                self.spare.send(old).ok();
            }
        }
        n.min(self.hi - self.lo)
    }

    fn seek(&mut self, pos: u64) {
        self.gen += 1;
        self.cmd.send((pos, self.gen)).expect("파일을 읽는 스레드가 멈췄습니다");
        (self.lo, self.hi, self.at, self.eof) = (0, 0, pos, false);
    }
}

/// 깨진 자리(pos) 뒤에서 다시 맞는 pcap 레코드 머리말을 찾는다. 찾으면 그 위치, 끝까지 없으면 None.
/// 마지막으로 읽은 패킷과 시각이 가깝고(1시간 전~7일 뒤) 크기가 말이 되며, 그다음 레코드도 맞아야 인정한다.
fn resync_pcap(f: &mut File, size: u64, pos: u64, m: &Meta, last_sec: u32) -> Option<u64> {
    let (lo, hi) = ((last_sec as u64).saturating_sub(3600), last_sec as u64 + 7 * 86400);
    let plausible = |b: &[u8]| -> Option<usize> {
        let sec = rd32(b, 0, m.le) as u64;
        if sec < lo || sec > hi {
            return None;
        }
        let (frac, cap, wire) = (rd32(b, 4, m.le), rd32(b, 8, m.le), rd32(b, 12, m.le));
        ((frac as f64) < m.div && 0 < cap && cap <= m.limit && cap <= wire && wire <= MAX_PACKET).then_some(cap as usize)
    };
    let (mut start, mut next, mut buf) = (pos + 1, pos + 1, Vec::new());
    loop {
        let old = buf.len();
        buf.resize(old + RESYNC_BLOCK, 0);
        let got = read_at(f, next, &mut buf[old..]);
        buf.truncate(old + got);
        if got == 0 {
            return None;
        }
        next += got as u64;
        for i in 0..(buf.len() + 1).saturating_sub(16) {
            let Some(cap) = plausible(&buf[i..i + 16]) else { continue };
            let nxt = i + 16 + cap;
            let ok = if nxt + 16 <= buf.len() {
                plausible(&buf[nxt..nxt + 16]).is_some()
            } else { // 다음 레코드가 이 덩어리 밖에 있으면 파일에서 직접 본다(파일 끝과 딱 맞아도 인정)
                let at = start + nxt as u64;
                let mut head = [0u8; 16];
                at >= size || (read_at(f, at, &mut head) == 16 && plausible(&head).is_some())
            };
            if ok {
                return Some(start + i as u64);
            }
        }
        let cut = buf.len() - buf.len().min(15);
        buf.drain(..cut);
        start += cut as u64;
    }
}

/// pcapng의 깨진 자리 뒤에서 다음 패킷 블록을 찾는다. 블록 앞뒤에 적힌 길이가 서로 같아야 인정한다.
fn resync_ng(f: &mut File, pos: u64, le: bool) -> Option<u64> {
    let (mut start, mut next, mut buf) = (pos + 1, pos + 1, Vec::new());
    loop {
        let old = buf.len();
        buf.resize(old + RESYNC_BLOCK, 0);
        let got = read_at(f, next, &mut buf[old..]);
        buf.truncate(old + got);
        if got == 0 {
            return None;
        }
        next += got as u64;
        for j in 0..(buf.len() + 1).saturating_sub(8) {
            if rd32(&buf, j, le) != 6 {
                continue;
            }
            let length = rd32(&buf, j + 4, le);
            if !(32..=MAX_PACKET).contains(&length) || length % 4 != 0 {
                continue;
            }
            let k = j + length as usize - 4;
            let trail = if k + 4 <= buf.len() {
                Some(rd32(&buf, k, le))
            } else {
                let mut t = [0u8; 4];
                (read_at(f, start + k as u64, &mut t) == 4).then(|| rd32(&t, 0, le))
            };
            if trail == Some(length) {
                return Some(start + j as u64);
            }
        }
        let cut = buf.len() - buf.len().min(7);
        buf.drain(..cut);
        start += cut as u64;
    }
}

fn scan_pcap(s: &mut Seq, size: u64, m: &mut Meta, ix: &mut Indexer) {
    let linktype = m.linktype.unwrap();
    let mut last_sec: Option<u32> = None;
    loop {
        if s.avail(16) < 16 {
            m.read_to = s.pos();
            return;
        }
        let h = &s.buf[s.lo..s.lo + 16];
        let (sec, frac, caplen, wirelen) = (rd32(h, 0, m.le), rd32(h, 4, m.le), rd32(h, 8, m.le), rd32(h, 12, m.le));
        if caplen > m.limit || (sec == 0 && caplen == 0) { // 깨진 레코드(크기가 터무니없거나 0으로 채워진 구멍)
            let pos = s.pos();
            let found = last_sec.and_then(|last| resync_pcap(&mut s.f, size, pos, m, last));
            let Some(new) = found else {
                m.read_to = pos;
                return;
            };
            m.breaks += 1;
            m.skipped += new - pos;
            s.seek(new);
            continue;
        }
        let need = 16 + caplen as usize;
        if s.avail(need) < need { // 마지막 패킷이 잘렸다
            m.read_to = s.pos();
            return;
        }
        last_sec = Some(sec);
        ix.packet(s.pos(), sec as f64 + frac as f64 / m.div, wirelen, linktype, &s.buf[s.lo + 16..s.lo + need]);
        s.skip(need);
    }
}

fn scan_pcapng(s: &mut Seq, m: &mut Meta, ix: &mut Indexer) {
    let mut pos = 0u64;
    loop {
        if s.avail(8) < 8 {
            m.read_to = pos;
            return;
        }
        let head: [u8; 8] = s.buf[s.lo..s.lo + 8].try_into().unwrap();
        s.skip(8);
        let (mut btype, mut length) = (0, 0);
        if head[..4] == [0x0a, 0x0d, 0x0d, 0x0a] { // 섹션 머리말: 바이트 순서를 먼저 확인
            let n = s.avail(4);
            let bom = &s.buf[s.lo..s.lo + n];
            let le = if bom == [0x4d, 0x3c, 0x2b, 0x1a] { Some(true) } else if bom == [0x1a, 0x2b, 0x3c, 0x4d] { Some(false) } else { None };
            s.skip(n);
            let len = le.map_or(0, |le| rd32(&head, 4, le));
            if let (Some(le), true) = (le, (28..=MAX_PACKET).contains(&len) && len % 4 == 0) {
                // 파일을 이어 붙이면 섹션이 여럿 생긴다. 인터페이스 번호가 섹션마다 다시 시작하므로 시작 위치를 적어 둔다
                m.le = le;
                m.base = m.interfaces.len();
                m.section_starts.push(pos);
                m.sections.push((m.base, le));
                ix.set_ng(m);
                let mut left = len as usize - 12;
                while left > 0 {
                    let n = s.avail(left.min(READ_BLOCK));
                    if n == 0 {
                        break;
                    }
                    s.skip(n);
                    left -= n;
                }
                pos += len as u64;
                continue;
            }
        } else {
            (btype, length) = (rd32(&head, 0, m.le), rd32(&head, 4, m.le));
        }
        let need = length as usize - 8.min(length as usize);
        let mut valid = false;
        if (12..=MAX_PACKET).contains(&length) && length % 4 == 0 {
            if s.avail(need) < need { // 파일 끝에서 잘렸다
                m.read_to = pos;
                return;
            }
            valid = rd32(&s.buf, s.lo + need - 4, m.le) == length; // 앞뒤 길이가 다르면 깨진 블록
        }
        if !valid {
            let found = if m.sections.is_empty() { None } else { resync_ng(&mut s.f, pos, m.le) };
            let Some(new) = found else {
                m.read_to = pos;
                return;
            };
            m.breaks += 1;
            m.skipped += new - pos;
            s.seek(new);
            pos = new;
            continue;
        }
        let body = &s.buf[s.lo..s.lo + need];
        if btype == 1 && body.len() >= 8 { // 인터페이스 설명
            let linktype = if m.le { u16::from_le_bytes([body[0], body[1]]) } else { u16::from_be_bytes([body[0], body[1]]) } as u32;
            let rd16 = |i: usize| if m.le { u16::from_le_bytes([body[i], body[i + 1]]) } else { u16::from_be_bytes([body[i], body[i + 1]]) } as usize;
            let (mut div, mut p, end) = (1e6, 8, body.len() - 4);
            while p + 4 <= end {
                let (code, len) = (rd16(p), rd16(p + 2));
                if code == 0 {
                    break;
                }
                if code == 9 && len >= 1 { // if_tsresol
                    let v = body[p + 4];
                    div = if v & 0x80 != 0 { 2f64.powi((v & 0x7F) as i32) } else { format!("1e{v}").parse().unwrap() };
                }
                p += 4 + ((len + 3) & !3);
            }
            m.interfaces.push((linktype, div));
            ix.set_ng(m);
            if m.linktype.is_none() {
                m.linktype = Some(linktype);
            }
        } else if btype == 6 && body.len() >= 24 { // 패킷
            let iface = rd32(body, 0, m.le) as usize + m.base; // 섹션마다 인터페이스 번호가 0부터 다시 시작한다
            if let Some(&(linktype, div)) = m.interfaces.get(iface) {
                let ts = ((rd32(body, 4, m.le) as u64) << 32 | rd32(body, 8, m.le) as u64) as f64 / div;
                let caplen = rd32(body, 12, m.le) as usize;
                ix.packet(pos, ts, rd32(body, 16, m.le), linktype, &body[20..(20 + caplen).min(body.len())]);
            }
        }
        s.skip(need);
        pos += length as u64;
    }
}

// ---------------------------------------------------------------- 실행

fn fail(code: &str) -> ! {
    println!("E {code}");
    std::process::exit(2);
}

fn py_float(v: f64) -> String {
    format!("{v:?}") // 다시 읽으면 같은 값이 되는 가장 짧은 표기. 정수 값도 "1000000.0"처럼 실수로 적힌다
}

/// 실패(panic)를 표준 오류에 한 줄로 적는다. 한 번에 써서 다른 스레드가 쓰는 진행 줄과 섞이지 않게 한다.
fn report_panics() {
    std::panic::set_hook(Box::new(|info| {
        let payload = info.payload();
        let msg = payload.downcast_ref::<&str>().map(|s| s.to_string())
            .or_else(|| payload.downcast_ref::<String>().cloned()).unwrap_or_else(|| "알 수 없는 실패".into());
        let at = info.location().map_or(String::new(), |l| format!(" ({}:{})", l.file(), l.line()));
        let thread = std::thread::current();
        let line = format!("{}: {}{at}\n", thread.name().unwrap_or("?"), msg.replace(['\r', '\n'], " "));
        let _ = std::io::stderr().write_all(line.as_bytes());
    }));
}

fn main() {
    report_panics();
    let args: Vec<_> = std::env::args_os().collect();
    if args.len() == 4 && args[1] == "--selftest" { // 파이썬과 결과를 견줘 보는 시험용
        body::selftest(args[2].to_str().unwrap(), args[3].to_str().unwrap());
        return;
    }
    if args.len() != 3 && args.len() != 4 {
        eprintln!("사용: pvindex <pcap> <만들 색인 파일> [<만들 본문 저장소>]");
        std::process::exit(64);
    }
    let out_path = args[2].to_str().expect("색인 경로를 읽을 수 없습니다");
    let body_path = args.get(3).map(|p| p.to_str().expect("본문 저장소 경로를 읽을 수 없습니다").to_string());

    let began = Instant::now();
    let mut open = std::fs::OpenOptions::new();
    open.read(true);
    #[cfg(windows)]
    std::os::windows::fs::OpenOptionsExt::custom_flags(&mut open, 0x0800_0000); // 앞에서 뒤로 읽는다고 알려 준다
    let mut f = open.open(&args[1]).unwrap_or_else(|e| panic!("파일을 열 수 없습니다: {e}"));
    let size = f.metadata().expect("파일 정보를 읽을 수 없습니다").len();

    // 파일 형식 알아내기
    let mut m = Meta {
        pcapng: false, le: true, div: 1e6, linktype: None, limit: 0, interfaces: Vec::new(), base: 0,
        section_starts: Vec::new(), sections: Vec::new(), read_to: 0, breaks: 0, skipped: 0,
    };
    let mut magic = [0u8; 4];
    let got = read_some(&mut f, &mut magic);
    if got == 4 && magic == [0x0a, 0x0d, 0x0d, 0x0a] {
        m.pcapng = true;
    } else {
        (m.le, m.div) = match (got, magic) {
            (4, [0xd4, 0xc3, 0xb2, 0xa1]) => (true, 1e6),
            (4, [0xa1, 0xb2, 0xc3, 0xd4]) => (false, 1e6),
            (4, [0x4d, 0x3c, 0xb2, 0xa1]) => (true, 1e9),
            (4, [0xa1, 0xb2, 0x3c, 0x4d]) => (false, 1e9),
            _ => fail("notpcap"),
        };
        let mut rest = [0u8; 20];
        if read_some(&mut f, &mut rest) < 20 {
            fail("header");
        }
        let snaplen = rd32(&rest, 12, m.le);
        m.linktype = Some(rd32(&rest, 16, m.le) & 0x0FFF_FFFF);
        // 패킷 하나의 최대 크기. 머리말의 snaplen이 이상하거나 작게 적힌 파일도 있어 넉넉히 잡는다
        m.limit = (if snaplen <= MAX_PACKET { snaplen } else { 0 }).max(262144);
        m.read_to = 24;
    }

    match Api::load() {
        Some(api) => {
            // 파이썬의 sqlite3.dll은 "쓰기 전에 직접 초기화하라"는 옵션으로 만들어져 있다(안 하면 첫 호출에서 죽는다)
            if unsafe { (api.initialize)() } != 0 {
                eprintln!("sqlite3를 초기화하지 못했습니다");
                std::process::exit(3);
            }
            API.set(api).ok().unwrap()
        }
        None => {
            eprintln!("sqlite3 라이브러리를 불러올 수 없습니다");
            std::process::exit(3);
        }
    }
    drop(File::create(out_path).unwrap_or_else(|e| panic!("색인 파일을 만들 수 없습니다: {e}")));
    // 색인 파일에 쓰는 일은 따로 도는 스레드가 맡는다
    let (tx, rx) = std::sync::mpsc::sync_channel(64);
    let path = out_path.to_string();
    let writing = std::thread::Builder::new().name("writer".into()).spawn(move || writer(path, rx))
        .expect("스레드를 만들 수 없습니다");
    // 본문 읽기: 끝난 연결의 패킷을 다시 읽어 JSON 본문을 뽑는 스레드들과, 그 결과를 본문 저장소에 쓰는 스레드
    let deferred = Arc::new(AtomicU64::new(0));
    let failed = Arc::new(AtomicU64::new(0)); // 그중 읽다 실패해서 넘긴 연결 수
    let (mut body_threads, mut body_writing) = (Vec::new(), None);
    let bodies = body_path.map(|path| {
        drop(File::create(&path).unwrap_or_else(|e| panic!("본문 저장소를 만들 수 없습니다: {e}")));
        let (jobs, jobs_rx) = std::sync::mpsc::sync_channel::<body::Batch>(8);
        let (recs, recs_rx) = std::sync::mpsc::sync_channel::<Vec<body::Rec>>(64);
        let jobs_rx = Arc::new(Mutex::new(jobs_rx));
        let fmt = Arc::new(body::Format { pcapng: m.pcapng, le: m.le, linktype: m.linktype.unwrap_or(0) });
        let cores = std::thread::available_parallelism().map_or(2, |n| n.get());
        let count = std::env::var("PVINDEX_WORKERS").ok().and_then(|v| v.parse().ok())
            .unwrap_or((cores / 2).saturating_sub(2)).clamp(1, 6);
        for i in 0..count {
            let f = File::open(&args[1]).unwrap_or_else(|e| panic!("파일을 열 수 없습니다: {e}"));
            let (fmt, rx, tx, late, bad) = (fmt.clone(), jobs_rx.clone(), recs.clone(), deferred.clone(), failed.clone());
            body_threads.push(std::thread::Builder::new().name(format!("body{i}")).stack_size(8 << 20)
                .spawn(move || body::worker(f, fmt, rx, tx, late, bad)).expect("스레드를 만들 수 없습니다"));
        }
        body_writing = Some(std::thread::Builder::new().name("bodies".into())
            .spawn(move || body_writer(path, recs_rx)).expect("스레드를 만들 수 없습니다"));
        Bodies { jobs, recs, batch: Vec::new(), bytes: 0, nulls: Vec::new(), hid: 0, ng: None, late: 0 }
    });
    let mut ix = Indexer {
        flows: Flows::default(), out: Out { tx, batch: Vec::with_capacity(BATCH), blocked: Duration::ZERO }, made: 0, count: 0, other: 0,
        first_ts: None, last_ts: 0.0, pm_offs: Vec::with_capacity(PMAP_CHUNK), pm_fids: Vec::with_capacity(PMAP_CHUNK),
        size, reported: Instant::now(), body: bodies,
    };

    // 파일 읽기도 따로 도는 스레드가 맡는다
    let (cmd, orders) = std::sync::mpsc::channel();
    let (blocks, data) = std::sync::mpsc::sync_channel(8);
    let (spare, spares) = std::sync::mpsc::channel();
    let raw = File::open(&args[1]).unwrap_or_else(|e| panic!("파일을 열 수 없습니다: {e}"));
    std::thread::Builder::new().name("reader".into()).spawn(move || reader(f, orders, blocks, spares))
        .expect("스레드를 만들 수 없습니다");
    let mut s = Seq { f: raw, cmd, data, spare, gen: 0, eof: true, buf: Vec::new(), lo: 0, hi: 0, at: 0,
                      starved: Duration::ZERO };
    if m.pcapng {
        s.seek(0);
        scan_pcapng(&mut s, &mut m, &mut ix);
    } else {
        s.seek(24);
        scan_pcap(&mut s, size, &mut m, &mut ix);
    }

    let (scanned, starved) = (began.elapsed(), s.starved);
    drop(s); // 읽는 스레드를 끝낸다
    ix.progress(size, true);
    let mut rest: Vec<Box<Flow>> = ix.flows.drain().map(|(_, fl)| fl).collect();
    rest.sort_unstable_by_key(|fl| fl.id);
    for fl in rest {
        ix.finish(fl);
    }
    if let Some(b) = ix.body.as_mut() {
        b.send();
        b.flush_nulls();
    }
    if !ix.pm_offs.is_empty() {
        ix.send_pmap();
    }
    ix.out.flush();
    let Indexer { out, body, count, other, first_ts, last_ts, .. } = ix;
    let blocked = out.blocked;
    drop(out); // 보낼 것이 끝났음을 알린다
    let late = body.as_ref().map(|b| b.late);
    drop(body); // 본문 읽기 쪽에도 알린다
    if writing.join().is_err() {
        std::process::exit(1);
    }
    let indexed = began.elapsed();
    for t in body_threads {
        if t.join().is_err() {
            std::process::exit(1);
        }
    }
    let rows = body_writing.map(|t| t.join().unwrap_or_else(|_| std::process::exit(1)));
    if let (Some(late), Some(rows)) = (late, rows) {
        // deferred: 여기서 읽지 않고 파이썬에게 넘긴 연결 수. failed: 그중 읽다 실패해서 넘긴 것
        println!("B {{\"rows\":{rows},\"deferred\":{},\"failed\":{}}}", late + deferred.load(Ordering::Relaxed),
                 failed.load(Ordering::Relaxed));
    }
    if std::env::var_os("PVINDEX_STATS").is_some() {
        eprintln!("T 전체 {:.2}s = 패킷 훑기 {:.2}s (그중 읽기 기다림 {:.2}s, 쓰기에 막힘 {:.2}s) + 남은 쓰기·색인 {:.2}s                   + 남은 본문 읽기 {:.2}s",
                  began.elapsed().as_secs_f64(), scanned.as_secs_f64(), starved.as_secs_f64(), blocked.as_secs_f64(),
                  (indexed - scanned).as_secs_f64(), (began.elapsed() - indexed).as_secs_f64());
    }

    // 파이썬 쪽이 meta 표에 넣을 값(JSON 한 줄)
    let endian = |le: bool| if le { "<" } else { ">" };
    let opt = |v: Option<f64>| v.map_or("null".to_string(), py_float);
    let mut j = format!("\"format\":\"{}\",\"endian\":\"{}\"", if m.pcapng { "pcapng" } else { "pcap" }, endian(m.le));
    let linktype = m.linktype.map_or("null".to_string(), |v| v.to_string());
    if m.pcapng {
        let ifaces: Vec<String> = m.interfaces.iter().map(|&(l, d)| format!("[{l},{}]", py_float(d))).collect();
        let starts: Vec<String> = m.section_starts.iter().map(u64::to_string).collect();
        let sections: Vec<String> = m.sections.iter().map(|&(b, le)| format!("[{b},\"{}\"]", endian(le))).collect();
        j += &format!(",\"interfaces\":[{}],\"linktype\":{linktype},\"base\":{},\"section_starts\":[{}],\"sections\":[{}]",
                      ifaces.join(","), m.base, starts.join(","), sections.join(","));
    } else {
        j += &format!(",\"div\":{},\"linktype\":{linktype},\"limit\":{}", py_float(m.div), m.limit);
    }
    j += &format!(",\"read_to\":{},\"breaks\":{},\"skipped\":{},\"packets\":{},\"other\":{},\"first\":{},\"last\":{}",
                  m.read_to, m.breaks, m.skipped, count, other, opt(first_ts), opt(first_ts.map(|_| last_ts)));
    println!("M {{{j}}}");
    std::io::stdout().flush().ok();
}
