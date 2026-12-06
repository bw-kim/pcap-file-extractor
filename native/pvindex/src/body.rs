//! 연결의 패킷을 이어 붙여 HTTP 요청·응답의 JSON 본문을 꺼낸다.
//!
//! 파이썬 쪽 본문 읽기(pcap_http.py의 read_flows·parse_messages, pcap_viewer.py의 map_pairs·body_json)를 옮긴 것이라
//! 같은 연결에서는 같은 결과가 나와야 한다. 압축 풀기는 zlib과 같은 자리에서 같은 판정(성공·오류·입력 부족)을 내도록
//! 직접 짰다. 파이썬과 똑같이 하기 어려운 드문 경우(유니코드 글자 판정이 필요한 머리말, 지나치게 깊은 JSON,
//! UTF-8이 아닌 폼 본문)는 Defer로 돌려보내 그 연결을 통째로 파이썬에게 맡긴다. 읽다가 예상하지 못한 실패(panic)가
//! 나도 그 연결(패킷을 다시 읽다 난 것이면 그 묶음)만 파이썬에게 맡기고 나머지는 계속 읽는다.

use crate::{dissect, find, rd32, strip, unquote, Addr, MAX_PACKET};
use std::borrow::Cow;
use std::collections::HashMap;
use std::fs::File;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, SyncSender};
use std::sync::{Arc, Mutex, OnceLock};

pub const BIG_FLOW: u64 = 20 << 20; // 이보다 큰 연결은 본문을 읽지 않는다(뷰어의 BIG_FLOW)
const JSON_MAX: usize = 2 << 20; // 이보다 큰 본문은 뺀다
const MAX_BODY: u64 = 64 << 20; // 압축을 풀 때의 한도
const MAX_DEPTH: usize = 1000; // 이보다 깊게 겹친 JSON은 파이썬에게 맡긴다(파이썬은 3000쯤에서 재귀 오류를 낸다)
const INT_DIGITS: usize = 4300; // 파이썬 int()가 받는 최대 자릿수

/// 파이썬에게 맡길 연결.
pub struct Defer;

// ---------------------------------------------------------------- 압축 풀기(zlib과 같은 판정)

enum Stop {
    Need, // 입력이 모자란다: 오류가 아니다(그때까지 푼 것을 돌려준다)
    Bad,  // 깨진 데이터
    Full, // 한도까지 풀었다: 오류가 아니다
}

struct Bits<'a> {
    d: &'a [u8],
    pos: usize,
    hold: u64,
    n: u32,
}

impl Bits<'_> {
    fn fill(&mut self) {
        while self.n <= 56 && self.pos < self.d.len() {
            self.hold |= (self.d[self.pos] as u64) << self.n;
            self.pos += 1;
            self.n += 8;
        }
    }

    fn need(&mut self, k: u32) -> Result<(), Stop> {
        if self.n < k {
            self.fill();
            if self.n < k {
                return Err(Stop::Need);
            }
        }
        Ok(())
    }

    fn peek(&self, k: u32) -> u32 {
        (self.hold & ((1u64 << k) - 1)) as u32
    }

    fn skip(&mut self, k: u32) {
        self.hold >>= k;
        self.n -= k;
    }

    fn take(&mut self, k: u32) -> Result<u32, Stop> {
        self.need(k)?;
        let v = self.peek(k);
        self.skip(k);
        Ok(v)
    }

    /// 지금까지 다 쓴 바이트 수(바이트 경계에 있을 때).
    fn used(&self) -> usize {
        self.pos - (self.n / 8) as usize
    }
}

fn crc_table() -> &'static [u32; 256] {
    static TABLE: OnceLock<[u32; 256]> = OnceLock::new();
    TABLE.get_or_init(|| {
        let mut t = [0u32; 256];
        for (i, v) in t.iter_mut().enumerate() {
            let mut c = i as u32;
            for _ in 0..8 {
                c = if c & 1 != 0 { 0xEDB8_8320 ^ (c >> 1) } else { c >> 1 };
            }
            *v = c;
        }
        t
    })
}

pub fn crc32(data: &[u8]) -> u32 {
    let t = crc_table();
    !data.iter().fold(!0u32, |c, &b| t[((c ^ b as u32) & 255) as usize] ^ (c >> 8))
}

/// 푼 데이터를 받는 쪽. 앞부분 JSON_MAX 바이트만 담고, 그 뒤로는 되짚어 볼 32KB만 들고 간다.
struct Sink {
    out: Vec<u8>,
    win: Vec<u8>,
    total: u64,
    check: u8, // 0 없음, 1 CRC-32(gzip), 2 Adler-32(zlib)
    crc: u32,
    s1: u32,
    s2: u32,
    tab: &'static [u32; 256],
}

impl Sink {
    fn put(&mut self, c: u8) -> Result<(), Stop> {
        if self.total == MAX_BODY {
            return Err(Stop::Full);
        }
        if self.out.len() < JSON_MAX {
            self.out.push(c);
        } else {
            if self.win.is_empty() {
                self.win = vec![0; 32768];
                let n = self.out.len().min(32768);
                for (i, &b) in self.out[self.out.len() - n..].iter().enumerate() {
                    self.win[((self.total - n as u64 + i as u64) & 32767) as usize] = b;
                }
            }
            self.win[(self.total & 32767) as usize] = c;
        }
        self.total += 1;
        match self.check {
            1 => self.crc = self.tab[((self.crc ^ c as u32) & 255) as usize] ^ (self.crc >> 8),
            2 => {
                self.s1 += c as u32;
                if self.s1 >= 65521 {
                    self.s1 -= 65521;
                }
                self.s2 += self.s1;
                if self.s2 >= 65521 {
                    self.s2 -= 65521;
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn back(&self, dist: usize) -> u8 {
        if self.win.is_empty() {
            self.out[self.out.len() - dist]
        } else {
            self.win[((self.total - dist as u64) & 32767) as usize]
        }
    }
}

/// 허프만 부호표. zlib의 inflate_table과 같은 기준으로 받아들이거나 거부한다.
struct Huff {
    fast: [u16; 512], // 9비트 이하 부호: (길이 << 9) | 기호
    count: [u16; 16],
    sym: [u16; 288],
    mode: u8, // 0 꽉 찬 부호, 1 부호가 하나도 없음, 2 1비트짜리 부호 하나뿐
}

impl Huff {
    fn new(lens: &[u8], codes: bool) -> Option<Huff> {
        let mut h = Huff { fast: [0; 512], count: [0; 16], sym: [0; 288], mode: 0 };
        for &l in lens {
            h.count[l as usize] += 1;
        }
        h.count[0] = 0;
        let Some(max) = (1..16).rev().find(|&l| h.count[l] != 0) else {
            h.mode = 1;
            return Some(h);
        };
        let mut left = 1i32;
        for l in 1..16 {
            left = (left << 1) - h.count[l] as i32;
            if left < 0 {
                return None; // 부호가 넘친다
            }
        }
        if left > 0 {
            if codes || max != 1 {
                return None; // 부호가 모자란다
            }
            h.mode = 2;
        }
        let mut offs = [0u16; 16];
        for l in 1..15 {
            offs[l + 1] = offs[l] + h.count[l];
        }
        for (s, &l) in lens.iter().enumerate() {
            if l != 0 {
                h.sym[offs[l as usize] as usize] = s as u16;
                offs[l as usize] += 1;
            }
        }
        let (mut code, mut idx) = (0u32, 0usize);
        for l in 1..=9u32 {
            for _ in 0..h.count[l as usize] {
                let mut k = (code.reverse_bits() >> (32 - l)) as usize;
                while k < 512 {
                    h.fast[k] = (l << 9) as u16 | h.sym[idx];
                    k += 1 << l;
                }
                code += 1;
                idx += 1;
            }
            code <<= 1;
        }
        Some(h)
    }

    fn decode(&self, b: &mut Bits) -> Result<usize, Stop> {
        if b.n < 15 {
            b.fill();
        }
        match self.mode {
            1 => Err(if b.n == 0 { Stop::Need } else { Stop::Bad }),
            2 => {
                if b.n == 0 {
                    return Err(Stop::Need);
                }
                if b.peek(1) != 0 {
                    return Err(Stop::Bad);
                }
                b.skip(1);
                Ok(self.sym[0] as usize)
            }
            _ => {
                let e = self.fast[b.peek(9) as usize];
                let l = (e >> 9) as u32;
                if l != 0 {
                    if l > b.n {
                        return Err(Stop::Need);
                    }
                    b.skip(l);
                    return Ok((e & 511) as usize);
                }
                let (mut code, mut first, mut index) = (0i32, 0i32, 0i32);
                for len in 1..16u32 {
                    if len > b.n {
                        return Err(Stop::Need);
                    }
                    code |= ((b.hold >> (len - 1)) & 1) as i32;
                    let count = self.count[len as usize] as i32;
                    if code - count < first {
                        b.skip(len);
                        return Ok(self.sym[(index + code - first) as usize] as usize);
                    }
                    index += count;
                    first = (first + count) << 1;
                    code <<= 1;
                }
                Err(Stop::Bad)
            }
        }
    }
}

const LBASE: [u16; 29] = [3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
                          163, 195, 227, 258];
const LEXT: [u8; 29] = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0];
const DBASE: [u16; 30] = [1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049,
                          3073, 4097, 6145, 8193, 12289, 16385, 24577];
const DEXT: [u8; 30] = [0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13];
const ORDER: [usize; 19] = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];

fn fixed() -> &'static (Huff, Huff) {
    static T: OnceLock<(Huff, Huff)> = OnceLock::new();
    T.get_or_init(|| {
        let mut l = [8u8; 288];
        l[144..256].fill(9);
        l[256..280].fill(7);
        (Huff::new(&l, false).unwrap(), Huff::new(&[5u8; 32], false).unwrap())
    })
}

fn block(b: &mut Bits, o: &mut Sink, lc: &Huff, dc: &Huff) -> Result<(), Stop> {
    loop {
        let sym = lc.decode(b)?;
        if sym < 256 {
            o.put(sym as u8)?;
            continue;
        }
        if sym == 256 {
            return Ok(());
        }
        if sym > 285 {
            return Err(Stop::Bad);
        }
        let len = LBASE[sym - 257] as u32 + b.take(LEXT[sym - 257] as u32)?;
        let ds = dc.decode(b)?;
        if ds > 29 {
            return Err(Stop::Bad);
        }
        let dist = DBASE[ds] as u64 + b.take(DEXT[ds] as u32)? as u64;
        if o.total == MAX_BODY {
            return Err(Stop::Full); // zlib도 쓸 자리가 없으면 거리를 따지기 전에 멈춘다
        }
        if dist > o.total {
            return Err(Stop::Bad);
        }
        for _ in 0..len {
            let c = o.back(dist as usize);
            o.put(c)?;
        }
    }
}

fn dynamic(b: &mut Bits, o: &mut Sink) -> Result<(), Stop> {
    b.need(14)?;
    let v = b.peek(14);
    let (nlen, ndist, ncode) = ((v & 31) as usize + 257, ((v >> 5) & 31) as usize + 1, (v >> 10) as usize + 4);
    b.skip(14);
    if nlen > 286 || ndist > 30 {
        return Err(Stop::Bad);
    }
    let mut cl = [0u8; 19];
    for &i in &ORDER[..ncode] {
        cl[i] = b.take(3)? as u8;
    }
    let code = Huff::new(&cl, true).ok_or(Stop::Bad)?;
    let mut lens = [0u8; 320];
    let mut have = 0;
    while have < nlen + ndist {
        let sym = if code.mode == 1 {
            b.take(1)?; // zlib은 빈 부호표에서도 한 비트를 쓰고 길이 0으로 읽는다
            0
        } else {
            code.decode(b)?
        };
        if sym < 16 {
            lens[have] = sym as u8;
            have += 1;
            continue;
        }
        let (len, copy) = match sym {
            16 => {
                b.need(2)?;
                if have == 0 {
                    return Err(Stop::Bad);
                }
                (lens[have - 1], 3 + b.take(2)?)
            }
            17 => (0, 3 + b.take(3)?),
            _ => (0, 11 + b.take(7)?),
        };
        if have + copy as usize > nlen + ndist {
            return Err(Stop::Bad);
        }
        lens[have..have + copy as usize].fill(len);
        have += copy as usize;
    }
    if lens[256] == 0 {
        return Err(Stop::Bad);
    }
    let lc = Huff::new(&lens[..nlen], false).ok_or(Stop::Bad)?;
    let dc = Huff::new(&lens[nlen..nlen + ndist], false).ok_or(Stop::Bad)?;
    block(b, o, &lc, &dc)
}

fn inflate_run(b: &mut Bits, o: &mut Sink, auto: bool) -> Result<(), Stop> {
    if auto {
        b.need(16)?;
        let h = b.peek(16);
        if h == 0x8b1f {
            b.skip(16);
            b.need(16)?;
            let (method, flags) = (b.peek(8), b.peek(16) >> 8);
            if method != 8 || flags & 0xe0 != 0 {
                return Err(Stop::Bad);
            }
            b.skip(16);
            b.take(32)?; // 시각
            b.take(16)?; // 부가 플래그, 운영체제
            if flags & 4 != 0 {
                for _ in 0..b.take(16)? {
                    b.take(8)?;
                }
            }
            for bit in [8, 16] { // 파일 이름, 설명
                if flags & bit != 0 {
                    while b.take(8)? != 0 {}
                }
            }
            if flags & 2 != 0 { // 머리말 검사값
                b.need(16)?;
                if b.peek(16) != crc32(&b.d[..b.used()]) & 0xffff {
                    return Err(Stop::Bad);
                }
                b.skip(16);
            }
            o.check = 1;
        } else {
            let (cmf, flg) = (h & 255, h >> 8);
            if (cmf << 8 | flg) % 31 != 0 || cmf & 15 != 8 || (cmf >> 4) + 8 > 15 {
                return Err(Stop::Bad);
            }
            b.skip(16);
            if flg & 0x20 != 0 { // 미리 정한 사전이 필요한 스트림은 풀 수 없다
                b.need(32)?;
                return Err(Stop::Bad);
            }
            o.check = 2;
        }
    }
    loop {
        b.need(3)?;
        let v = b.peek(3);
        b.skip(3);
        match v >> 1 {
            0 => {
                b.skip(b.n & 7);
                b.need(32)?;
                let w = b.peek(32);
                if w & 0xffff != (w >> 16) ^ 0xffff {
                    return Err(Stop::Bad);
                }
                b.skip(32);
                for _ in 0..w & 0xffff {
                    let c = b.take(8)? as u8;
                    o.put(c)?;
                }
            }
            1 => {
                let (lc, dc) = fixed();
                block(b, o, lc, dc)?;
            }
            2 => dynamic(b, o)?,
            _ => return Err(Stop::Bad),
        }
        if v & 1 != 0 {
            break;
        }
    }
    b.skip(b.n & 7);
    match o.check {
        1 => {
            if b.take(32)? != !o.crc || b.take(32)? != o.total as u32 {
                return Err(Stop::Bad);
            }
        }
        2 => {
            if b.take(32)?.swap_bytes() != (o.s2 << 16 | o.s1) {
                return Err(Stop::Bad);
            }
        }
        _ => {}
    }
    Ok(())
}

/// zlib.decompressobj(wbits).decompress(data, MAX_BODY)와 같은 판정. auto면 wbits=47(gzip·zlib 자동), 아니면 -15.
/// (푼 데이터의 앞부분 최대 JSON_MAX 바이트, 전체 길이). 깨진 데이터면 None.
fn inflate(data: &[u8], auto: bool) -> Option<(Vec<u8>, u64)> {
    let mut b = Bits { d: data, pos: 0, hold: 0, n: 0 };
    let mut o = Sink { out: Vec::new(), win: Vec::new(), total: 0, check: 0, crc: !0, s1: 1, s2: 0, tab: crc_table() };
    match inflate_run(&mut b, &mut o, auto) {
        Err(Stop::Bad) => None,
        _ => Some((o.out, o.total)),
    }
}

/// pcap_http._decode: Content-Encoding을 푼다. (본문 앞부분, 전체 길이). 풀 수 없으면 None.
fn decode<'a>(raw: &'a [u8], enc: &[u8]) -> Option<(Cow<'a, [u8]>, u64)> {
    let text = String::from_utf8_lossy(enc);
    let e = strip(&text);
    if e.is_empty() || e.eq_ignore_ascii_case("identity") {
        return Some((Cow::Borrowed(raw), raw.len() as u64));
    }
    if ["gzip", "x-gzip", "deflate"].iter().any(|n| e.eq_ignore_ascii_case(n)) {
        let (out, total) = inflate(raw, true).or_else(|| inflate(raw, false))?;
        return Some((Cow::Owned(out), total));
    }
    None
}

// ---------------------------------------------------------------- JSON(파이썬 json.loads → json.dumps와 같은 글자)

enum V {
    Lit(&'static str),
    Num(Box<str>),
    Str(Vec<u8>),
    Arr(Vec<V>),
    Obj(Vec<(Vec<u8>, V)>),
}

enum JErr {
    Value, // 파이썬이라면 ValueError: 본문 없음으로 친다
    Defer,
}

type Index = Option<HashMap<Vec<u8>, usize>>;

/// dict에 넣기: 같은 열쇠가 또 나오면 자리는 처음 것, 값은 나중 것.
fn put(items: &mut Vec<(Vec<u8>, V)>, index: &mut Index, key: Vec<u8>, val: V) {
    if let Some(ix) = index {
        match ix.get(&key) {
            Some(&i) => items[i].1 = val,
            None => {
                ix.insert(key.clone(), items.len());
                items.push((key, val));
            }
        }
        return;
    }
    if let Some(it) = items.iter_mut().find(|it| it.0 == key) {
        it.1 = val;
        return;
    }
    items.push((key, val));
    if items.len() > 24 {
        *index = Some(items.iter().enumerate().map(|(i, it)| (it.0.clone(), i)).collect());
    }
}

/// float.__repr__: 다시 읽으면 같은 값이 되는 가장 짧은 숫자를 파이썬 모양으로 적는다.
fn py_repr(v: f64) -> String {
    if v.is_infinite() {
        return if v < 0.0 { "-Infinity" } else { "Infinity" }.to_string();
    }
    let e = format!("{v:e}");
    let (mant, exp) = e.split_once('e').unwrap();
    let exp: i32 = exp.parse().unwrap();
    let digits: String = mant.chars().filter(char::is_ascii_digit).collect();
    let (n, decpt) = (digits.len() as i32, exp + 1);
    let mut out = String::with_capacity(24);
    if mant.starts_with('-') {
        out.push('-');
    }
    if decpt <= -4 || decpt > 16 {
        out.push_str(&digits[..1]);
        if n > 1 {
            out.push('.');
            out.push_str(&digits[1..]);
        }
        out.push_str(&format!("e{}{:02}", if exp < 0 { '-' } else { '+' }, exp.abs()));
    } else if decpt <= 0 {
        out.push_str("0.");
        out.extend(std::iter::repeat('0').take(-decpt as usize));
        out.push_str(&digits);
    } else if decpt >= n {
        out.push_str(&digits);
        out.extend(std::iter::repeat('0').take((decpt - n) as usize));
        out.push_str(".0");
    } else {
        out.push_str(&digits[..decpt as usize]);
        out.push('.');
        out.push_str(&digits[decpt as usize..]);
    }
    out
}

struct Json<'a> {
    s: &'a [u8],
    i: usize,
    sur: bool, // 짝 없는 대리 문자가 있었다
}

impl Json<'_> {
    fn ws(&mut self) {
        while matches!(self.s.get(self.i), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.i += 1;
        }
    }

    fn value(&mut self, depth: usize) -> Result<V, JErr> {
        let rest = self.s.get(self.i..).unwrap_or(&[]);
        let word = |w: &'static str| rest.starts_with(w.as_bytes()).then_some(w);
        let lit = match rest.first() {
            None => return Err(JErr::Value),
            Some(b'"') => {
                self.i += 1;
                return Ok(V::Str(self.string()?));
            }
            Some(b'{') | Some(b'[') => {
                if depth >= MAX_DEPTH {
                    return Err(JErr::Defer);
                }
                self.i += 1;
                return if rest[0] == b'{' { self.object(depth + 1) } else { self.array(depth + 1) };
            }
            Some(b'n') => word("null"),
            Some(b't') => word("true"),
            Some(b'f') => word("false"),
            Some(b'N') => word("NaN"),
            Some(b'I') => word("Infinity"),
            Some(b'-') => word("-Infinity"),
            _ => None,
        };
        match lit {
            Some(w) => {
                self.i += w.len();
                Ok(V::Lit(w))
            }
            None => self.number(),
        }
    }

    fn number(&mut self) -> Result<V, JErr> {
        let (s, start) = (self.s, self.i);
        let digit = |i: usize| s.get(i).map_or(false, u8::is_ascii_digit);
        let mut i = start;
        if s.get(i) == Some(&b'-') {
            i += 1;
        }
        match s.get(i) {
            Some(b'1'..=b'9') => {
                while digit(i) {
                    i += 1;
                }
            }
            Some(b'0') => i += 1,
            _ => return Err(JErr::Value),
        }
        let mut float = false;
        if s.get(i) == Some(&b'.') && digit(i + 1) {
            float = true;
            i += 2;
            while digit(i) {
                i += 1;
            }
        }
        if matches!(s.get(i), Some(b'e' | b'E')) {
            let mut j = i + 1;
            if matches!(s.get(j), Some(b'+' | b'-')) {
                j += 1;
            }
            if digit(j) {
                float = true;
                while digit(j) {
                    j += 1;
                }
                i = j;
            }
        }
        self.i = i;
        let text = std::str::from_utf8(&s[start..i]).unwrap();
        if float {
            return Ok(V::Num(py_repr(text.parse().unwrap()).into()));
        }
        let digits = text.trim_start_matches('-');
        if digits.len() > INT_DIGITS {
            return Err(JErr::Value);
        }
        Ok(V::Num(if digits == "0" { "0" } else { text }.into()))
    }

    fn hex4(&mut self) -> Result<u32, JErr> {
        let mut c = 0;
        for _ in 0..4 {
            let d = self.s.get(self.i).and_then(|&b| (b as char).to_digit(16)).ok_or(JErr::Value)?;
            c = c << 4 | d;
            self.i += 1;
        }
        Ok(c)
    }

    /// 여는 따옴표 다음부터 읽는다. 짝 없는 대리 문자는 3바이트로 그대로 적어 둔다(열쇠 비교가 파이썬과 같도록).
    fn string(&mut self) -> Result<Vec<u8>, JErr> {
        let s = self.s;
        let mut out = Vec::new();
        loop {
            let from = self.i;
            while let Some(&c) = s.get(self.i) {
                if c == b'"' || c == b'\\' {
                    break;
                }
                if c < 0x20 {
                    return Err(JErr::Value);
                }
                self.i += 1;
            }
            out.extend_from_slice(&s[from..self.i]);
            let c = *s.get(self.i).ok_or(JErr::Value)?;
            self.i += 1;
            if c == b'"' {
                return Ok(out);
            }
            let e = *s.get(self.i).ok_or(JErr::Value)?;
            self.i += 1;
            let ch = match e {
                b'"' | b'\\' | b'/' => e as u32,
                b'b' => 8,
                b'f' => 12,
                b'n' => 10,
                b'r' => 13,
                b't' => 9,
                b'u' => {
                    let mut c = self.hex4()?;
                    if (0xD800..0xDC00).contains(&c) && s.get(self.i) == Some(&b'\\') && s.get(self.i + 1) == Some(&b'u') {
                        let back = self.i;
                        self.i += 2;
                        let low = self.hex4()?;
                        if (0xDC00..0xE000).contains(&low) {
                            c = 0x10000 + ((c - 0xD800) << 10) + (low - 0xDC00);
                        } else {
                            self.i = back;
                        }
                    }
                    c
                }
                _ => return Err(JErr::Value),
            };
            match ch {
                0..=0x7f => out.push(ch as u8),
                0x80..=0x7ff => out.extend_from_slice(&[0xC0 | (ch >> 6) as u8, 0x80 | (ch & 63) as u8]),
                0x800..=0xffff => {
                    self.sur |= (0xD800..0xE000).contains(&ch);
                    out.extend_from_slice(&[0xE0 | (ch >> 12) as u8, 0x80 | (ch >> 6 & 63) as u8, 0x80 | (ch & 63) as u8]);
                }
                _ => out.extend_from_slice(&[0xF0 | (ch >> 18) as u8, 0x80 | (ch >> 12 & 63) as u8,
                                             0x80 | (ch >> 6 & 63) as u8, 0x80 | (ch & 63) as u8]),
            }
        }
    }

    fn object(&mut self, depth: usize) -> Result<V, JErr> {
        let (mut items, mut index) = (Vec::new(), None);
        self.ws();
        if self.s.get(self.i) != Some(&b'}') {
            loop {
                if self.s.get(self.i) != Some(&b'"') {
                    return Err(JErr::Value);
                }
                self.i += 1;
                let key = self.string()?;
                self.ws();
                if self.s.get(self.i) != Some(&b':') {
                    return Err(JErr::Value);
                }
                self.i += 1;
                self.ws();
                let val = self.value(depth)?;
                put(&mut items, &mut index, key, val);
                self.ws();
                match self.s.get(self.i) {
                    Some(b'}') => break,
                    Some(b',') => {
                        self.i += 1;
                        self.ws();
                    }
                    _ => return Err(JErr::Value),
                }
            }
        }
        self.i += 1;
        Ok(V::Obj(items))
    }

    fn array(&mut self, depth: usize) -> Result<V, JErr> {
        let mut items = Vec::new();
        self.ws();
        if self.s.get(self.i) != Some(&b']') {
            loop {
                items.push(self.value(depth)?);
                self.ws();
                match self.s.get(self.i) {
                    Some(b']') => break,
                    Some(b',') => {
                        self.i += 1;
                        self.ws();
                    }
                    _ => return Err(JErr::Value),
                }
            }
        }
        self.i += 1;
        Ok(V::Arr(items))
    }
}

fn write_str(s: &[u8], out: &mut Vec<u8>, sur: bool) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    out.push(b'"');
    let mut i = 0;
    while i < s.len() {
        let c = s[i];
        let short = match c {
            b'"' => b'"',
            b'\\' => b'\\',
            b'\n' => b'n',
            b'\r' => b'r',
            b'\t' => b't',
            8 => b'b',
            12 => b'f',
            _ => 0,
        };
        if short != 0 {
            out.extend_from_slice(&[b'\\', short]);
        } else if c < 0x20 {
            out.extend_from_slice(&[b'\\', b'u', b'0', b'0', HEX[(c >> 4) as usize], HEX[(c & 15) as usize]]);
        } else if sur && c == 0xED && s.get(i + 1).map_or(false, |&n| n >= 0xA0) {
            out.extend_from_slice(&[0xEF, 0xBF, 0xBD]); // 짝 없는 대리 문자는 저장할 수 없어 U+FFFD로 바꾼다
            i += 3;
            continue;
        } else {
            out.push(c);
        }
        i += 1;
    }
    out.push(b'"');
}

fn write(v: &V, out: &mut Vec<u8>, sur: bool) {
    match v {
        V::Lit(s) => out.extend_from_slice(s.as_bytes()),
        V::Num(s) => out.extend_from_slice(s.as_bytes()),
        V::Str(s) => write_str(s, out, sur),
        V::Arr(a) => {
            out.push(b'[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.extend_from_slice(b", ");
                }
                write(x, out, sur);
            }
            out.push(b']');
        }
        V::Obj(o) => {
            out.push(b'{');
            for (i, (k, x)) in o.iter().enumerate() {
                if i > 0 {
                    out.extend_from_slice(b", ");
                }
                write_str(k, out, sur);
                out.extend_from_slice(b": ");
                write(x, out, sur);
            }
            out.push(b'}');
        }
    }
}

fn dumps(v: &V, sur: bool, hint: usize) -> String {
    let mut out = Vec::with_capacity(hint + hint / 8 + 16);
    write(v, &mut out, sur);
    String::from_utf8(out).expect("JSON은 UTF-8이어야 한다")
}

/// json.dumps(json.loads(text), ensure_ascii=False). 해석할 수 없거나 비어 있는 dict·list가 아니면 None.
fn json_text(text: &str) -> Result<Option<String>, Defer> {
    let mut p = Json { s: text.as_bytes(), i: 0, sur: false };
    p.ws();
    let v = match p.value(0) {
        Ok(v) => v,
        Err(JErr::Value) => return Ok(None),
        Err(JErr::Defer) => return Err(Defer),
    };
    p.ws();
    let empty = match &v {
        V::Arr(a) => a.is_empty(),
        V::Obj(o) => o.is_empty(),
        _ => true,
    };
    if p.i != p.s.len() || empty {
        return Ok(None);
    }
    Ok(Some(dumps(&v, p.sur, text.len())))
}

/// dict(parse_qsl(본문, keep_blank_values=True))를 JSON으로.
fn form_text(body: &[u8]) -> Result<Option<String>, Defer> {
    let Ok(text) = std::str::from_utf8(body) else {
        return Err(Defer); // 파이썬은 CP949로도 읽어 본다
    };
    let (mut items, mut index) = (Vec::new(), None);
    for nv in text.split('&').filter(|nv| !nv.is_empty()) {
        let (name, value) = nv.split_once('=').unwrap_or((nv, ""));
        let (k, v) = (unquote(&name.replace('+', " ")), unquote(&value.replace('+', " ")));
        put(&mut items, &mut index, k.into_bytes(), V::Str(v.into_bytes()));
    }
    if items.is_empty() {
        return Ok(None);
    }
    Ok(Some(dumps(&V::Obj(items), false, body.len())))
}

/// 대소문자를 가리지 않고 들어 있는지(찾는 말은 소문자 ASCII).
fn has(value: &[u8], needle: &[u8]) -> bool {
    find(&value.to_ascii_lowercase(), needle).is_some()
}

/// pcap_viewer.body_json: 본문이 JSON이나 폼이면 JSON 글자로.
fn json_of(body: &[u8], total: u64, ctype: &[u8]) -> Result<Option<String>, Defer> {
    if total == 0 || total > JSON_MAX as u64 {
        return Ok(None);
    }
    match body.iter().find(|&&c| !matches!(c, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c)) {
        Some(b'{' | b'[') => json_text(&String::from_utf8_lossy(body)),
        _ if has(ctype, b"x-www-form-urlencoded") => form_text(body),
        _ => Ok(None),
    }
}

// ---------------------------------------------------------------- HTTP 메시지

struct Message<'a> {
    p0: &'a [u8], // 첫 줄의 첫 낱말(요청이면 메서드)
    p1: &'a [u8], // 둘째 낱말(요청이면 주소, 응답이면 상태 코드)
    raw: Cow<'a, [u8]>,
    enc: &'a [u8],
    ctype: &'a [u8],
}

/// bytes.strip()
fn trim(mut b: &[u8]) -> &[u8] {
    let space = |c: &u8| matches!(c, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c);
    while b.first().map_or(false, space) {
        b = &b[1..];
    }
    while b.last().map_or(false, space) {
        b = &b[..b.len() - 1];
    }
    b
}

/// 파이썬 int()가 받는 숫자열: 숫자 사이에 밑줄 하나씩만. 너무 큰 값은 u64::MAX로 친다.
fn digits(d: &[u8], base: u32) -> Option<u64> {
    let (mut n, mut count, mut gap) = (0u64, 0usize, true);
    for &c in d {
        if c == b'_' {
            if gap {
                return None;
            }
            gap = true;
            continue;
        }
        let v = (c as char).to_digit(base)? as u64;
        n = n.checked_mul(base as u64).and_then(|x| x.checked_add(v)).unwrap_or(u64::MAX);
        count += 1;
        gap = false;
    }
    if gap || (base == 10 && count > INT_DIGITS) {
        return None;
    }
    Some(n)
}

/// int(값, base): 못 읽거나 음수면 None(파이썬 쪽도 음수는 깨진 데이터로 본다).
fn int(v: &[u8], base: u32) -> Option<usize> {
    let (neg, mut d) = match v.first() {
        Some(b'-') => (true, &v[1..]),
        Some(b'+') => (false, &v[1..]),
        _ => (false, v),
    };
    if base == 16 && d.len() >= 2 && d[0] == b'0' && d[1] | 0x20 == b'x' {
        d = &d[2..];
        if d.first() == Some(&b'_') {
            d = &d[1..];
        }
    }
    let n = digits(d, base)?;
    if neg && n != 0 {
        return None;
    }
    Some(usize::try_from(n).unwrap_or(usize::MAX))
}

struct Lines<'a>(Option<&'a [u8]>);

impl<'a> Iterator for Lines<'a> {
    type Item = &'a [u8];
    fn next(&mut self) -> Option<&'a [u8]> {
        let rest = self.0?;
        match find(rest, b"\r\n") {
            Some(i) => {
                self.0 = Some(&rest[i + 2..]);
                Some(&rest[..i])
            }
            None => {
                self.0 = None;
                Some(rest)
            }
        }
    }
}

fn find_from(s: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    s.get(from..).and_then(|t| find(t, needle)).map(|i| from + i)
}

/// pcap_http.parse_messages: 이어 붙인 데이터에서 HTTP 메시지를 차례로 꺼낸다.
fn messages<'a>(s: &'a [u8], request: bool, methods: &[&[u8]]) -> Result<Vec<Message<'a>>, Defer> {
    let (mut out, mut pos, size) = (Vec::new(), 0usize, s.len());
    while pos < size {
        while s[pos..].starts_with(b"\r\n") {
            pos += 2;
        }
        let Some(end) = find_from(s, b"\r\n\r\n", pos) else { break };
        let mut lines = Lines(Some(&s[pos..end]));
        let start = lines.next().unwrap();
        let mut parts = start.splitn(3, |&c| c == b' ');
        let (p0, p1, p2) = (parts.next().unwrap(), parts.next(), parts.next());
        if request {
            if !p2.map_or(false, |v| v.starts_with(b"HTTP/")) {
                break;
            }
            if !p0.is_ascii() {
                return Err(Defer); // str.isalpha()는 유니코드 글자도 따진다
            }
            if p0.is_empty() || !p0.iter().all(u8::is_ascii_alphabetic) {
                break;
            }
        } else if !start.starts_with(b"HTTP/") || p1.is_none() {
            break;
        }
        let p1 = p1.unwrap();
        // 같은 이름이 여러 번 나오면 처음 것을 쓴다
        let (mut te, mut cl, mut ce, mut ct) = (None, None, None, None);
        for line in lines {
            let (name, value) = match line.iter().position(|&c| c == b':') {
                Some(i) => (&line[..i], &line[i + 1..]),
                None => (line, &line[line.len()..]),
            };
            let name = trim(name);
            let slot = if name.eq_ignore_ascii_case(b"transfer-encoding") {
                &mut te
            } else if name.eq_ignore_ascii_case(b"content-length") {
                &mut cl
            } else if name.eq_ignore_ascii_case(b"content-encoding") {
                &mut ce
            } else if name.eq_ignore_ascii_case(b"content-type") {
                &mut ct
            } else {
                continue;
            };
            if slot.is_none() {
                *slot = Some(trim(value));
            }
        }
        let body_start = end + 4;
        if !request && p1.starts_with(b"1") { // 100 Continue 등은 건너뛴다
            pos = body_start;
            continue;
        }
        let no_body = !request
            && (p1 == b"204" || p1 == b"304" || methods.get(out.len()).map_or(false, |m| *m == b"HEAD"));
        let mut complete = true;
        let raw: Cow<[u8]>;
        if no_body {
            raw = Cow::Borrowed(&s[..0]);
            pos = body_start;
        } else if match te {
            Some(v) if !v.is_ascii() => return Err(Defer), // str.lower()가 ASCII가 아닌 글자를 ASCII로 바꾸는 경우가 있다
            Some(v) => has(v, b"chunked"),
            None => false,
        } {
            let (mut chunks, mut p) = (Vec::new(), body_start);
            loop {
                let Some(eol) = find_from(s, b"\r\n", p) else {
                    complete = false;
                    break;
                };
                let token = trim(s[p..eol].split(|&c| c == b';').next().unwrap());
                let Some(n) = (if token.is_empty() { Some(0) } else { int(token, 16) }) else {
                    complete = false;
                    break;
                };
                if n == 0 {
                    p = find_from(s, b"\r\n\r\n", p).map_or(size, |i| i + 4);
                    break;
                }
                let a = eol + 2;
                let b = a.saturating_add(n);
                chunks.extend_from_slice(&s[a..b.min(size)]);
                if b > size {
                    complete = false;
                    break;
                }
                p = b + 2;
            }
            raw = Cow::Owned(chunks);
            pos = if complete { p } else { size };
        } else if let Some(v) = cl {
            if !v.is_ascii() {
                return Err(Defer); // int()는 유니코드 숫자와 공백도 받는다
            }
            let Some(n) = int(v, 10) else { break };
            let b = body_start.saturating_add(n);
            complete = b <= size;
            raw = Cow::Borrowed(&s[body_start..b.min(size)]);
            pos = b;
        } else if request {
            raw = Cow::Borrowed(&s[..0]);
            pos = body_start;
        } else { // 길이 표시가 없는 응답: 연결이 끝날 때까지가 본문
            raw = Cow::Borrowed(&s[body_start..]);
            pos = size;
        }
        out.push(Message { p0, p1, raw, enc: ce.unwrap_or(&[]), ctype: ct.unwrap_or(&[]) });
        if !complete {
            break;
        }
    }
    Ok(out)
}

fn body_json(m: &Message) -> Result<Option<String>, Defer> {
    match decode(&m.raw, m.enc) {
        Some((body, total)) => json_of(&body, total, m.ctype),
        None => Ok(None),
    }
}

// ---------------------------------------------------------------- 패킷 읽기와 이어 붙이기

/// pcapng의 섹션·인터페이스 표(패킷을 다시 읽을 때 바이트 순서와 링크 종류를 알아내는 데 쓴다).
pub struct Ng {
    pub starts: Vec<u64>,
    pub sections: Vec<(usize, bool)>,
    pub interfaces: Vec<(u32, f64)>,
    pub le: bool,
}

pub struct Format {
    pub pcapng: bool,
    pub le: bool,
    pub linktype: u32,
}

#[cfg(windows)]
fn pread(f: &File, buf: &mut [u8], pos: u64) -> usize {
    use std::os::windows::fs::FileExt;
    let mut n = 0;
    while n < buf.len() {
        match f.seek_read(&mut buf[n..], pos + n as u64) {
            Ok(0) | Err(_) => break,
            Ok(k) => n += k,
        }
    }
    n
}

#[cfg(not(windows))]
fn pread(f: &File, buf: &mut [u8], pos: u64) -> usize {
    use std::os::unix::fs::FileExt;
    let mut n = 0;
    while n < buf.len() {
        match f.read_at(&mut buf[n..], pos + n as u64) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => break,
        }
    }
    n
}

/// 파일의 여러 곳을 앞에서 뒤로 차례로 읽는 창(pcap_index.WindowReader와 같은 방식).
/// 가까운 곳을 이어 읽으면 창을 키우고, 멀리 뛰면 작은 창으로 돌아간다.
pub struct Win {
    buf: Vec<u8>,
    len: usize,
    start: u64,
    size: usize,
}

const SMALL: usize = 8 << 10;
const LARGE: usize = 4 << 20;

impl Win {
    pub fn new() -> Win {
        Win { buf: Vec::new(), len: 0, start: 0, size: SMALL }
    }

    /// pos부터 최대 n바이트가 buf의 어디에 있는지(파일 끝이면 짧다).
    fn read(&mut self, f: &File, pos: u64, n: usize) -> (usize, usize) {
        let end = self.start + self.len as u64;
        if pos < self.start || pos + n as u64 > end {
            self.size = if pos >= end && pos - end <= self.size as u64 * 4 { (self.size * 2).min(LARGE) } else { SMALL };
            let want = self.size.max(n);
            if self.buf.len() < want {
                self.buf.resize(want, 0);
            }
            self.len = pread(f, &mut self.buf[..want], pos);
            self.start = pos;
        }
        let rel = (pos - self.start) as usize;
        (rel, (rel + n).min(self.len))
    }
}

/// pcap_index.read_packet: 색인에 적힌 위치의 패킷을 (링크 종류, 데이터)로 읽는다. 읽을 수 없으면 None.
fn packet<'w>(win: &'w mut Win, f: &File, fmt: &Format, ng: Option<&Ng>, off: u64) -> Option<(u32, &'w [u8])> {
    if !fmt.pcapng {
        let (a, b) = win.read(f, off, 16);
        if b - a < 16 {
            return None;
        }
        let caplen = rd32(&win.buf[a..b], 8, fmt.le);
        if caplen > MAX_PACKET {
            return None;
        }
        let (a, b) = win.read(f, off + 16, caplen as usize);
        return Some((fmt.linktype, &win.buf[a..b]));
    }
    let ng = ng?;
    let (first, le) = if ng.starts.len() > 1 {
        let i = ng.starts.partition_point(|&s| s <= off);
        ng.sections[if i == 0 { ng.sections.len() - 1 } else { i - 1 }]
    } else {
        (0, ng.le)
    };
    let (a, b) = win.read(f, off, 28);
    if b - a < 28 {
        return None;
    }
    let (iface, caplen) = (rd32(&win.buf[a..b], 8, le) as usize, rd32(&win.buf[a..b], 20, le));
    if caplen > MAX_PACKET {
        return None;
    }
    let linktype = ng.interfaces.get(iface + first)?.0;
    let (a, b) = win.read(f, off + 28, caplen as usize);
    Some((linktype, &win.buf[a..b]))
}

/// 색인의 요청 줄 하나(번호, 메서드, 주소의 앞 200글자).
pub struct Req {
    pub hid: u32,
    pub method: Box<str>,
    pub uri: Box<str>,
}

/// 본문을 읽을 연결 하나.
pub struct Job {
    pub cip: Addr,
    pub cport: u16,
    pub offs: Vec<u64>,
    pub reqs: Vec<Req>,
}

pub struct Batch {
    pub jobs: Vec<Job>,
    pub ng: Option<Arc<Ng>>,
}

/// (요청 번호, 요청 JSON, 응답 JSON)
pub type Rec = (u32, Option<String>, Option<String>);

struct Seg {
    seq: u32,
    at: usize,
    len: usize,
}

#[derive(Default)]
struct Half {
    segs: Vec<Seg>,
    syn: Option<u32>,
}

#[derive(Default)]
struct Buf {
    data: Vec<u8>,
    half: [Half; 2], // 0: 클라이언트→서버, 1: 서버→클라이언트
}

/// pcap_http.streams_from_packets의 한 방향: 순서번호대로 이어 붙인다. 패킷이 빠진 자리부터는 버린다.
fn stream(data: &[u8], h: &Half) -> Vec<u8> {
    let Some(head) = h.segs.first() else { return Vec::new() };
    // 연결 중간부터 잡힌 경우: 가장 앞선 순서번호를 시작으로 본다
    let base = h.syn.unwrap_or_else(|| {
        let min = h.segs.iter().map(|g| g.seq.wrapping_sub(head.seq) as i32).min().unwrap();
        head.seq.wrapping_add(min as u32)
    });
    let mut order: Vec<(u32, &[u8])> =
        h.segs.iter().map(|g| (g.seq.wrapping_sub(base), &data[g.at..g.at + g.len])).collect();
    order.sort(); // 같은 자리의 조각은 내용 순(파이썬의 튜플 정렬과 같다)
    let mut buf = Vec::with_capacity(h.segs.iter().map(|g| g.len).sum());
    for (rel, chunk) in order {
        let rel = rel as usize;
        if rel >= 0x8000_0000 { // 시작보다 앞선(오래된) 조각
            continue;
        }
        if rel > buf.len() { // 중간 패킷이 없다
            break;
        }
        if rel + chunk.len() > buf.len() {
            buf.extend_from_slice(&chunk[buf.len() - rel..]);
        }
    }
    buf
}

/// 연결 하나: 요청·응답을 짝지어 색인의 요청 줄에 맞추고(pcap_viewer.map_pairs) JSON 본문을 뽑는다.
fn flow(job: &Job, buf: &Buf) -> Result<Vec<Rec>, Defer> {
    let (up, down) = (stream(&buf.data, &buf.half[0]), stream(&buf.data, &buf.half[1]));
    let requests = messages(&up, true, &[])?;
    let methods: Vec<&[u8]> = requests.iter().map(|m| m.p0).collect();
    let responses = messages(&down, false, &methods)?;
    let rows = &job.reqs;
    let mut map: Vec<Option<usize>> = vec![None; rows.len()];
    if requests.len() == rows.len() {
        map.iter_mut().enumerate().for_each(|(i, m)| *m = Some(i));
    } else {
        let mut j = 0;
        for (pi, m) in requests.iter().enumerate() {
            let (method, uri) = (String::from_utf8_lossy(m.p0), String::from_utf8_lossy(m.p1));
            let end = uri.char_indices().nth(200).map_or(uri.len(), |(i, _)| i);
            if let Some(k) = (j..rows.len()).find(|&k| *rows[k].method == *method && *rows[k].uri == uri[..end]) {
                map[k] = Some(pi);
                j = k + 1;
            }
        }
    }
    let mut out = Vec::with_capacity(rows.len());
    for (row, pair) in rows.iter().zip(map) {
        out.push(match pair {
            Some(pi) => (row.hid, body_json(&requests[pi])?, match responses.get(pi) {
                Some(r) => body_json(r)?,
                None => None,
            }),
            None => (row.hid, None, None),
        });
    }
    Ok(out)
}

/// 연결 묶음의 패킷을 파일 순서대로 한 번 지나가며 읽고(pcap_http.read_flows), 연결마다 본문을 뽑는다.
/// (결과, 파이썬에게 넘길 연결 수)
/// 시험용: 환경변수 PVINDEX_FAULT=<n>이면 첫 요청 번호가 n의 배수인 연결을 읽다 일부러 실패하고,
/// b<n>이면 그런 연결로 시작하는 묶음을 패킷 읽는 단계에서 실패시킨다. 돌려주는 값: (연결 쪽 n, 묶음 쪽 n). 0이면 끈 것.
fn fault() -> (u32, u32) {
    static F: OnceLock<(u32, u32)> = OnceLock::new();
    *F.get_or_init(|| {
        let v = std::env::var("PVINDEX_FAULT").unwrap_or_default();
        match v.strip_prefix('b') {
            Some(n) => (0, n.parse().unwrap_or(0)),
            None => (v.parse().unwrap_or(0), 0),
        }
    })
}

fn hit(job: Option<&Job>, n: u32) -> bool {
    n != 0 && job.and_then(|j| j.reqs.first()).is_some_and(|r| r.hid % n == 0)
}

/// 예상하지 못한 실패(panic)를 붙잡는다. 연결 하나에서 문제가 나도 색인기 전체가 죽지 않게 한다.
fn guarded<T>(f: impl FnOnce() -> T) -> Option<T> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).ok()
}

/// 연결 묶음을 읽는다. 돌려주는 값: (본문 줄들, 파이썬에게 넘긴 연결 수, 그중 읽다 실패해서 넘긴 연결 수).
pub fn run(f: &File, fmt: &Format, win: &mut Win, batch: &Batch) -> (Vec<Rec>, u64, u64) {
    let jobs = &batch.jobs;
    if hit(jobs.first(), fault().1) {
        panic!("시험용 실패(묶음)");
    }
    let mut order: Vec<(u64, u32)> = Vec::with_capacity(jobs.iter().map(|j| j.offs.len()).sum());
    for (i, job) in jobs.iter().enumerate() {
        order.extend(job.offs.iter().map(|&o| (o, i as u32)));
    }
    order.sort_unstable();
    let mut bufs: Vec<Buf> = jobs.iter().map(|_| Buf::default()).collect();
    for (off, i) in order {
        let Some((linktype, data)) = packet(win, f, fmt, batch.ng.as_deref(), off) else { continue };
        let Some(r) = dissect(linktype, data) else { continue };
        if r.proto != 6 {
            continue;
        }
        let (job, buf) = (&jobs[i as usize], &mut bufs[i as usize]);
        let side = !(r.src == job.cip && r.sp == job.cport) as usize;
        if r.flags & 2 != 0 {
            buf.half[side].syn = Some(r.seq.wrapping_add(1));
        }
        if r.pe > r.ps {
            buf.half[side].segs.push(Seg { seq: r.seq, at: buf.data.len(), len: r.pe - r.ps });
            buf.data.extend_from_slice(&data[r.ps..r.pe]);
        }
    }
    let (mut out, mut deferred, mut failed) = (Vec::new(), 0, 0);
    let n = fault().0;
    for (job, buf) in jobs.iter().zip(&bufs) {
        let read = guarded(|| {
            if hit(Some(job), n) {
                panic!("시험용 실패(연결)");
            }
            flow(job, buf)
        });
        match read {
            Some(Ok(recs)) => out.extend(recs),
            Some(Err(Defer)) => deferred += 1,
            None => (deferred, failed) = (deferred + 1, failed + 1), // 이 연결만 파이썬에게 넘긴다
        }
    }
    (out, deferred, failed)
}

/// 본문 읽기 스레드: 연결 묶음을 받아 읽고 결과를 쓰는 쪽에 넘긴다.
pub fn worker(f: File, fmt: Arc<Format>, jobs: Arc<Mutex<Receiver<Batch>>>, recs: SyncSender<Vec<Rec>>,
              deferred: Arc<AtomicU64>, failed: Arc<AtomicU64>) {
    let mut win = Win::new();
    loop {
        let batch = jobs.lock().unwrap().recv();
        let Ok(batch) = batch else { return };
        let (out, late, bad) = match guarded(|| run(&f, &fmt, &mut win, &batch)) {
            Some(r) => r,
            None => {
                // 패킷을 다시 읽다 실패했다: 이 묶음의 연결을 모두 파이썬에게 넘기고, 읽던 창은 새로 만든다
                win = Win::new();
                let n = batch.jobs.len() as u64;
                (Vec::new(), n, n)
            }
        };
        deferred.fetch_add(late, Ordering::Relaxed);
        failed.fetch_add(bad, Ordering::Relaxed);
        if !out.is_empty() && recs.send(out).is_err() {
            return;
        }
    }
}

// ---------------------------------------------------------------- 파이썬과 견줘 보는 시험용

fn hex(b: &[u8]) -> String {
    b.iter().map(|c| format!("{c:02x}")).collect()
}

/// 시험 입력(종류 1바이트 + 길이를 앞에 단 필드 셋)을 읽어 줄마다 결과를 적는다.
/// Z: 압축 풀기, J: 본문 → JSON, M: 메시지 해석.
pub fn selftest(input: &str, output: &str) {
    let data = std::fs::read(input).expect("시험 입력을 읽을 수 없습니다");
    let mut out = String::new();
    let mut i = 0;
    while i < data.len() {
        let kind = data[i];
        i += 1;
        let mut field = || {
            let n = u32::from_le_bytes(data[i..i + 4].try_into().unwrap()) as usize;
            i += 4 + n;
            &data[i - n..i]
        };
        let (a, b, c) = (field(), field(), field());
        match kind {
            b'Z' => {
                for auto in [true, false] {
                    match inflate(a, auto) {
                        Some((v, total)) => out += &format!("{total} {} ", crc32(&v)),
                        None => out += "E ",
                    }
                }
            }
            b'J' => match json_of(a, a.len() as u64, b) {
                Ok(Some(t)) => out += &format!("T {}", hex(t.as_bytes())),
                Ok(None) => out += "N",
                Err(Defer) => out += "D",
            },
            _ => {
                let methods: Vec<&[u8]> = if c.is_empty() { Vec::new() } else { c.split(|&x| x == b'\n').collect() };
                match messages(a, b == b"1", &methods) {
                    Err(Defer) => out += "D",
                    Ok(list) => {
                        for m in list {
                            out += &format!("{} {} {} {} {} ", hex(String::from_utf8_lossy(m.p0).as_bytes()),
                                            hex(String::from_utf8_lossy(m.p1).as_bytes()), m.raw.len(),
                                            hex(String::from_utf8_lossy(m.enc).as_bytes()),
                                            hex(String::from_utf8_lossy(m.ctype).as_bytes()));
                            match decode(&m.raw, m.enc) {
                                Some((v, total)) => out += &format!("{total} {};", crc32(&v)),
                                None => out += "X;",
                            }
                        }
                    }
                }
            }
        }
        out.push('\n');
    }
    std::fs::write(output, out).expect("시험 결과를 쓸 수 없습니다");
}
