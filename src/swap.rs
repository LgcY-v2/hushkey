//! The one place where a stand-in becomes a real key, and where a real key
//! coming back is turned into the stand-in again.

use std::collections::VecDeque;
use std::io;
use std::ops::Range;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use base64::Engine;
use base64::engine::general_purpose::{GeneralPurpose, STANDARD as B64, URL_SAFE};
use bytes::Bytes;
use hyper::Method;
use hyper::body::{Body, Frame, SizeHint};
use hyper::header::{AUTHORIZATION, HeaderMap, HeaderName, HeaderValue};
use zeroize::Zeroizing;

use crate::vault::is_name_byte;

/// What stands in files, variables, and settings instead of a key.
pub const REFERENCE: &str = "hushkey:";

/// The names in a text such as `postgres://shop:hushkey:DB_PASSWORD@db:5432`.
pub fn names_in(text: &str) -> Vec<&str> {
    references(text).into_iter().map(|(name, _)| name).collect()
}

/// Every `hushkey:NAME` in a text: the name, and where all of it stands.
pub fn references(text: &str) -> Vec<(&str, Range<usize>)> {
    let mut all = Vec::new();
    replace_names(text, |name| {
        all.push((&text[name.clone()], name.start - REFERENCE.len()..name.end));
        None
    });
    all
}

/// Puts something else in the place of every `hushkey:NAME`.
pub fn replace_names(text: &str, mut with: impl FnMut(Range<usize>) -> Option<String>) -> String {
    let (mut out, mut done) = (String::new(), 0);
    while let Some(at) = text[done..].find(REFERENCE).map(|at| done + at) {
        let start = at + REFERENCE.len();
        let length = text[start..].bytes().take_while(|b| is_name_byte(*b));
        let end = start + length.count();
        out.push_str(&text[done..at]);
        let has = |letter: fn(&u8) -> bool| text.as_bytes()[start..end].iter().any(letter);
        // In `postgres://hushkey:s3cret@`, it is a user. A key there has a name such as
        // `TOKEN` or `GITHUB_TOKEN-2`, and nothing else.
        let is_all = text[end..].starts_with(['@', ':']);
        let is_word = has(|b| b"_-".contains(b)) || !has(u8::is_ascii_digit);
        let is_name = is_all && is_word && !has(u8::is_ascii_lowercase);
        if text[..at].ends_with("://") && !is_name {
            out.push_str(REFERENCE);
            done = start;
            continue;
        }
        // `hushkey:8080` is a port.
        match has(u8::is_ascii_alphabetic)
            .then(|| with(start..end))
            .flatten()
        {
            Some(new) => out.push_str(&new),
            None => out.push_str(&text[at..end]),
        }
        done = end;
    }
    out.push_str(&text[done..]);
    out
}

/// Where a key may be written. Nothing outside these places is ever swapped,
/// so a stand-in sent in a body, a path, or another header stays worthless.
#[derive(Clone, Debug, PartialEq)]
pub enum Place {
    Bearer,
    /// Alone in `Authorization`, without a scheme.
    Token,
    Basic,
    Header(HeaderName),
}

impl Place {
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "bearer" => Some(Self::Bearer),
            "token" => Some(Self::Token),
            "basic" => Some(Self::Basic),
            _ => text
                .strip_prefix("header:")
                .and_then(|name| name.parse().ok())
                .map(Self::Header),
        }
    }
}

/// A key that programs in one run may use by its stand-in or its name.
pub struct Grant {
    pub name: String,
    pub stand_in: String,
    pub hosts: Vec<String>,
    pub places: Vec<Place>,
    pub read_only: bool,
}

/// A stand-in or a name found where a key belongs. `put` writes the real key.
#[derive(Debug, PartialEq)]
pub struct Found {
    /// Index of the grant.
    pub grant: usize,
    header: usize,
    shape: Shape,
}

#[derive(Debug, PartialEq)]
enum Shape {
    Alone,
    After { scheme: String },
    Password { scheme: String, user: String },
    User { scheme: String, password: String },
}

#[derive(Debug, PartialEq)]
pub enum Refused {
    /// The key belongs to other hosts.
    Host(String),
    /// The key is not used in this header.
    Place(String),
    /// The key may only read.
    Method(String),
}

/// Text that must not reach the program, and what it is replaced with.
pub type Pairs = Vec<(Zeroizing<Vec<u8>>, Vec<u8>)>;

/// Finds the keys a request asks for and checks each against its rule. The
/// request is not changed.
pub fn find(
    grants: &[Grant],
    host: &str,
    method: &Method,
    headers: &HeaderMap,
) -> Result<Vec<Found>, Refused> {
    let mut all = Vec::new();
    for (header, (name, value)) in headers.iter().enumerate() {
        let Ok(text) = value.to_str() else { continue };
        let Some((grant, place, shape)) = find_in(grants, name, text) else {
            continue;
        };
        let Grant {
            name,
            hosts,
            places,
            read_only,
            ..
        } = &grants[grant];
        if !hosts.iter().any(|h| h == host) {
            return Err(Refused::Host(name.clone()));
        }
        if !places.contains(&place) {
            return Err(Refused::Place(name.clone()));
        }
        if *read_only && method != Method::GET && method != Method::HEAD {
            return Err(Refused::Method(name.clone()));
        }
        all.push(Found {
            grant,
            header,
            shape,
        });
    }
    Ok(all)
}

fn find_in(grants: &[Grant], name: &HeaderName, text: &str) -> Option<(usize, Place, Shape)> {
    let whole = |text: &str| {
        grants.iter().position(|g| {
            text == g.stand_in || text.strip_prefix(REFERENCE).is_some_and(|n| n == g.name)
        })
    };
    let text = text.trim();
    if name != AUTHORIZATION {
        return Some((whole(text)?, Place::Header(name.clone()), Shape::Alone));
    }
    let Some((scheme, rest)) = text.split_once(' ') else {
        return Some((whole(text)?, Place::Token, Shape::Alone));
    };
    let (scheme, rest) = (scheme.to_owned(), rest.trim());
    if scheme.eq_ignore_ascii_case("bearer") || scheme.eq_ignore_ascii_case("token") {
        return Some((whole(rest)?, Place::Bearer, Shape::After { scheme }));
    }
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let login = String::from_utf8(B64.decode(rest).ok()?).ok()?;
    // A name has a colon of its own, so try every way to cut the login in two.
    let cuts = login.match_indices(':').map(|(at, _)| login.split_at(at));
    cuts.filter_map(|(user, password)| {
        let password = &password[1..];
        let shape = if let Some(grant) = whole(password) {
            let user = user.to_owned();
            (
                grant,
                Place::Basic,
                Shape::Password {
                    scheme: scheme.clone(),
                    user,
                },
            )
        } else {
            let password = password.to_owned();
            (
                whole(user)?,
                Place::Basic,
                Shape::User {
                    scheme: scheme.clone(),
                    password,
                },
            )
        };
        Some(shape)
    })
    .next()
}

impl Found {
    /// Writes the real key into the request and adds what the reply must hide.
    pub fn put(
        self,
        grant: &Grant,
        real: &Zeroizing<String>,
        headers: &mut HeaderMap,
        pairs: &mut Pairs,
    ) {
        let stand_in = &grant.stand_in;
        let login = |user: &str, password: &str| {
            Zeroizing::new(B64.encode(Zeroizing::new(format!("{user}:{password}")).as_bytes()))
        };
        let mut encoded = None;
        let new = Zeroizing::new(match &self.shape {
            Shape::Alone => real.to_string(),
            Shape::After { scheme } => format!("{scheme} {}", real.as_str()),
            Shape::Password { scheme, user } => {
                let (new, old) = (login(user, real), login(user, stand_in));
                let text = format!("{scheme} {}", new.as_str());
                encoded = Some((new, old));
                text
            }
            Shape::User { scheme, password } => {
                let (new, old) = (login(real, password), login(stand_in, password));
                let text = format!("{scheme} {}", new.as_str());
                encoded = Some((new, old));
                text
            }
        });
        let mut value = HeaderValue::from_str(&new).expect("a checked key is a valid header");
        value.set_sensitive(true);
        *headers.iter_mut().nth(self.header).expect("found above").1 = value;
        let bytes = |text: &str| text.as_bytes().to_vec();
        pairs.push((Zeroizing::new(bytes(real)), bytes(stand_in)));
        // The whole login comes before the key inside it.
        if let Some((new, old)) = encoded {
            pairs.push((Zeroizing::new(bytes(&new)), bytes(&old)));
            pairs.extend(disguises(new.as_bytes(), old.as_bytes()));
        }
        pairs.extend(disguises(real.as_bytes(), stand_in.as_bytes()));
    }
}

/// The key as common encodings write it, each with the stand-in written the same way.
fn disguises(real: &[u8], stand_in: &[u8]) -> Pairs {
    type Encode = fn(&[u8]) -> String;
    let escaped: [Encode; 6] = [
        |key| key.iter().map(|b| format!("{b:02x}")).collect(),
        |key| key.iter().map(|b| format!("{b:02X}")).collect(),
        |key| in_address(key, |b| format!("%{b:02x}")),
        |key| in_address(key, |b| format!("%{b:02X}")),
        in_json,
        |key| in_json(key).replace('/', r"\/"),
    ];
    // What base64 makes of a key depends on how many bytes stand before it.
    let base64: [Encode; 6] = [
        |key| inside_base64(&B64, 0, key),
        |key| inside_base64(&B64, 1, key),
        |key| inside_base64(&B64, 2, key),
        |key| inside_base64(&URL_SAFE, 0, key),
        |key| inside_base64(&URL_SAFE, 1, key),
        |key| inside_base64(&URL_SAFE, 2, key),
    ];
    let mut pairs = Pairs::new();
    for encode in escaped.into_iter().chain(base64) {
        let new = Zeroizing::new(encode(real).into_bytes());
        if *new != real && pairs.iter().all(|(known, _)| *known != new) {
            pairs.push((new, encode(stand_in).into_bytes()));
        }
    }
    pairs
}

fn in_address(key: &[u8], escape: fn(u8) -> String) -> String {
    let one = |b: &u8| match b {
        b'-' | b'.' | b'_' | b'~' => char::from(*b).to_string(),
        _ if b.is_ascii_alphanumeric() => char::from(*b).to_string(),
        _ => escape(*b),
    };
    key.iter().map(one).collect()
}

fn in_json(key: &[u8]) -> String {
    let key = String::from_utf8_lossy(key);
    key.replace('\\', r"\\").replace('"', r#"\""#)
}

/// The letters that stand for `key` alone when `before` other bytes precede it.
fn inside_base64(engine: &GeneralPurpose, before: usize, key: &[u8]) -> String {
    let whole = Zeroizing::new([&[0; 2][..before], key].concat());
    let text = Zeroizing::new(engine.encode(&*whole));
    text[(before * 8).div_ceil(6)..whole.len() * 8 / 6].to_owned()
}

pub fn hide_in_headers(pairs: &Pairs, headers: &mut HeaderMap) {
    for value in headers.values_mut() {
        let mut bytes = value.as_bytes().to_vec();
        let mut changed = false;
        for (real, stand_in) in pairs {
            while let Some(at) = position(&bytes, real) {
                bytes.splice(at..at + real.len(), stand_in.iter().copied());
                changed = true;
            }
        }
        if changed {
            *value = HeaderValue::from_bytes(&bytes).unwrap_or(HeaderValue::from_static("hidden"));
        }
    }
}

fn position(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    memchr::memmem::find(haystack, needle)
}

/// Replaces one text in a stream. It holds bytes back only while the end of
/// what it has seen could be the start of that text.
struct Hider {
    real: Zeroizing<Vec<u8>>,
    stand_in: Vec<u8>,
    held: Vec<u8>,
}

impl Hider {
    fn new(real: Zeroizing<Vec<u8>>, stand_in: Vec<u8>) -> Self {
        Self {
            real,
            stand_in,
            held: Vec::new(),
        }
    }

    fn push(&mut self, chunk: &[u8], last: bool) -> Vec<u8> {
        let mut input = std::mem::take(&mut self.held);
        input.extend_from_slice(chunk);
        let mut out = Vec::with_capacity(input.len());
        let mut rest = &input[..];
        while let Some(at) = position(rest, &self.real) {
            out.extend_from_slice(&rest[..at]);
            out.extend_from_slice(&self.stand_in);
            rest = &rest[at + self.real.len()..];
        }
        let keep = if last { 0 } else { self.possible_start(rest) };
        out.extend_from_slice(&rest[..rest.len() - keep]);
        self.held = rest[rest.len() - keep..].to_vec();
        out
    }

    fn possible_start(&self, tail: &[u8]) -> usize {
        let longest = tail.len().min(self.real.len() - 1);
        (1..=longest)
            .rev()
            .find(|&n| self.real.starts_with(&tail[tail.len() - n..]))
            .unwrap_or(0)
    }
}

/// A reply body with every real key turned back into its stand-in.
pub struct Hidden<B> {
    inner: B,
    hiders: Vec<Hider>,
    trailers: Option<HeaderMap>,
    pairs: Pairs,
    done: bool,
}

impl<B> Hidden<B> {
    pub fn new(inner: B, pairs: Pairs) -> Self {
        let hiders = pairs
            .iter()
            .map(|(real, stand_in)| Hider::new(real.clone(), stand_in.clone()))
            .collect();
        Self {
            inner,
            hiders,
            trailers: None,
            pairs,
            done: false,
        }
    }

    fn pass(&mut self, chunk: &[u8], last: bool) -> Bytes {
        let mut data = chunk.to_vec();
        for hider in &mut self.hiders {
            data = hider.push(&data, last);
        }
        data.into()
    }
}

impl<B> Body for Hidden<B>
where
    B: Body<Data = Bytes> + Unpin,
{
    type Data = Bytes;
    type Error = B::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, B::Error>>> {
        loop {
            if self.done {
                return Poll::Ready(self.trailers.take().map(|t| Ok(Frame::trailers(t))));
            }
            let data = match ready!(Pin::new(&mut self.inner).poll_frame(cx)) {
                Some(Err(error)) => return Poll::Ready(Some(Err(error))),
                Some(Ok(frame)) => match frame.into_data() {
                    Ok(data) if self.hiders.is_empty() => data,
                    Ok(data) => self.pass(&data, false),
                    Err(frame) => {
                        if let Ok(mut trailers) = frame.into_trailers() {
                            hide_in_headers(&self.pairs, &mut trailers);
                            self.trailers = Some(trailers);
                        }
                        continue;
                    }
                },
                None => {
                    self.done = true;
                    self.pass(&[], true)
                }
            };
            if !data.is_empty() {
                return Poll::Ready(Some(Ok(Frame::data(data))));
            }
        }
    }

    fn size_hint(&self) -> SizeHint {
        let same_length = self.pairs.iter().all(|(a, b)| a.len() == b.len());
        if same_length {
            self.inner.size_hint()
        } else {
            SizeHint::default()
        }
    }

    fn is_end_stream(&self) -> bool {
        self.hiders.is_empty() && self.inner.is_end_stream()
    }
}

/// The real key in the messages a host sends over a WebSocket. The length of a
/// frame is announced before its bytes, so the stand-in is cut or filled to the
/// same length. A message may come in several frames, with the key across them.
pub struct HiddenMessages {
    hiders: Vec<Hider>,
    /// What has arrived of the next head.
    head: Vec<u8>,
    /// Bytes of the current frame that have not arrived yet.
    left: u64,
    /// The current frame ends its message.
    is_last: bool,
    written: u64,
    /// Heads that follow bytes still held back, and how many are written by then.
    waiting: VecDeque<(u64, Vec<u8>)>,
}

impl HiddenMessages {
    pub fn new(pairs: &Pairs) -> Self {
        let hiders = pairs.iter().map(|(real, stand_in)| {
            let mut same = stand_in.clone();
            same.resize(real.len(), b'*');
            Hider::new(real.clone(), same)
        });
        Self {
            hiders: hiders.collect(),
            head: Vec::new(),
            left: 0,
            is_last: true,
            written: 0,
            waiting: VecDeque::new(),
        }
    }

    /// Fails at a frame that cannot be read for the key.
    pub fn pass(&mut self, mut chunk: &[u8]) -> io::Result<Vec<u8>> {
        let mut out = Vec::with_capacity(chunk.len());
        while !chunk.is_empty() {
            if self.left == 0 {
                self.head.push(chunk[0]);
                chunk = &chunk[1..];
                let Some(length) = frame_length(&self.head)? else {
                    continue;
                };
                // A ping or a close may stand between two pieces of a message.
                let is_alone = self.head[0] & 0x08 != 0;
                if is_alone {
                    if (self.head.len() as u64) < 2 + length {
                        continue;
                    }
                    let mut data = self.head.split_off(2);
                    for hider in &mut self.hiders {
                        let held = std::mem::take(&mut hider.held);
                        data = hider.push(&data, true);
                        hider.held = held;
                    }
                    self.head.extend(data);
                } else {
                    self.left = length;
                    self.is_last = self.head[0] & 0x80 != 0;
                }
                let held: usize = self.hiders.iter().map(|hider| hider.held.len()).sum();
                let head = std::mem::take(&mut self.head);
                self.waiting.push_back((self.written + held as u64, head));
                if is_alone {
                    self.write(&[], &mut out);
                    continue;
                }
            }
            let here = usize::try_from(self.left).unwrap_or(usize::MAX);
            let (data, rest) = chunk.split_at(here.min(chunk.len()));
            chunk = rest;
            self.left -= data.len() as u64;
            let mut data = data.to_vec();
            for hider in &mut self.hiders {
                data = hider.push(&data, self.is_last && self.left == 0);
            }
            self.write(&data, &mut out);
        }
        Ok(out)
    }

    /// Writes cleaned bytes, and each head where its frame begins.
    fn write(&mut self, mut data: &[u8], out: &mut Vec<u8>) {
        while let Some((at, head)) = self.waiting.front()
            && let Some((before, after)) = data.split_at_checked((at - self.written) as usize)
        {
            out.extend_from_slice(before);
            out.extend_from_slice(head);
            self.written = *at;
            self.waiting.pop_front();
            data = after;
        }
        out.extend_from_slice(data);
        self.written += data.len() as u64;
    }
}

/// The payload length once a frame's head is complete. A host never masks, and
/// nobody gave the reserved bits a meaning, so such a frame ends the connection.
fn frame_length(head: &[u8]) -> io::Result<Option<u64>> {
    let &[first, second, ref rest @ ..] = head else {
        return Ok(None);
    };
    let is_long_ping = first & 0x08 != 0 && second > 125;
    if first & 0x70 != 0 || second & 0x80 != 0 || is_long_ping {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let wide = match second {
        126 => 2,
        127 => 8,
        short => return Ok(Some(short.into())),
    };
    let sum = |bytes: &[u8]| bytes.iter().fold(0, |sum, b| sum << 8 | u64::from(*b));
    Ok(rest.get(..wide).map(sum))
}

/// A worthless token with the length and the public start of the real key and at
/// least 22 random letters or digits (130 bits).
pub fn make_stand_in(start: &str, length: usize) -> String {
    const LETTERS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    let mut text = format!("{start}hushkey");
    let full = length.max(text.len() + 22);
    while text.len() < full {
        let mut byte = [0u8; 1];
        aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut byte)
            .expect("Windows random source");
        // 248 is the largest multiple of 62 in a byte, so every letter is equally likely.
        if byte[0] < 248 {
            text.push(LETTERS[usize::from(byte[0] % 62)] as char);
        }
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::providers::known_start;

    const REAL: &str = "sk-proj-REALREALREALREALREALREALREALREAL1234";
    const HOST: &str = "api.openai.com";

    fn real() -> Zeroizing<String> {
        Zeroizing::new(REAL.into())
    }

    fn grant() -> Grant {
        Grant {
            name: "OPENAI_API_KEY".into(),
            stand_in: make_stand_in(known_start(REAL), REAL.len()),
            hosts: vec![HOST.into()],
            places: ["bearer", "token", "basic", "header:x-api-key"]
                .map(|p| Place::parse(p).unwrap())
                .to_vec(),
            read_only: false,
        }
    }

    fn headers(name: &'static str, value: &str) -> HeaderMap {
        let mut map = HeaderMap::new();
        map.insert("accept", "*/*".parse().unwrap());
        map.insert(name, value.parse().unwrap());
        map
    }

    /// Swaps one header the way the gate does.
    fn swap(grant: &Grant, name: &'static str, value: &str) -> (String, Pairs) {
        let mut map = headers(name, value);
        let grants = std::slice::from_ref(grant);
        let mut pairs = Pairs::new();
        for found in find(grants, HOST, &Method::POST, &map).unwrap() {
            found.put(grant, &real(), &mut map, &mut pairs);
        }
        (map[name].to_str().unwrap().to_owned(), pairs)
    }

    #[test]
    fn a_stand_in_has_the_shape_but_no_secret() {
        let one = make_stand_in("sk-proj-", REAL.len());
        assert_eq!(one.len(), REAL.len());
        assert!(one.starts_with("sk-proj-hushkey"));
        assert_ne!(one, make_stand_in("sk-proj-", REAL.len()));
        assert_eq!(make_stand_in("", 12).len(), 29);
        assert_eq!(known_start("sk-proj-abc"), "sk-proj-");
        assert_eq!(known_start("my-own-secret-format"), "");
    }

    #[test]
    fn a_name_works_wherever_the_stand_in_does() {
        let g = grant();
        let stand_in = g.stand_in.clone();
        let b64 = |text: &str| B64.encode(text);
        for key in [stand_in.as_str(), "hushkey:OPENAI_API_KEY"] {
            for (name, sent, want) in [
                (
                    "authorization",
                    format!("Bearer {key}"),
                    format!("Bearer {REAL}"),
                ),
                (
                    "authorization",
                    format!("token {key}"),
                    format!("token {REAL}"),
                ),
                ("authorization", key.to_owned(), REAL.to_owned()),
                ("x-api-key", key.to_owned(), REAL.to_owned()),
                (
                    "authorization",
                    format!("Basic {}", b64(&format!("x:{key}"))),
                    format!("Basic {}", b64(&format!("x:{REAL}"))),
                ),
                (
                    "authorization",
                    format!("Basic {}", b64(&format!("{key}:"))),
                    format!("Basic {}", b64(&format!("{REAL}:"))),
                ),
            ] {
                let (got, pairs) = swap(&g, name, &sent);
                assert_eq!(got, want, "{name}: {sent}");
                assert_eq!(pairs[0].1, stand_in.as_bytes());
                let login = sent.strip_prefix("Basic ").map(str::as_bytes);
                assert!(key != stand_in || login.is_none() || pairs[1].1 == login.unwrap());
            }
        }
        let longer = swap(&g, "x-api-key", "hushkey:OPENAI_API_KEY_2");
        assert!(longer.1.is_empty(), "names compare exactly");
    }

    #[test]
    fn a_key_stays_with_its_host_place_and_method() {
        let mut g = [grant()];
        let token = format!("Bearer {}", g[0].stand_in);
        let name = || "OPENAI_API_KEY".to_owned();
        let ok = headers("authorization", &token);
        let look =
            |g: &[Grant], host: &str, method: Method, map: &HeaderMap| find(g, host, &method, map);
        assert_eq!(
            look(&g, "evil.example", Method::GET, &ok),
            Err(Refused::Host(name()))
        );
        assert_eq!(
            look(
                &g,
                HOST,
                Method::GET,
                &headers("user-agent", &g[0].stand_in)
            ),
            Err(Refused::Place(name()))
        );
        let inside = headers("user-agent", &format!("x {} y", g[0].stand_in));
        assert_eq!(look(&g, HOST, Method::GET, &inside), Ok(vec![]));
        g[0].read_only = true;
        assert_eq!(look(&g, HOST, Method::HEAD, &ok).unwrap().len(), 1);
        assert_eq!(
            look(&g, HOST, Method::DELETE, &ok),
            Err(Refused::Method(name()))
        );
    }

    #[test]
    fn finds_names_inside_longer_values() {
        let url = "postgres://shop:hushkey:DB_PASSWORD@db.internal:5432/shop";
        assert_eq!(names_in(url), ["DB_PASSWORD"]);
        assert_eq!(names_in("http://hushkey:8080/ hushkey: x"), [""; 0]);
        assert_eq!(names_in("postgres://hushkey:s3cret@db"), [""; 0]);
        assert_eq!(names_in("postgres://hushkey:ABC1234@db"), [""; 0]);
        assert_eq!(names_in("postgres://hushkey:AB_CD123!@db"), [""; 0]);
        assert_eq!(names_in("postgres://hushkey:hushkey:DB@db"), ["DB"]);
        for name in ["GITHUB_TOKEN", "TOKEN", "TOKEN-2"] {
            assert_eq!(names_in(&format!("https://hushkey:{name}@x")), [name]);
        }
        let filled = replace_names(url, |name| {
            (&url[name] == "DB_PASSWORD").then(|| "real".into())
        });
        assert_eq!(filled, "postgres://shop:real@db.internal:5432/shop");
        let two = "a=hushkey:A.b, hushkey:C-2 hushkey:D";
        assert_eq!(names_in(two), ["A.b", "C-2", "D"]);
        assert_eq!(replace_names(two, |_| None), two);
    }

    #[test]
    fn hides_the_key_at_every_split() {
        let stand_in = grant().stand_in;
        let text = format!("a{REAL}b sk-proj-REAL {REAL}{REAL}s");
        let want = text.replace(REAL, &stand_in);
        for size in 1..text.len() {
            let mut hider = Hider::new(Zeroizing::new(REAL.into()), stand_in.clone().into());
            let mut out = Vec::new();
            for chunk in text.as_bytes().chunks(size) {
                out.extend(hider.push(chunk, false));
            }
            out.extend(hider.push(&[], true));
            assert_eq!(String::from_utf8(out).unwrap(), want, "chunk size {size}");
        }
    }

    #[test]
    fn hides_the_key_in_common_encodings() {
        let real = "ab/cd+REALREALREALREALREALREAL==";
        let stand_in = make_stand_in("", real.len());
        let pairs = disguises(real.as_bytes(), stand_in.as_bytes());
        let hide = |text: String| {
            let mut data = text.into_bytes();
            for (real, stand_in) in &pairs {
                let mut hider = Hider::new(real.clone(), stand_in.clone());
                data = hider.push(&data, true);
            }
            String::from_utf8(data).unwrap()
        };
        for before in ["", "x", "xy", "xyz", "user:"] {
            let login = |key: &str| format!("{before}{key}:and more");
            for engine in [B64, URL_SAFE] {
                let shown = engine.decode(hide(engine.encode(login(real)))).unwrap();
                let shown = String::from_utf8_lossy(&shown);
                // The letters at both ends are shared with the text around the key.
                let inside = &stand_in[1..stand_in.len() - 1];
                assert!(shown.contains(inside), "{before}: {shown}");
            }
        }
        let hex = |key: &str| key.bytes().map(|b| format!("{b:02x}")).collect::<String>();
        assert_eq!(hide(hex(real)), hex(&stand_in));
        assert_eq!(
            hide(hex(real).to_uppercase()),
            hex(&stand_in).to_uppercase()
        );
        let url = "ab%2Fcd%2BREALREALREALREALREALREAL%3D%3D";
        assert_eq!(
            hide(format!("?key={url}&n=1")),
            format!("?key={stand_in}&n=1")
        );
        assert_eq!(hide(url.to_lowercase().replace("realreal", "REALREAL")), {
            stand_in.clone()
        });
        assert_eq!(hide(real.replace('/', r"\/")), stand_in);

        // A key with the two characters that JSON always escapes.
        let odd = r#"ab/c"d\REALREALREALREAL"#;
        let pairs = disguises(odd.as_bytes(), b"stand-in");
        let json = serde_json::to_string(odd).unwrap();
        for text in [json.replace('/', r"\/"), json] {
            let clean = |data: Vec<u8>, (real, stand_in): &(Zeroizing<Vec<u8>>, Vec<u8>)| {
                Hider::new(real.clone(), stand_in.clone()).push(&data, true)
            };
            let shown = pairs.iter().fold(text.into_bytes(), clean);
            assert_eq!(String::from_utf8(shown).unwrap(), r#""stand-in""#);
        }
    }

    #[test]
    fn hides_a_login_in_common_encodings() {
        let g = grant();
        let login = format!("Basic {}", B64.encode(format!("x:{}", g.stand_in)));
        let (sent, pairs) = swap(&g, "authorization", &login);
        let sent = sent.strip_prefix("Basic ").unwrap();
        let hidden = |text: String| pairs.iter().any(|(real, _)| **real == text.as_bytes());
        assert!(hidden(sent.bytes().map(|b| format!("{b:02x}")).collect()));
        assert!(hidden(sent.replace('=', "%3D")) || !sent.contains('='));
        assert!(hidden(inside_base64(&B64, 0, sent.as_bytes())));
    }

    #[test]
    fn holds_nothing_back_at_the_end_of_an_event() {
        let mut hider = Hider::new(Zeroizing::new(REAL.into()), grant().stand_in.into());
        let event = b"data: {\"n\":1}\n\n";
        assert_eq!(hider.push(event, false), event);
    }

    #[test]
    fn hides_the_key_in_messages_and_never_delays_one() {
        let frame = |text: &str| {
            let mut frame = vec![0x81, 126, 0, 0];
            frame[2..4].copy_from_slice(&(text.len() as u16).to_be_bytes());
            frame.extend(text.bytes());
            frame
        };
        let short = grant().stand_in[..20].to_owned();
        let pairs = vec![(Zeroizing::new(REAL.into()), short.clone().into_bytes())];
        let filled = format!("{short}{}", "*".repeat(REAL.len() - 20));
        // The second message ends like the start of the key, and still arrives.
        let (one, two) = (format!("you sent {REAL}!"), "ends with sk-proj-".to_owned());
        let sent = [vec![0x89, 0], frame(&one), frame(&two)].concat();
        let want = [
            vec![0x89, 0],
            frame(&one.replace(REAL, &filled)),
            frame(&two),
        ]
        .concat();
        for size in 1..sent.len() {
            assert_eq!(passed(&pairs, &sent, size), want, "chunk size {size}");
        }
    }

    fn passed(pairs: &Pairs, sent: &[u8], size: usize) -> Vec<u8> {
        let mut messages = HiddenMessages::new(pairs);
        let pass = |chunk| messages.pass(chunk).unwrap();
        sent.chunks(size).flat_map(pass).collect()
    }

    #[test]
    fn hides_the_key_across_the_pieces_of_a_message() {
        let frame = |first: u8, text: &str| [&[first, text.len() as u8], text.as_bytes()].concat();
        let same = format!("{:*<width$}", "stand-in", width = REAL.len());
        let pairs = vec![(Zeroizing::new(REAL.into()), same.clone().into_bytes())];
        let close = |key: &str| frame(0x88, &format!("x {key}"));
        // Two pieces, with a ping between them, for every place to cut the key.
        for cut in 0..=REAL.len() {
            let message = |key: &str| {
                let (one, two) = key.split_at(cut);
                let mut sent = frame(0x01, &format!("a {one}"));
                sent.extend(frame(0x89, "sk-proj-"));
                sent.extend(frame(0x00, two));
                sent.extend(frame(0x80, ""));
                [sent, close(key), frame(0x81, "after")].concat()
            };
            for size in [1, 7, 1000] {
                let shown = passed(&pairs, &message(REAL), size);
                assert_eq!(shown, message(&same), "cut at {cut}, chunk size {size}");
            }
        }
        // What a piece ends with waits only until the message ends.
        let held = [frame(0x01, "sk-"), frame(0x80, "")].concat();
        assert_eq!(passed(&pairs, &held, 1000), held);
    }

    #[test]
    fn a_frame_that_cannot_be_read_ends_the_connection() {
        let refused = |sent: &[u8]| HiddenMessages::new(&Pairs::new()).pass(sent).is_err();
        assert!(refused(&[0x81, 0x81, 0, 0, 0, 0, b'a']), "masked");
        for reserved in [0x40, 0x20, 0x10] {
            assert!(refused(&[0x81 | reserved, 1, b'a']), "reserved");
        }
        assert!(refused(&[0x89, 126, 0, 200]), "a long ping");
        assert!(!refused(&[0x81, 1, b'a']));
    }
}
