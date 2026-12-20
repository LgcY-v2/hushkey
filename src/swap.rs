//! The one place where a stand-in becomes a real key, and where a real key
//! coming back is turned into the stand-in again.

use std::pin::Pin;
use std::task::{Context, Poll, ready};

use base64::{Engine, engine::general_purpose::STANDARD as B64};
use bytes::Bytes;
use hyper::body::{Body, Frame, SizeHint};
use hyper::header::{AUTHORIZATION, HeaderMap, HeaderName, HeaderValue};
use zeroize::Zeroizing;

/// Where a key may be written. Nothing outside these places is ever swapped,
/// so a stand-in sent in a body, a path or another header stays worthless.
#[derive(Clone, Debug, PartialEq)]
pub enum Place {
    Bearer,
    Basic,
    Header(HeaderName),
}

impl Place {
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "bearer" => Some(Self::Bearer),
            "basic" => Some(Self::Basic),
            _ => text
                .strip_prefix("header:")
                .and_then(|name| name.parse().ok())
                .map(Self::Header),
        }
    }
}

pub struct Grant {
    pub name: String,
    pub real: Zeroizing<String>,
    pub stand_in: String,
    pub hosts: Vec<String>,
    pub places: Vec<Place>,
}

#[derive(Debug, PartialEq)]
pub enum Refused {
    /// The stand-in is valid, but not for this host.
    WrongHost { key: String },
    /// The stand-in is valid here, but not in this header.
    WrongPlace { key: String },
}

/// Text that must not reach the child, and what it is replaced with.
pub type Pairs = Vec<(Zeroizing<Vec<u8>>, Vec<u8>)>;

/// Swaps stand-ins in the authentication headers. Returns what has to be
/// hidden in the reply, empty when nothing was swapped.
pub fn swap_request(
    grants: &[Grant],
    host: &str,
    headers: &mut HeaderMap,
) -> Result<Pairs, Refused> {
    let mut pairs = Pairs::new();
    for (name, value) in headers.iter_mut() {
        let Ok(text) = value.to_str() else { continue };
        let Some((grant, place, new, pair)) = find(grants, name, text) else {
            continue;
        };
        if !grant.hosts.iter().any(|h| h == host) {
            return Err(Refused::WrongHost {
                key: grant.name.clone(),
            });
        }
        if !grant.places.contains(&place) {
            return Err(Refused::WrongPlace {
                key: grant.name.clone(),
            });
        }
        let mut swapped = HeaderValue::from_str(&new).expect("a checked key is a valid header");
        swapped.set_sensitive(true);
        *value = swapped;
        pairs.push((
            Zeroizing::new(grant.real.as_bytes().to_vec()),
            grant.stand_in.clone().into_bytes(),
        ));
        pairs.extend(pair);
    }
    Ok(pairs)
}

type Found<'a> = (
    &'a Grant,
    Place,
    Zeroizing<String>,
    Option<(Zeroizing<Vec<u8>>, Vec<u8>)>,
);

fn find<'a>(grants: &'a [Grant], name: &HeaderName, text: &str) -> Option<Found<'a>> {
    let by_stand_in = |candidate: &str| grants.iter().find(|g| g.stand_in == candidate);
    if name != AUTHORIZATION {
        let grant = by_stand_in(text.trim())?;
        return Some((grant, Place::Header(name.clone()), grant.real.clone(), None));
    }
    let (scheme, rest) = text.split_once(' ')?;
    let rest = rest.trim();
    if scheme.eq_ignore_ascii_case("bearer") || scheme.eq_ignore_ascii_case("token") {
        let grant = by_stand_in(rest)?;
        let new = Zeroizing::new(format!("{scheme} {}", grant.real.as_str()));
        return Some((grant, Place::Bearer, new, None));
    }
    if scheme.eq_ignore_ascii_case("basic") {
        let decoded = String::from_utf8(B64.decode(rest).ok()?).ok()?;
        let (user, password) = decoded.split_once(':')?;
        let (grant, plain) = if let Some(g) = by_stand_in(password) {
            (g, Zeroizing::new(format!("{user}:{}", g.real.as_str())))
        } else {
            let g = by_stand_in(user)?;
            (g, Zeroizing::new(format!("{}:{password}", g.real.as_str())))
        };
        let encoded = Zeroizing::new(B64.encode(plain.as_bytes()));
        let new = Zeroizing::new(format!("{scheme} {}", encoded.as_str()));
        let pair = (
            Zeroizing::new(encoded.as_bytes().to_vec()),
            rest.as_bytes().to_vec(),
        );
        return Some((grant, Place::Basic, new, Some(pair)));
    }
    None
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
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Replaces one text in a stream. It holds bytes back only while the end of
/// what it has seen could be the start of that text.
struct Hider {
    real: Zeroizing<Vec<u8>>,
    stand_in: Vec<u8>,
    held: Vec<u8>,
}

impl Hider {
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
            .map(|(real, stand_in)| Hider {
                real: real.clone(),
                stand_in: stand_in.clone(),
                held: Vec::new(),
            })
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

/// Public key prefixes that SDKs check for. Only these are copied into a
/// stand-in, because any other start could be part of the secret.
const KNOWN_STARTS: &[&str] = &[
    "sk-ant-api03-",
    "sk-ant-",
    "sk-proj-",
    "sk-svcacct-",
    "sk-or-v1-",
    "sk-",
    "github_pat_",
    "ghp_",
    "gho_",
    "ghs_",
    "glpat-",
    "hf_",
    "xoxb-",
    "AIza",
];

/// A worthless token with the length and public prefix of the real key and at
/// least 22 random letters or digits (130 bits).
pub fn make_stand_in(real: &str) -> String {
    const LETTERS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    let start = KNOWN_STARTS
        .iter()
        .find(|p| real.starts_with(**p))
        .unwrap_or(&"");
    let mut text = format!("{start}hushkey");
    let random = real.len().saturating_sub(text.len()).max(22);
    while text.len() < start.len() + 7 + random {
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

    const REAL: &str = "sk-proj-REALREALREALREALREALREALREALREAL1234";

    fn grant() -> Grant {
        Grant {
            name: "openai".into(),
            real: Zeroizing::new(REAL.into()),
            stand_in: make_stand_in(REAL),
            hosts: vec!["api.openai.com".into()],
            places: vec![Place::Bearer, Place::Basic],
        }
    }

    fn headers(name: &'static str, value: &str) -> HeaderMap {
        let mut map = HeaderMap::new();
        map.insert(name, value.parse().unwrap());
        map
    }

    #[test]
    fn stand_in_has_shape_but_no_secret() {
        let one = make_stand_in(REAL);
        assert_eq!(one.len(), REAL.len());
        assert!(one.starts_with("sk-proj-hushkey"));
        assert_ne!(one, make_stand_in(REAL));
        assert_eq!(make_stand_in("short-secret").len(), 29);
        assert!(!make_stand_in("my-own-secret-format").contains("my-"));
    }

    #[test]
    fn swaps_only_for_its_host_and_place() {
        let g = [grant()];
        let token = format!("Bearer {}", g[0].stand_in);

        let mut ok = headers("authorization", &token);
        assert_eq!(
            swap_request(&g, "api.openai.com", &mut ok).unwrap().len(),
            1
        );
        assert_eq!(ok["authorization"], format!("Bearer {REAL}"));

        let mut other = headers("authorization", &token);
        let refused = swap_request(&g, "evil.example", &mut other);
        assert_eq!(
            refused.unwrap_err(),
            Refused::WrongHost {
                key: "openai".into()
            }
        );
        assert_eq!(other["authorization"], token);

        let mut agent = headers("user-agent", &g[0].stand_in);
        assert!(swap_request(&g, "api.openai.com", &mut agent).is_err());

        let mut inside = headers("user-agent", &format!("x {} y", g[0].stand_in));
        assert!(
            swap_request(&g, "api.openai.com", &mut inside)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn basic_password_is_swapped_and_both_forms_are_hidden() {
        let g = [grant()];
        let sent = B64.encode(format!("x-access-token:{}", g[0].stand_in));
        let mut map = headers("authorization", &format!("Basic {sent}"));
        let pairs = swap_request(&g, "api.openai.com", &mut map).unwrap();
        let real = B64.encode(format!("x-access-token:{REAL}"));
        assert_eq!(map["authorization"], format!("Basic {real}"));
        assert_eq!(pairs.len(), 2);
        assert_eq!(
            pairs[1],
            (Zeroizing::new(real.into_bytes()), sent.into_bytes())
        );
    }

    #[test]
    fn hides_the_key_at_every_split() {
        let stand_in = make_stand_in(REAL);
        let text = format!("a{REAL}b sk-proj-REAL {REAL}{REAL}s");
        let want = text.replace(REAL, &stand_in);
        for size in 1..text.len() {
            let mut hider = Hider {
                real: Zeroizing::new(REAL.into()),
                stand_in: stand_in.clone().into_bytes(),
                held: Vec::new(),
            };
            let mut out = Vec::new();
            for chunk in text.as_bytes().chunks(size) {
                out.extend(hider.push(chunk, false));
            }
            out.extend(hider.push(&[], true));
            assert_eq!(String::from_utf8(out).unwrap(), want, "chunk size {size}");
        }
    }

    #[test]
    fn holds_nothing_back_at_the_end_of_an_event() {
        let mut hider = Hider {
            real: Zeroizing::new(REAL.into()),
            stand_in: make_stand_in(REAL).into_bytes(),
            held: Vec::new(),
        };
        assert_eq!(
            hider.push(b"data: {\"n\":1}\n\n", false),
            b"data: {\"n\":1}\n\n"
        );
    }
}
