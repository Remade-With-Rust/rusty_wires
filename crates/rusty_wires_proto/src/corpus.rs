//! Byte for byte against the WireGuard project's own Go implementation: the corpus holds the inputs
//! of real handshakes it made and every byte it sent (`oracle/wireguard-go`). Each message is
//! made again here from the same inputs and must come out the same, and each of theirs is read.

use std::string::String;
use std::vec::Vec;
use std::{format, fs, vec};

use crate::*;

struct Fields<'a>(core::str::SplitAsciiWhitespace<'a>, usize);

impl<'a> Fields<'a> {
    fn word(&mut self) -> &'a str {
        self.0.next().unwrap_or_else(|| panic!("line {} is short", self.1))
    }
    fn bytes(&mut self) -> Vec<u8> {
        unhex(self.word())
    }
    fn array<const N: usize>(&mut self) -> [u8; N] {
        self.bytes().try_into().unwrap_or_else(|_| panic!("line {}: not {N} bytes", self.1))
    }
    fn index(&mut self) -> u32 {
        u32::from_str_radix(self.word(), 16).unwrap()
    }
    fn number(&mut self) -> u64 {
        self.word().parse().unwrap()
    }
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}

/// One handshake of the corpus, done again.
struct Pair {
    responder: Known,
    responder_itself: Identity,
    initiation: [u8; INITIATION_LEN],
    index: u32,
    a: Session,
    b: Session,
}

#[test]
fn every_message_is_wireguards_byte_for_byte() {
    let path = std::env::var("RUSTY_WIRES_CORPUS").unwrap_or_else(|_| concat!(env!("CARGO_MANIFEST_DIR"), "/../../corpus/wireguard-go.txt").into());
    let text = fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    let (mut handshakes, mut cookies, mut packets) = (0, 0, 0);
    let mut pair: Option<Pair> = None;
    for (n, line) in text.lines().enumerate() {
        let mut f = Fields(line.split_ascii_whitespace(), n + 1);
        match f.word() {
            "#" => continue,
            "H" => {
                pair = Some(handshake(&mut f));
                handshakes += 1;
            }
            "C" => {
                cookie(&mut f, pair.as_ref().unwrap());
                cookies += 1;
            }
            "T" => {
                packet(&mut f, pair.as_mut().unwrap());
                packets += 1;
            }
            other => panic!("line {}: {other:?}", n + 1),
        }
    }
    std::println!("{handshakes} handshakes, {cookies} cookies, {packets} packets");
    assert!(handshakes >= 300 && cookies >= 100 && packets >= 3_000, "the corpus is cut short");
}

fn handshake(f: &mut Fields) -> Pair {
    let line = f.1;
    let (a, b) = (Identity::new(SecretKey::from_bytes(f.array())), Identity::new(SecretKey::from_bytes(f.array())));
    let (a_knows, b_knows) = (a.know(b.public()), b.know(a.public()));
    let psk = Psk::new(f.array());
    let (eph_a, eph_b) = (SecretKey::from_bytes(f.array()), SecretKey::from_bytes(f.array()));
    let (index_a, index_b) = (f.index(), f.index());
    let stamp = Timestamp(f.array());
    let (want_init, want_resp): ([u8; INITIATION_LEN], [u8; RESPONSE_LEN]) = (f.array(), f.array());
    let jar = CookieJar::default();

    let mut init = [0; INITIATION_LEN];
    let hs = Initiator::start(&a, &a_knows, &psk, eph_a, index_a, stamp, &mut init).unwrap();
    seal_macs(&mut init, &a_knows, &jar).unwrap();
    assert_eq!(hex(&init), hex(&want_init), "initiation, line {line}");

    assert_eq!(CookieSecret::new([0; 32]).check(&b, &want_init, b""), Ok(MacCheck::KnowsUs));
    let got = receive_initiation(&b, &want_init, |k| (*k == b_knows.public()).then_some(&b_knows)).unwrap();
    assert_eq!((got.peer, got.timestamp), (a.public(), stamp), "line {line}");
    let mut resp = [0; RESPONSE_LEN];
    let keys_b = got.respond(&psk, eph_b, index_b, &mut resp).unwrap();
    seal_macs(&mut resp, &b_knows, &jar).unwrap();
    assert_eq!(hex(&resp), hex(&want_resp), "response, line {line}");
    let keys_a = hs.finish(&want_resp).unwrap();
    Pair { responder: a_knows, responder_itself: b, initiation: want_init, index: index_a, a: Session::new(keys_a), b: Session::new(keys_b) }
}

fn cookie(f: &mut Fields, p: &Pair) {
    let line = f.1;
    let secret = CookieSecret::new(f.array());
    let source = f.bytes();
    let nonce = f.array();
    let (want_reply, want_again): ([u8; COOKIE_REPLY_LEN], [u8; INITIATION_LEN]) = (f.array(), f.array());
    let mut reply = [0; COOKIE_REPLY_LEN];
    cookie_reply(&secret, &p.responder.public(), &p.initiation, &source, &nonce, &mut reply).unwrap();
    assert_eq!(hex(&reply), hex(&want_reply), "cookie reply, line {line}");

    let mut jar = CookieJar::default();
    let mac1: [u8; 16] = p.initiation[116..132].try_into().unwrap();
    open_cookie_reply(&want_reply, &p.responder.public(), p.index, &mac1, &mut jar).unwrap();
    let mut again = p.initiation;
    seal_macs(&mut again, &p.responder, &jar).unwrap();
    assert_eq!(hex(&again), hex(&want_again), "initiation with a cookie, line {line}");
    assert_eq!(secret.check(&p.responder_itself, &want_again, &source), Ok(MacCheck::AndItsAddress), "line {line}");
}

fn packet(f: &mut Fields, p: &mut Pair) {
    let line = f.1;
    let from_a = f.word() == "A";
    let (mtu, counter, seed, size) = (f.number() as usize, f.number(), f.number() as u8, f.number() as usize);
    let (len, shown) = (f.number() as usize, f.word());
    let plain: Vec<u8> = (0..size).map(|i| seed.wrapping_add((i as u8).wrapping_mul(7))).collect();
    let (from, to) = if from_a { (&mut p.a, &mut p.b) } else { (&mut p.b, &mut p.a) };
    from.set_sent(counter);
    let mut m = vec![0u8; size + 64];
    let n = from.seal(&plain, mtu, &mut m).unwrap();
    m.truncate(n);
    assert_eq!(n, len, "length, line {line}");
    match shown.strip_prefix('#') {
        Some(sum) => assert_eq!(hex(&crypto::hash(&[&m])), sum, "packet, line {line}"),
        None => assert_eq!(hex(&m), shown, "packet, line {line}"),
    }
    // The bytes are theirs, so reading ours reads theirs. Counters jump about here, so one may
    // fall behind the window; it must then be refused, never misread.
    match to.open(&mut m) {
        Ok(got) => assert!(got[..size] == plain[..] && got[size..].iter().all(|b| *b == 0), "line {line}"),
        Err(e) => assert_eq!(e, Error::Replayed, "line {line}"),
    }
}
