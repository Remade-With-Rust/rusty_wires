//! The handshake, Noise IKpsk2: one message each way, after which both sides hold fresh keys. And
//! the two MACs on it, which let a busy peer ask for proof of address before doing any real work.

use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::aead::{open, seal};
use crate::identity::{Identity, Known, Name};
use crate::crypto::{PublicKey, SecretKey, TAG, agree_two, hash, kdf, mac, same, xopen, xseal};
use crate::message::{index, put, take};
use crate::{COOKIE_REPLY_LEN, Error, INITIATION_LEN, Keys, Kind, Psk, RESPONSE_LEN, kind};

const LABEL_COOKIE: &[u8] = b"cookie--";

/// The time of an initiation (TAI64N). A responder takes only one later than the last it took
/// from that peer, so a recorded initiation is worth nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub struct Timestamp(pub [u8; 12]);

impl Timestamp {
    /// From a Unix time. It only has to grow from one handshake to the next, so a host without a
    /// true clock may pass any figure that does.
    pub fn from_unix(secs: u64, nanos: u32) -> Self {
        let mut t = [0; 12];
        t[..8].copy_from_slice(&((1u64 << 62) + 10 + secs).to_be_bytes());
        t[8..].copy_from_slice(&nanos.to_be_bytes());
        Self(t)
    }
}

/// The chaining key's start: the hash of the construction's name ([`crate::identity`] checks it).
pub(crate) const CHAIN: [u8; 32] = [
    0x60, 0xe2, 0x6d, 0xae, 0xf3, 0x27, 0xef, 0xc0, 0x2e, 0xc3, 0x35, 0xe2, 0xa0, 0x25, 0xd2, 0xd0, 0x16, 0xeb, 0x42, 0x06, 0xf8, 0x72, 0x77, 0xf5, 0x2d, 0x38, 0xd1, 0x98, 0x8b, 0x78, 0xcd, 0x36,
];

/// The running chaining key and transcript hash.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
struct Transcript {
    chain: [u8; 32],
    hash: [u8; 32],
}

impl Transcript {
    /// Both sides start from the protocol's name and the responder's public key.
    fn new(responder: &Name) -> Self {
        Self { chain: CHAIN, hash: responder.opening }
    }
    fn absorb(&mut self, data: &[u8]) {
        self.hash = hash(&[&self.hash, data]);
    }
    /// Mix a secret in, with nothing to show for it.
    fn mix(&mut self, secret: &[u8]) {
        let [c] = kdf::<1>(&self.chain, secret);
        self.chain = *c;
    }
    /// Mix a secret in, and take a message key out.
    fn mix_key(&mut self, secret: &[u8]) -> Zeroizing<[u8; 32]> {
        let [c, k] = kdf::<2>(&self.chain, secret);
        self.chain = *c;
        k
    }
    /// An ephemeral key is sent in the clear: it goes into both.
    fn ephemeral(&mut self, e: &PublicKey) {
        self.mix(&e.0);
        self.absorb(&e.0);
    }
    /// The pre-shared key goes in last, so recording everything and breaking X25519 later is not
    /// enough.
    fn psk(&mut self, psk: &Psk) -> Zeroizing<[u8; 32]> {
        let [c, t, k] = kdf::<3>(&self.chain, &psk.0);
        self.chain = *c;
        self.absorb(&t[..]);
        k
    }
    /// Encrypt `field` at `at`, its tag after it, and absorb both.
    fn seal_field(&mut self, key: &[u8; 32], m: &mut [u8], at: usize, field: &[u8]) {
        put(m, at, field);
        let end = at + field.len();
        let tag = seal(key, 0, &self.hash, &mut m[at..end]);
        put(m, end, &tag);
        self.absorb(&m[at..end + TAG]);
    }
    /// The reverse: `N` bytes out of the sealed field at `at`.
    fn open_field<const N: usize>(&mut self, key: &[u8; 32], m: &[u8], at: usize) -> Result<[u8; N], Error> {
        let mut field: [u8; N] = take(m, at);
        open(key, 0, &self.hash, &mut field, &take(m, at + N))?;
        self.absorb(&m[at..at + N + TAG]);
        Ok(field)
    }
    /// The initiator's and the responder's sending keys.
    fn split(&self) -> [Zeroizing<[u8; 32]>; 2] {
        kdf::<2>(&self.chain, &[])
    }
}

/// An initiation sent and not yet answered.
pub struct Initiator {
    state: Transcript,
    ephemeral: SecretKey,
    identity: Identity,
    index: u32,
    psk: Psk,
}

impl Initiator {
    /// Write an initiation to `responder` into `out`. `ephemeral` is a fresh random key, used once;
    /// `index` is this side's choice, how the answer will name this handshake. The MACs are not
    /// written yet: [`seal_macs`] does, last.
    pub fn start(
        identity: &Identity,
        responder: &Known,
        psk: &Psk,
        ephemeral: SecretKey,
        index: u32,
        now: Timestamp,
        out: &mut [u8; INITIATION_LEN],
    ) -> Result<Self, Error> {
        out.fill(0);
        let mut t = Transcript::new(&responder.name);
        let e = ephemeral.public();
        put(out, 0, &1u32.to_le_bytes());
        put(out, 4, &index.to_le_bytes());
        put(out, 8, &e.0);
        t.ephemeral(&e);
        let key = t.mix_key(&ephemeral.agree(&responder.name.public)?[..]);
        t.seal_field(&key, out, 40, &identity.name.public.0);
        let key = t.mix_key(responder.shared()?);
        t.seal_field(&key, out, 88, &now.0);
        Ok(Self { state: t, ephemeral, identity: identity.clone(), index, psk: psk.clone() })
    }

    /// The index the answer names.
    pub fn index(&self) -> u32 {
        self.index
    }

    /// Read the response: the session's keys. A response that is not right leaves the handshake
    /// waiting, so a forged one cannot end it.
    pub fn finish(&self, response: &[u8; RESPONSE_LEN]) -> Result<Keys, Error> {
        self.finish_with(response, core::slice::from_ref(&self.psk)).map(|(keys, _)| keys)
    }

    /// [`Self::finish`], when the other side may have used any of `psks`: which it was, too.
    pub fn finish_with(&self, response: &[u8; RESPONSE_LEN], psks: &[Psk]) -> Result<(Keys, usize), Error> {
        if kind(response) != Some(Kind::Response) {
            return Err(Error::Malformed);
        }
        if index(response, 8) != self.index {
            return Err(Error::WrongIndex);
        }
        let mut t = self.state.clone();
        let e = PublicKey(take(response, 12));
        t.ephemeral(&e);
        let [first, second] = agree_two((&self.ephemeral, &e), (&self.identity.secret, &e))?;
        t.mix(&first[..]);
        t.mix(&second[..]);
        for (which, psk) in psks.iter().enumerate() {
            let mut t = t.clone();
            let key = t.psk(psk);
            if t.open_field::<0>(&key, response, 44).is_ok() {
                let [send, recv] = t.split();
                return Ok((Keys { send, recv, theirs: index(response, 4), ours: self.index }, which));
            }
        }
        Err(Error::BadSeal)
    }
}

/// An initiation that authenticated: who sent it and when. The caller looks the peer up, checks
/// that `timestamp` is later than the last one it took from it, and answers with [`Received::respond`].
pub struct Received {
    state: Transcript,
    ephemeral: PublicKey,
    theirs: u32,
    /// The peer's public key, proven.
    pub peer: PublicKey,
    /// When it says it sent this.
    pub timestamp: Timestamp,
}

/// Read an initiation to `identity`. `find` gives the peer a public key is of, if there is one. Check
/// the MACs first ([`CookieSecret::check`]): this costs an X25519 operation, even for a stranger.
pub fn receive_initiation<'a>(identity: &Identity, m: &[u8; INITIATION_LEN], find: impl FnOnce(&PublicKey) -> Option<&'a Known>) -> Result<Received, Error> {
    if kind(m) != Some(Kind::Initiation) {
        return Err(Error::Malformed);
    }
    let mut t = Transcript::new(&identity.name);
    let e = PublicKey(take(m, 8));
    t.ephemeral(&e);
    let key = t.mix_key(&identity.secret.agree(&e)?[..]);
    let peer = PublicKey(t.open_field(&key, m, 40)?);
    let key = t.mix_key(find(&peer).ok_or(Error::Stranger)?.shared()?);
    let timestamp = Timestamp(t.open_field(&key, m, 88)?);
    Ok(Received { state: t, ephemeral: e, theirs: index(m, 4), peer, timestamp })
}

impl Received {
    /// Write the response into `out`; the session's keys. `ephemeral` is a fresh random key. The
    /// keys may send only once a message from the peer has opened under them: until then the
    /// initiation could be a replay.
    pub fn respond(mut self, psk: &Psk, ephemeral: SecretKey, index: u32, out: &mut [u8; RESPONSE_LEN]) -> Result<Keys, Error> {
        out.fill(0);
        let e = ephemeral.public();
        put(out, 0, &2u32.to_le_bytes());
        put(out, 4, &index.to_le_bytes());
        put(out, 8, &self.theirs.to_le_bytes());
        put(out, 12, &e.0);
        self.state.ephemeral(&e);
        let [first, second] = agree_two((&ephemeral, &self.ephemeral), (&ephemeral, &self.peer))?;
        self.state.mix(&first[..]);
        self.state.mix(&second[..]);
        let key = self.state.psk(psk);
        self.state.seal_field(&key, out, 44, &[]);
        let [recv, send] = self.state.split();
        Ok(Keys { send, recv, theirs: self.theirs, ours: index })
    }
}

/// The latest cookie a peer gave us, to prove our address with.
#[derive(Debug, Clone, Default)]
pub struct CookieJar {
    cookie: Option<[u8; 16]>,
}

impl CookieJar {
    /// Forget the cookie: one is good for two minutes.
    pub fn expire(&mut self) {
        self.cookie = None;
    }
}

/// Write the two MACs that end a handshake message to `receiver`: the last step before it is sent.
/// Returns the first, which a cookie reply to this message is bound to.
pub fn seal_macs(message: &mut [u8], receiver: &Known, jar: &CookieJar) -> Result<[u8; 16], Error> {
    let end = message.len().checked_sub(32).ok_or(Error::ShortBuffer)?;
    let mac1 = mac(&receiver.name.mac1, &[&message[..end]]);
    put(message, end, &mac1);
    let mac2 = jar.cookie.map_or([0; 16], |c| mac(&c, &[&message[..end + 16]]));
    put(message, end + 16, &mac2);
    Ok(mac1)
}

/// What a handshake message's MACs show.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MacCheck {
    /// It knows our public key. Answer it, unless this peer is under load: then send a cookie.
    KnowsUs,
    /// It also holds the cookie for the address it came from.
    AndItsAddress,
}

/// The responder's secret that cookies are made from; a new random one every two minutes.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct CookieSecret([u8; 32]);

impl CookieSecret {
    /// From 32 random bytes.
    pub const fn new(b: [u8; 32]) -> Self {
        Self(b)
    }

    /// The cookie of a source address (its bytes and port, as the caller encodes them).
    fn cookie(&self, source: &[u8]) -> [u8; 16] {
        mac(&self.0, &[source])
    }

    /// Check a handshake message's MACs, before anything costly is done for it.
    pub fn check(&self, identity: &Identity, message: &[u8], source: &[u8]) -> Result<MacCheck, Error> {
        if !matches!(kind(message), Some(Kind::Initiation | Kind::Response)) {
            return Err(Error::Malformed);
        }
        let end = message.len() - 32;
        if !same(&mac(&identity.name.mac1, &[&message[..end]]), &message[end..end + 16]) {
            return Err(Error::BadMac);
        }
        // a sender without a cookie says so with zeros: there is nothing to work out for it
        let proven = message[end + 16..] != [0; 16] && same(&mac(&self.cookie(source), &[&message[..end + 16]]), &message[end + 16..]);
        Ok(if proven { MacCheck::AndItsAddress } else { MacCheck::KnowsUs })
    }
}

/// Answer a handshake message with a cookie instead of work. `nonce` is 24 random bytes.
pub fn cookie_reply(
    secret: &CookieSecret,
    identity: &PublicKey,
    message: &[u8],
    source: &[u8],
    nonce: &[u8; 24],
    out: &mut [u8; COOKIE_REPLY_LEN],
) -> Result<(), Error> {
    if !matches!(kind(message), Some(Kind::Initiation | Kind::Response)) {
        return Err(Error::Malformed);
    }
    let mac1: [u8; 16] = take(message, message.len() - 32);
    put(out, 0, &3u32.to_le_bytes());
    put(out, 4, &message[4..8]);
    put(out, 8, nonce);
    put(out, 32, &secret.cookie(source));
    let tag = xseal(&hash(&[LABEL_COOKIE, &identity.0]), nonce, &mac1, &mut out[32..48])?;
    put(out, 48, &tag);
    Ok(())
}

/// Read a cookie reply to our message `sent_index`, whose first MAC was `mac1`, into the jar.
pub fn open_cookie_reply(reply: &[u8; COOKIE_REPLY_LEN], responder: &PublicKey, sent_index: u32, mac1: &[u8; 16], jar: &mut CookieJar) -> Result<(), Error> {
    if kind(reply) != Some(Kind::CookieReply) {
        return Err(Error::Malformed);
    }
    if index(reply, 4) != sent_index {
        return Err(Error::WrongIndex);
    }
    let mut cookie: [u8; 16] = take(reply, 32);
    xopen(&hash(&[LABEL_COOKIE, &responder.0]), &take(reply, 8), mac1, &mut cookie, &take(reply, 48))?;
    jar.cookie = Some(cookie);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Session, TRANSPORT_OVERHEAD};

    fn secret(b: u8) -> SecretKey {
        SecretKey::from_bytes([b; 32])
    }

    fn identity(b: u8) -> Identity {
        Identity::new(secret(b))
    }

    /// A whole handshake between `a` and `b`, each with its own idea of the pre-shared key.
    fn shake(psk_a: &Psk, psk_b: &Psk) -> Result<(Session, Session), Error> {
        let (a, b) = (identity(1), identity(2));
        let mut init = [0; INITIATION_LEN];
        let mut resp = [0; RESPONSE_LEN];
        let hs = Initiator::start(&a, &a.know(b.public()), psk_a, secret(3), 0xa1, Timestamp::from_unix(1_000, 5), &mut init)?;
        let known = b.know(a.public());
        let got = receive_initiation(&b, &init, |k| (*k == a.public()).then_some(&known))?;
        assert_eq!((got.peer, got.timestamp), (a.public(), Timestamp::from_unix(1_000, 5)));
        let kb = got.respond(psk_b, secret(4), 0xb2, &mut resp)?;
        let ka = hs.finish(&resp)?;
        Ok((Session::new(ka), Session::new(kb)))
    }

    #[test]
    fn a_handshake_ends_in_a_session_both_ways() {
        let psk = Psk::new([9; 32]);
        let (mut a, mut b) = shake(&psk, &psk).unwrap();
        let mut m = [0u8; 256];
        for text in [&b"hello gateway"[..], b"hello home"] {
            let (from, to) = if text.ends_with(b"gateway") { (&mut a, &mut b) } else { (&mut b, &mut a) };
            let n = from.seal(text, 1420, &mut m).unwrap();
            assert_eq!(n, 16 + TRANSPORT_OVERHEAD, "padded: its length says nothing");
            assert!(!m[..n].windows(5).any(|w| w == b"hello"));
            let replay = m;
            let p = to.open(&mut m[..n]).unwrap();
            assert_eq!(&p[..text.len()], text);
            assert!(p[text.len()..].iter().all(|b| *b == 0));
            assert_eq!(to.open(&mut replay.clone()[..n]), Err(Error::Replayed));
        }
        // a keepalive is an empty packet
        let n = a.seal(&[], 1420, &mut m).unwrap();
        assert_eq!((n, b.open(&mut m[..n]).unwrap().len()), (TRANSPORT_OVERHEAD, 0));
    }

    #[test]
    fn without_the_same_psk_there_is_no_session() {
        assert_eq!(shake(&Psk::new([9; 32]), &Psk::new([8; 32])).err(), Some(Error::BadSeal));
        assert_eq!(shake(&Psk::new([9; 32]), &Psk::NONE).err(), Some(Error::BadSeal));
        assert!(shake(&Psk::NONE, &Psk::NONE).is_ok());
    }

    #[test]
    fn no_changed_byte_gets_through() {
        let (a, b) = (identity(1), identity(2));
        let known = b.know(a.public());
        let (mut init, mut resp) = ([0; INITIATION_LEN], [0; RESPONSE_LEN]);
        let hs = Initiator::start(&a, &a.know(b.public()), &Psk::NONE, secret(3), 7, Timestamp::default(), &mut init).unwrap();
        // the sender index (4..8) and the MACs are covered by the MACs, not by the handshake
        for i in (0..4).chain(8..116) {
            let mut m = init;
            m[i] ^= 1;
            assert!(receive_initiation(&b, &m, |_| Some(&known)).is_err(), "initiation byte {i}");
        }
        receive_initiation(&b, &init, |_| Some(&known)).unwrap().respond(&Psk::NONE, secret(4), 8, &mut resp).unwrap();
        for i in (0..4).chain(8..60) {
            let mut m = resp;
            m[i] ^= 1;
            assert!(hs.finish(&m).is_err(), "response byte {i}");
        }
        assert!(hs.finish(&resp).is_ok(), "the forged ones did not end it");
        assert!(receive_initiation(&identity(5), &init, |_| Some(&known)).is_err(), "not for another peer");
        assert_eq!(receive_initiation(&b, &init, |_| None).err(), Some(Error::Stranger));
        let (mut x, mut y) = shake(&Psk::NONE, &Psk::NONE).unwrap();
        let mut m = [0u8; 64];
        let n = x.seal(b"twelve bytes", 1420, &mut m).unwrap();
        for i in 0..n {
            let mut c = m;
            c[i] ^= 1;
            assert!(y.open(&mut c[..n]).is_err(), "transport byte {i}");
        }
        assert!(y.open(&mut m[..n]).is_ok(), "and none of them used its counter up");
    }

    #[test]
    fn a_cookie_proves_an_address_and_only_that_one() {
        let (a, b) = (identity(1), identity(2));
        let to_b = a.know(b.public());
        let cookies = CookieSecret::new([6; 32]);
        let (home, other) = (b"100.64.0.2:51820", b"100.64.0.3:51820");
        let mut jar = CookieJar::default();
        let mut init = [0; INITIATION_LEN];
        Initiator::start(&a, &a.know(b.public()), &Psk::NONE, secret(3), 7, Timestamp::default(), &mut init).unwrap();
        let mac1 = seal_macs(&mut init, &to_b, &jar).unwrap();
        assert_eq!(cookies.check(&b, &init, home), Ok(MacCheck::KnowsUs));
        assert_eq!(cookies.check(&a, &init, home), Err(Error::BadMac), "meant for someone else");

        let mut reply = [0; COOKIE_REPLY_LEN];
        cookie_reply(&cookies, &b.public(), &init, home, &[5; 24], &mut reply).unwrap();
        assert_eq!(open_cookie_reply(&reply, &b.public(), 8, &mac1, &mut jar), Err(Error::WrongIndex));
        assert_eq!(open_cookie_reply(&reply, &b.public(), 7, &[0; 16], &mut jar), Err(Error::BadSeal), "not an answer to ours");
        open_cookie_reply(&reply, &b.public(), 7, &mac1, &mut jar).unwrap();

        seal_macs(&mut init, &to_b, &jar).unwrap();
        assert_eq!(cookies.check(&b, &init, home), Ok(MacCheck::AndItsAddress));
        assert_eq!(cookies.check(&b, &init, other), Ok(MacCheck::KnowsUs));
        assert_eq!(CookieSecret::new([7; 32]).check(&b, &init, home), Ok(MacCheck::KnowsUs), "the secret changed");
        jar.expire();
        seal_macs(&mut init, &to_b, &jar).unwrap();
        assert_eq!(cookies.check(&b, &init, home), Ok(MacCheck::KnowsUs));
    }

    #[test]
    fn later_is_later() {
        let t = Timestamp::from_unix;
        assert!(t(1, 999_999_999) < t(2, 0) && t(2, 0) < t(2, 1));
        assert_eq!(t(0, 0).0[..8], [0x40, 0, 0, 0, 0, 0, 0, 10]);
    }
}
