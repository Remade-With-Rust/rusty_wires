//! Two tunnels agree on a key that a quantum computer cannot find: ML-KEM-1024 (FIPS 203) beside
//! ephemeral P-384, so that it holds while either of the two does. rusty_wires mixes the key into its
//! handshakes as WireGuard's pre-shared key.
//!
//! One side makes an [`Offer`], the other [`answer`]s it, and both have the [`Key`]. Every offer is new
//! and used once. Neither message proves who sent it: both go through a tunnel that has.
//!
//! No I/O and no random source in here. `no_std`, and no `unsafe`.

#![no_std]
#![deny(missing_docs)]

use hkdf::Hkdf;
use ml_kem::array::Array;
use ml_kem::{Decapsulate, DecapsulationKey1024, EncapsulationKey1024, KeyExport};
use p384::elliptic_curve::sec1::ToSec1Point;
use p384::{NonZeroScalar, PublicKey};
use sha2::{Digest, Sha384};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const KEM: usize = 1_568;
const POINT: usize = 97;
/// The length of an offer, and of an answer: ML-KEM's part, then the point, uncompressed.
pub const MESSAGE: usize = KEM + POINT;

const LABEL: &[u8] = b"rusty_wires post-quantum v1";

/// Why a message was not taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Malformed;

/// Who the key is for, and what came before it.
#[derive(Clone, Copy)]
pub struct Between<'a> {
    /// The public key of the tunnel that offers.
    pub offers: &'a [u8; 32],
    /// The public key of the one that answers.
    pub answers: &'a [u8; 32],
    /// The key that the messages themselves went under, if there was one: a new key is then no weaker
    /// than the one before it.
    pub before: Option<&'a Key>,
}

/// What both sides end with.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Key {
    secret: [u8; 32],
    name: u32,
}

impl PartialEq for Key {
    /// In time that does not depend on where they differ.
    fn eq(&self, other: &Self) -> bool {
        let differ = self.secret.iter().zip(&other.secret).fold(self.name ^ other.name, |d, (a, b)| d | u32::from(a ^ b));
        core::hint::black_box(differ) == 0
    }
}

impl Eq for Key {}

impl Key {
    /// A name for it that gives nothing away, 24 bits and never zero: for two sides to see whether they
    /// mean the same one.
    pub fn name(&self) -> u32 {
        self.name
    }

    /// The pre-shared key for a handshake, from this and the one that was configured (zeros for none).
    pub fn preshared(&self, configured: &[u8; 32]) -> Zeroizing<[u8; 32]> {
        expand(configured, &self.secret, &[LABEL, b" preshared"])
    }
}

fn expand<const N: usize>(salt: &[u8], secret: &[u8], info: &[&[u8]]) -> Zeroizing<[u8; N]> {
    let mut out = Zeroizing::new([0; N]);
    // it fails only past 255 times 48 bytes
    if Hkdf::<Sha384>::new(Some(salt), secret).expand_multi_info(info, &mut out[..]).is_err() {
        unreachable!("a short output")
    }
    out
}

/// A scalar from 48 random bytes, and again from others if they are no scalar (once in 2^190).
fn scalar(random: &mut impl FnMut(&mut [u8])) -> NonZeroScalar {
    loop {
        let mut b = p384::FieldBytes::default();
        random(&mut b);
        let s = Option::from(NonZeroScalar::from_repr(b));
        b.zeroize();
        if let Some(s) = s {
            return s;
        }
    }
}

fn message(kem: &[u8], point: &PublicKey) -> [u8; MESSAGE] {
    let mut m = [0; MESSAGE];
    let (a, b) = m.split_at_mut(KEM);
    a.copy_from_slice(kem);
    b.copy_from_slice(point.to_sec1_point(false).as_bytes());
    m
}

fn key(kem: &[u8], dh: &p384::ecdh::SharedSecret, offer: &[u8; MESSAGE], answer: &[u8; MESSAGE], b: Between<'_>) -> Key {
    let mut secrets = Zeroizing::new([0; 32 + 48]);
    secrets[..32].copy_from_slice(kem);
    secrets[32..].copy_from_slice(dh.raw_secret_bytes());
    // everything that was said, so nobody can give two pairs of tunnels one key
    let said = Sha384::new().chain_update(b.offers).chain_update(b.answers).chain_update(offer).chain_update(answer).finalize();
    let before = b.before.map_or(&[0; 32], |k| &k.secret);
    let out = expand::<36>(before, &secrets[..], &[LABEL, &said]);
    let mut secret = [0; 32];
    secret.copy_from_slice(&out[..32]);
    let name = u32::from_le_bytes([out[32], out[33], out[34], 0]).max(1);
    Key { secret, name }
}

/// One side's half, waiting for its answer.
pub struct Offer {
    kem: DecapsulationKey1024,
    point: Zeroizing<NonZeroScalar>,
    message: [u8; MESSAGE],
}

impl Offer {
    /// A new one, from a cryptographic random source.
    pub fn new(random: &mut impl FnMut(&mut [u8])) -> Self {
        let mut seed = ml_kem::Seed::default();
        random(&mut seed);
        let kem = DecapsulationKey1024::from_seed(seed);
        seed.zeroize();
        let point = scalar(random);
        let message = message(&kem.encapsulation_key().to_bytes(), &PublicKey::from_secret_scalar(&point));
        Self { kem, point: Zeroizing::new(point), message }
    }

    /// What to send.
    pub fn message(&self) -> &[u8; MESSAGE] {
        &self.message
    }

    /// The key, from the other side's answer. An answer to something else gives a key that nobody has.
    pub fn finish(&self, answer: &[u8; MESSAGE], between: Between<'_>) -> Result<Key, Malformed> {
        let (kem, point) = answer.split_at(KEM);
        let kem = self.kem.decapsulate(&Array::try_from(kem).map_err(|_| Malformed)?);
        let dh = p384::ecdh::diffie_hellman(&*self.point, PublicKey::from_sec1_bytes(point).map_err(|_| Malformed)?.as_affine());
        Ok(key(kem.as_slice(), &dh, &self.message, answer, between))
    }
}

/// Answer an offer: what to send back, and the key.
pub fn answer(offer: &[u8; MESSAGE], between: Between<'_>, random: &mut impl FnMut(&mut [u8])) -> Result<([u8; MESSAGE], Key), Malformed> {
    let (kem, point) = offer.split_at(KEM);
    let theirs = PublicKey::from_sec1_bytes(point).map_err(|_| Malformed)?;
    let kem = EncapsulationKey1024::new(&Array::try_from(kem).map_err(|_| Malformed)?).map_err(|_| Malformed)?;
    let mut m = Array::default();
    random(&mut m);
    let (ct, shared) = kem.encapsulate_deterministic(&m);
    m.zeroize();
    let ours = Zeroizing::new(scalar(random));
    let reply = message(&ct, &PublicKey::from_secret_scalar(&ours));
    let dh = p384::ecdh::diffie_hellman(&*ours, theirs.as_affine());
    let key = key(shared.as_slice(), &dh, offer, &reply, between);
    Ok((reply, key))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dice(mut x: u64) -> impl FnMut(&mut [u8]) {
        move |out| {
            for b in out {
                x = x.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(1);
                *b = (x >> 56) as u8;
            }
        }
    }

    const PAIR: Between<'static> = Between { offers: &[1; 32], answers: &[2; 32], before: None };

    #[test]
    fn both_sides_have_the_same_key_and_nobody_else() {
        let offer = Offer::new(&mut dice(1));
        let (reply, theirs) = answer(offer.message(), PAIR, &mut dice(2)).unwrap();
        let ours = offer.finish(&reply, PAIR).unwrap();
        assert!(ours == theirs && ours.name() != 0 && ours.name() < 1 << 24);
        assert_eq!(*ours.preshared(&[3; 32]), *theirs.preshared(&[3; 32]));
        assert_ne!(*ours.preshared(&[3; 32]), *ours.preshared(&[0; 32]));
        // anything else that differs, differs in the key
        for other in [Between { offers: &[3; 32], ..PAIR }, Between { answers: &[3; 32], ..PAIR }, Between { before: Some(&ours), ..PAIR }] {
            assert!(offer.finish(&reply, other).unwrap() != ours);
        }
        assert!(Offer::new(&mut dice(5)).finish(&reply, PAIR).unwrap() != ours);
        let (again, another) = answer(offer.message(), PAIR, &mut dice(6)).unwrap();
        assert!(another != theirs && offer.finish(&again, PAIR).unwrap() == another);
    }

    #[test]
    fn a_changed_message_gives_no_shared_key() {
        let offer = Offer::new(&mut dice(1));
        let (reply, theirs) = answer(offer.message(), PAIR, &mut dice(2)).unwrap();
        for at in [0, 700, KEM - 1, KEM, KEM + 1, MESSAGE - 1] {
            let (mut o, mut r) = (*offer.message(), reply);
            o[at] ^= 1;
            r[at] ^= 1;
            assert!(offer.finish(&r, PAIR).is_ok_and(|k| k != theirs) || at >= KEM, "{at}");
            if let Ok((reply, k)) = answer(&o, PAIR, &mut dice(2)) {
                assert!(offer.finish(&reply, PAIR).map_or(true, |ours| ours != k), "{at}");
            }
        }
        assert!(answer(&[0; MESSAGE], PAIR, &mut dice(2)).is_err(), "no point");
        assert!(answer(&[0xff; MESSAGE], PAIR, &mut dice(2)).is_err());
    }

    /// Both ends of a tunnel may run different versions: this key may never change under its label.
    #[test]
    fn the_key_is_what_it_always_was() {
        let offer = Offer::new(&mut dice(7));
        let (reply, k) = answer(offer.message(), PAIR, &mut dice(8)).unwrap();
        assert!(offer.finish(&reply, PAIR).unwrap() == k);
        assert_eq!((k.name(), &k.preshared(&[9; 32])[..8]), FROZEN);
    }
    const FROZEN: (u32, &[u8]) = (776_336, &[83, 63, 167, 44, 132, 250, 4, 215]);
}
