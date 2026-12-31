//! Whether how long something takes can tell of a key. Valgrind follows which bits of memory were never
//! given a value, through every instruction, and reports each branch and each address that depends on one.
//! So a key is declared to be such memory, and what it then reports is exactly where the finished program,
//! as the compiler left it, branches on a key or looks something up by it:
//!
//! ```text
//! valgrind -q --error-exitcode=0 rusty_wires_bench secrets
//! ```
//!
//! It finds no instruction whose own time depends on its operands; on the processors this runs on,
//! multiplication and the vector instructions used here have none.

use std::hint::black_box;

use rusty_wires_engine::proto::{INITIATION_LEN, Identity, Initiator, Psk, RESPONSE_LEN, SecretKey, Timestamp, receive_initiation};
use rusty_wires_kernels::{Blake2s, Key, Message, x25519, x25519_two};
use rusty_wires_pq::Between;

/// Valgrind's requests: its core's, and those of its memory checker.
const COUNT_ERRORS: usize = 0x1201;
const RUNNING_ON_VALGRIND: usize = 0x1001;
const NO_VALUE: usize = (b'M' as usize) << 24 | (b'C' as usize) << 16 | 1;
const HAS_VALUE: usize = NO_VALUE + 1;

/// Ask valgrind. Without it, these are instructions that change nothing, and the answer is 0.
#[allow(unsafe_code)]
fn ask(what: usize, a: usize, b: usize) -> usize {
    let words = [what, a, b, 0, 0, 0];
    let mut answer = 0usize;
    // SAFETY: the rotations come to a whole turn and the exchange is of a register with itself. Valgrind
    // reads `words` and writes the register of `answer`.
    #[cfg(target_arch = "x86_64")]
    unsafe {
        std::arch::asm!("rol rdi, 3", "rol rdi, 13", "rol rdi, 61", "rol rdi, 51", "xchg rbx, rbx",
            in("rax") words.as_ptr(), inout("rdx") answer, inout("rdi") 0usize => _);
    }
    // SAFETY: as above.
    #[cfg(target_arch = "aarch64")]
    unsafe {
        std::arch::asm!("ror x12, x12, #3", "ror x12, x12, #13", "ror x12, x12, #51", "ror x12, x12, #61", "orr x10, x10, x10",
            in("x4") words.as_ptr(), inout("x3") answer, inout("x12") 0usize => _);
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        (_, answer) = (black_box(words), 0);
    }
    answer
}

/// From here on nobody may know what is in `b`.
fn hide(b: &mut [u8]) {
    ask(NO_VALUE, b.as_ptr() as usize, b.len());
    // it may have changed, for all the compiler knows
    black_box(b);
}

/// What comes out of the cryptography is for all to see. So must be all that goes back to the allocator, which
/// looks into it.
fn show(b: &mut [u8]) {
    ask(HAS_VALUE, b.as_ptr() as usize, b.len());
    black_box(b);
}

fn hidden<const N: usize>(with: u8) -> [u8; N] {
    let mut k = core::array::from_fn(|i| (i as u8).wrapping_mul(37) ^ with);
    hide(&mut k);
    k
}

struct Tally {
    wrong: usize,
}

impl Tally {
    /// Run `f`, in which `known` branches on something secret are meant.
    fn case(&mut self, what: &str, known: std::ops::RangeInclusive<usize>, f: impl FnOnce()) {
        let before = ask(COUNT_ERRORS, 0, 0);
        f();
        let seen = ask(COUNT_ERRORS, 0, 0) - before;
        let right = known.contains(&seen);
        self.wrong += usize::from(!right);
        println!("{} {what}: {seen} (meant: {known:?})", if right { "ok   " } else { "WRONG" });
    }
}

/// The check.
pub fn check() {
    if ask(RUNNING_ON_VALGRIND, 0, 0) == 0 {
        eprintln!("this says something only under valgrind");
        std::process::exit(2);
    }
    let mut t = Tally { wrong: 0 };
    // first, that it would see one
    t.case("a branch on a secret, on purpose", 1..=9, || {
        let k: [u8; 1] = hidden(1);
        if black_box(k[0]) & 1 == 1 {
            black_box(());
            std::sync::atomic::fence(std::sync::atomic::Ordering::SeqCst);
        }
    });
    t.case("a look into a table by a secret, on purpose", 1..=9, || {
        let (table, k) = ([7u8; 256], hidden::<1>(2));
        black_box(black_box(&table)[usize::from(k[0])]);
    });

    for len in [0usize, 1, 15, 16, 52, 64, 160, 255, 256, 576, 1_072, 1_424, 4_100] {
        t.case(&format!("seal {len} bytes"), 0..=0, || {
            let (key, mut data) = (Key::new(&hidden(3)), vec![9u8; len]);
            hide(&mut data);
            let mut tag = key.seal(5, &[1; 12], &mut data);
            show(&mut tag);
            show(&mut data);
        });
        // whether the tag was right is told to the caller, and nothing is decrypted if not
        t.case(&format!("open {len} bytes"), 1..=1, || {
            let (k, mut data) = (hidden(3), vec![9u8; len]);
            let mut tag = Key::new(&k).seal(5, &[], &mut data);
            show(&mut tag);
            show(&mut data);
            black_box(Key::new(&k).open(5, &[], &mut data, &tag));
            show(&mut data);
        });
    }
    t.case("seal 16 packets together", 0..=0, || {
        let (key, mut all) = (Key::new(&hidden(4)), vec![[3u8; 160]; 16]);
        all.iter_mut().for_each(|d| hide(d));
        let mut m: Vec<Message> = all.iter_mut().enumerate().map(|(i, d)| Message { counter: i as u64, data: d, tag: [0; 16], right: false }).collect();
        key.seal_many(&mut m);
        black_box(&mut m);
        m.iter_mut().for_each(|m| show(&mut m.tag));
        drop(m);
        all.iter_mut().for_each(|d| show(d));
    });
    for len in [0usize, 1, 32, 63, 64, 65, 128, 200] {
        t.case(&format!("BLAKE2s of {len} bytes with a key"), 0..=0, || {
            let (key, mut data) = (hidden::<32>(5), vec![1u8; len]);
            hide(&mut data);
            let mut h = Blake2s::keyed(16, &key);
            h.update(&data);
            black_box(h.finish());
            show(&mut data);
        });
    }
    t.case("X25519", 0..=0, || {
        black_box(x25519(&hidden(6), &[9; 32]));
    });
    t.case("two X25519 at once", 0..=0, || {
        black_box(x25519_two((&hidden(6), &[9; 32]), (&hidden(7), &[8; 32])));
    });

    // whole handshakes: each shared secret is looked at for being all zero (once), and each seal for being right
    // (twice: before decrypting, and by who asked). The first message has two secrets, its answer four and two
    // seals, the end two and one
    let public = |b: u8| Identity::new(SecretKey::from_bytes(core::array::from_fn(|i| (i as u8).wrapping_mul(37) ^ b))).public();
    let (a_name, b_name) = (public(10), public(11));
    let (mut first, mut second) = ([0; INITIATION_LEN], [0; RESPONSE_LEN]);
    let mut waits = None;
    t.case("a handshake's first message", 0..=2, || {
        let a = Identity::new(SecretKey::from_bytes(hidden(10)));
        waits = Initiator::start(&a, &a.know(b_name), &Psk::new(hidden(12)), SecretKey::from_bytes(hidden(13)), 1, Timestamp::from_unix(1, 0), &mut first).ok();
    });
    show(&mut first);
    t.case("its answer", 0..=8, || {
        let b = Identity::new(SecretKey::from_bytes(hidden(11)));
        let known = b.know(a_name);
        let got = receive_initiation(&b, &first, |_| Some(&known));
        black_box(got.and_then(|r| r.respond(&Psk::new(hidden(12)), SecretKey::from_bytes(hidden(14)), 2, &mut second)).is_ok());
    });
    show(&mut second);
    t.case("the end of it", 0..=4, || {
        black_box(waits.take().is_some_and(|w| w.finish(&second).is_ok()));
    });

    // two post-quantum keys: whether they are one, and nothing of where they differ
    let mut dice = 1u8;
    let mut key = || {
        let mut random = |b: &mut [u8]| b.iter_mut().for_each(|b| { dice = dice.wrapping_mul(5).wrapping_add(3); *b = dice });
        let offer = rusty_wires_pq::Offer::new(&mut random);
        rusty_wires_pq::answer(offer.message(), Between { offers: &[1; 32], answers: &[2; 32], before: None }, &mut random).expect("an answer").1
    };
    let (mut x, mut y) = (key(), key());
    t.case("are two post-quantum keys the same", 0..=1, || {
        for k in [&mut x, &mut y] {
            ask(NO_VALUE, std::ptr::from_mut(k) as usize, size_of_val(k));
        }
        black_box(black_box(&x) == black_box(&y));
    });
    for k in [&mut x, &mut y] {
        ask(HAS_VALUE, std::ptr::from_mut(k) as usize, size_of_val(k));
    }

    if t.wrong > 0 {
        eprintln!("{} of these are not as meant", t.wrong);
        std::process::exit(1);
    }
}
