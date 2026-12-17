//! Keys as people see them: 32 bytes, in base64 in files and in hex on the control socket. Both are
//! read and written in time that does not depend on the key.

use base64ct::{Base64, Encoding};

/// Not a key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BadKey;

/// A key as base64: 44 characters.
pub fn to_base64(key: &[u8; 32]) -> String {
    Base64::encode_string(key)
}

/// A key from its 44 characters of base64.
pub fn from_base64(text: &str) -> Result<[u8; 32], BadKey> {
    let mut key = [0; 32];
    match Base64::decode(text, &mut key) {
        Ok(b) if b.len() == 32 => Ok(key),
        _ => Err(BadKey),
    }
}

/// A key as 64 lower-case hex digits.
pub fn to_hex(key: &[u8; 32]) -> String {
    // '0'..'9' then 'a'..'f', chosen by arithmetic and not by a table or a branch
    let digit = |n: u8| (n + b'0' + (((9i16 - i16::from(n)) >> 8) as u8 & (b'a' - b'0' - 10))) as char;
    key.iter().flat_map(|b| [digit(b >> 4), digit(b & 15)]).collect()
}

/// A key from its 64 hex digits, of either case.
pub fn from_hex(text: &str) -> Result<[u8; 32], BadKey> {
    let t: &[u8; 64] = text.as_bytes().try_into().map_err(|_| BadKey)?;
    let mut bad = 0u8;
    let mut digit = |c: u8| {
        let c = i16::from(c);
        // all ones when low <= x <= high
        let within = |x: i16, low: i16, high: i16| ((low - 1 - x) & (x - high - 1)) >> 15;
        let num = within(c, 48, 57);
        let letter = within(c | 32, 97, 102);
        bad |= !(num | letter) as u8;
        ((num & (c - 48)) | (letter & ((c | 32) - 87))) as u8 & 15
    };
    let key = std::array::from_fn(|i| digit(t[2 * i]) << 4 | digit(t[2 * i + 1]));
    if bad == 0 { Ok(key) } else { Err(BadKey) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_key_survives_both_texts() {
        for seed in 0..=255u8 {
            let key: [u8; 32] = std::array::from_fn(|i| seed.wrapping_mul(31).wrapping_add(i as u8 * 7));
            assert_eq!(from_base64(&to_base64(&key)), Ok(key));
            let hex = to_hex(&key);
            assert_eq!(hex, key.iter().map(|b| format!("{b:02x}")).collect::<String>());
            assert_eq!((from_hex(&hex), from_hex(&hex.to_uppercase())), (Ok(key), Ok(key)));
        }
    }

    #[test]
    fn only_a_whole_key_is_one() {
        let good = to_base64(&[7; 32]);
        for bad in ["", &good[..43], &format!("{good}="), &good.replace('=', "A"), &good.replacen('B', " ", 1), &good[4..]] {
            assert_eq!(from_base64(bad), Err(BadKey), "{bad:?}");
        }
        let hex = to_hex(&[0xab; 32]);
        for c in (0..=127u8).map(char::from).filter(|c| !c.is_ascii_hexdigit()) {
            assert_eq!(from_hex(&format!("{c}{}", &hex[1..])), Err(BadKey), "{c:?}");
        }
        assert_eq!(from_hex(&hex[1..]), Err(BadKey));
    }
}
