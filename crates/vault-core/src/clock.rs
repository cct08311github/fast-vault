//! The two ways a time is written in a KDBX 4 file. Times are Unix seconds.

use base64ct::{Base64, Encoding};
use time::OffsetDateTime;

/// From 0001-01-01 to 1970-01-01.
const EPOCH: i64 = 62_135_596_800;

/// The form of every time element.
pub fn encode(time: i64) -> String {
    Base64::encode_string(&time.saturating_add(EPOCH).to_le_bytes())
}

/// `None` for anything but the KDBX 4 form.
pub fn decode(text: &str) -> Option<i64> {
    let bytes: [u8; 8] = Base64::decode_vec(text).ok()?.try_into().ok()?;
    i64::from_le_bytes(bytes).checked_sub(EPOCH)
}

/// As KeePassXC writes it in CustomData: `Thu Dec 24 13:00:27 2026 GMT`.
pub(crate) fn words(time: i64) -> String {
    let t = OffsetDateTime::from_unix_timestamp(time).unwrap_or(OffsetDateTime::UNIX_EPOCH);
    let (weekday, month) = (t.weekday().to_string(), t.month().to_string());
    format!(
        "{weekday:.3} {month:.3} {} {:02}:{:02}:{:02} {} GMT",
        t.day(),
        t.hour(),
        t.minute(),
        t.second(),
        t.year()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_values() {
        assert_eq!(words(1_798_117_227), "Thu Dec 24 13:00:27 2026 GMT");
        assert_eq!(words(1_767_225_600), "Thu Jan 1 00:00:00 2026 GMT");
        // 2026-12-24T13:00:27Z is 63_933_714_027 seconds after year 1.
        assert_eq!(
            Base64::decode_vec(&encode(1_798_117_227)).unwrap(),
            63_933_714_027i64.to_le_bytes()
        );
        for t in [0, -EPOCH, 1_798_117_227] {
            assert_eq!(decode(&encode(t)), Some(t));
        }
        assert_eq!(decode("2026-12-24T13:00:27Z"), None);
    }
}
