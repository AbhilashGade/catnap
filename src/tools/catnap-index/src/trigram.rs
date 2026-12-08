//! Byte trigrams used by both the index and the query planner.
//!
//! Only ASCII case is folded here. Unicode case folding is deliberately left
//! to the verifying regex, except for Kelvin sign and long s, whose simple
//! case folds introduce the ASCII letters `k` and `s` respectively.

use std::borrow::Cow;

const BITMAP_WORDS: usize = 1 << 18; // 2^24 bits, or 2 MiB.
const KELVIN_SIGN: &[u8] = "\u{212a}".as_bytes();
const LONG_S: &[u8] = "\u{017f}".as_bytes();

/// Fold one byte using ASCII case rules.
#[inline]
pub const fn fold(b: u8) -> u8 {
    if b >= b'A' && b <= b'Z' {
        b + (b'a' - b'A')
    } else {
        b
    }
}

/// Pack three bytes into a key in the 2^24 trigram key space.
#[inline]
pub const fn key(a: u8, b: u8, c: u8) -> u32 {
    (a as u32) << 16 | (b as u32) << 8 | c as u32
}

/// Replace the two non-ASCII characters whose Unicode simple case folds are
/// ASCII letters. The replacement changes the byte length, so folding the
/// original UTF-8 bytes independently would not be equivalent.
fn normalize_special(bytes: &[u8]) -> Cow<'_, [u8]> {
    if memchr::memmem::find(bytes, KELVIN_SIGN).is_none()
        && memchr::memmem::find(bytes, LONG_S).is_none()
    {
        return Cow::Borrowed(bytes);
    }

    let mut out = Vec::with_capacity(bytes.len());
    let mut offset = 0;
    while offset < bytes.len() {
        let rest = &bytes[offset..];
        if rest.starts_with(KELVIN_SIGN) {
            out.push(b'k');
            offset += KELVIN_SIGN.len();
        } else if rest.starts_with(LONG_S) {
            out.push(b's');
            offset += LONG_S.len();
        } else {
            out.push(bytes[offset]);
            offset += 1;
        }
    }
    Cow::Owned(out)
}

/// Visit normalized, ASCII-folded trigrams in their first-to-last window
/// order. Windows containing a newline never reach the callback.
#[inline]
fn for_each_trigram(mut bytes: &[u8], mut visit: impl FnMut(u32)) {
    if bytes.len() < 3 {
        return;
    }

    let mut a = fold(bytes[0]);
    let mut b = fold(bytes[1]);
    bytes = &bytes[2..];
    for &byte in bytes {
        let c = fold(byte);
        if a != b'\n' && b != b'\n' && c != b'\n' {
            visit(key(a, b, c));
        }
        a = b;
        b = c;
    }
}

/// A reusable distinct-trigram collector.
///
/// The bitmap has one bit for every possible trigram. Only bits set for the
/// preceding chunk are cleared, so reuse costs O(chunk size), not O(2 MiB).
/// Results are in first-seen order, not sorted order.
pub struct Collector {
    seen: Vec<u64>,
    list: Vec<u32>,
}

impl Collector {
    pub fn new() -> Self {
        Self {
            seen: vec![0; BITMAP_WORDS],
            list: Vec::new(),
        }
    }

    /// Collect the distinct trigrams in `text`, reusing the previous chunk's
    /// bitmap and result allocation.
    pub fn collect(&mut self, text: &str) -> &[u32] {
        for &gram in &self.list {
            self.seen[(gram >> 6) as usize] &= !(1_u64 << (gram & 63));
        }
        self.list.clear();

        let bytes = normalize_special(text.as_bytes());
        for_each_trigram(&bytes, |gram| {
            let word = (gram >> 6) as usize;
            let bit = 1_u64 << (gram & 63);
            if self.seen[word] & bit == 0 {
                self.seen[word] |= bit;
                self.list.push(gram);
            }
        });
        &self.list
    }
}

impl Default for Collector {
    fn default() -> Self {
        Self::new()
    }
}

/// Return the sorted, distinct trigrams of a literal byte string.
///
/// This uses the same ASCII folding, newline exclusion, and special Unicode
/// normalization as [`Collector`]. Inputs shorter than three bytes have no
/// trigrams.
pub fn literal_trigrams(bytes: &[u8]) -> Vec<u32> {
    let bytes = normalize_special(bytes);
    let mut grams = Vec::with_capacity(bytes.len().saturating_sub(2));
    for_each_trigram(&bytes, |gram| grams.push(gram));
    grams.sort_unstable();
    grams.dedup();
    grams
}

#[cfg(test)]
mod tests {
    use super::*;

    const fn gram(bytes: &[u8; 3]) -> u32 {
        key(bytes[0], bytes[1], bytes[2])
    }

    fn decoded(grams: &[u32]) -> Vec<[u8; 3]> {
        grams
            .iter()
            .map(|&gram| [(gram >> 16) as u8, (gram >> 8) as u8, gram as u8])
            .collect()
    }

    #[test]
    fn fold_is_ascii_only() {
        assert_eq!(fold(b'A'), b'a');
        assert_eq!(fold(b'Z'), b'z');
        assert_eq!(fold(b'a'), b'a');
        assert_eq!(fold(b'0'), b'0');
        assert_eq!(fold(b'\n'), b'\n');
        assert_eq!(fold(0xc3), 0xc3);
        assert_eq!(fold(0x9c), 0x9c);
    }

    #[test]
    fn key_packs_bytes_in_order() {
        assert_eq!(key(b'a', b'b', b'c'), 0x616263);
        assert_eq!(key(0, 0, 0), 0);
        assert_eq!(key(0xff, 0xff, 0xff), 0x00ff_ffff);
        // Packing does not implicitly fold; callers fold windows first.
        assert_eq!(key(b'A', b'B', b'C'), 0x414243);
    }

    #[test]
    fn collector_returns_distinct_folded_grams_in_first_seen_order() {
        let mut collector = Collector::new();
        let grams = collector.collect("AbcaBC");
        assert_eq!(grams, &[gram(b"abc"), gram(b"bca"), gram(b"cab")]);
        assert_eq!(decoded(grams), [*b"abc", *b"bca", *b"cab"]);
    }

    #[test]
    fn collector_reuse_clears_only_the_previous_chunks_bits() {
        let mut collector = Collector::default();
        assert_eq!(collector.seen.len(), BITMAP_WORDS);
        assert_eq!(
            collector.seen.len() * std::mem::size_of::<u64>(),
            2 * 1024 * 1024
        );

        assert_eq!(collector.collect("abcd"), &[gram(b"abc"), gram(b"bcd")]);
        // `abc` occurred in the previous chunk too. It must be emitted again.
        assert_eq!(collector.collect("abce"), &[gram(b"abc"), gram(b"bce")]);
        assert!(collector.collect("").is_empty());
        // Clearing with an empty chunk must also clear all preceding state.
        assert_eq!(collector.collect("abcd"), &[gram(b"abc"), gram(b"bcd")]);
    }

    #[test]
    fn windows_containing_newlines_are_skipped_without_resetting_the_stream() {
        let mut collector = Collector::new();
        assert_eq!(collector.collect("abc\ndef"), &[gram(b"abc"), gram(b"def")]);
        assert!(collector.collect("ab\ncd").is_empty());
        assert_eq!(collector.collect("a\nbcde"), &[gram(b"bcd"), gram(b"cde")]);
        assert_eq!(literal_trigrams(b"abc\ndef"), {
            let mut expected = vec![gram(b"abc"), gram(b"def")];
            expected.sort_unstable();
            expected
        });
    }

    #[test]
    fn carriage_returns_are_not_newline_separators() {
        let mut collector = Collector::new();
        let grams = collector.collect("ab\rcd");
        assert_eq!(
            grams,
            &[
                key(b'a', b'b', b'\r'),
                key(b'b', b'\r', b'c'),
                key(b'\r', b'c', b'd')
            ]
        );
    }

    #[test]
    fn kelvin_sign_is_replaced_before_windows_are_formed() {
        let mut collector = Collector::new();
        assert_eq!(
            collector.collect("A\u{212a}BC"),
            &[gram(b"akb"), gram(b"kbc")]
        );
        assert_eq!(literal_trigrams("A\u{212a}BC".as_bytes()), {
            let mut expected = vec![gram(b"akb"), gram(b"kbc")];
            expected.sort_unstable();
            expected
        });
        assert_eq!(
            collector.collect("\u{212a}iosks"),
            &[gram(b"kio"), gram(b"ios"), gram(b"osk"), gram(b"sks")]
        );
        assert_eq!(
            literal_trigrams("\u{212a}iosks".as_bytes()),
            literal_trigrams(b"kiosks")
        );
    }

    #[test]
    fn long_s_is_replaced_before_windows_are_formed() {
        let mut collector = Collector::new();
        assert_eq!(
            collector.collect("A\u{017f}BC"),
            &[gram(b"asb"), gram(b"sbc")]
        );
        assert_eq!(
            literal_trigrams("\u{017f}top".as_bytes()),
            literal_trigrams(b"stop")
        );
    }

    #[test]
    fn both_special_characters_can_share_a_chunk_and_reuse_is_still_clean() {
        let mut collector = Collector::new();
        let special = collector.collect("\u{212a}\u{017f}x").to_vec();
        assert_eq!(special, vec![gram(b"ksx")]);
        assert_eq!(collector.collect("KSX"), &[gram(b"ksx")]);
    }

    #[test]
    fn short_inputs_are_safe_before_and_after_special_normalization() {
        let mut collector = Collector::new();
        for text in ["", "a", "ab", "\u{212a}", "a\u{212a}", "\u{017f}"] {
            assert!(collector.collect(text).is_empty(), "text: {text:?}");
            assert!(
                literal_trigrams(text.as_bytes()).is_empty(),
                "text: {text:?}"
            );
        }
        assert_eq!(collector.collect("a\u{212a}b"), &[gram(b"akb")]);
    }

    #[test]
    fn literal_grams_are_sorted_and_distinct() {
        assert_eq!(literal_trigrams(b"ZzZz"), vec![gram(b"zzz")]);
        assert_eq!(
            literal_trigrams(b"DCBAabcd"),
            vec![
                gram(b"aab"),
                gram(b"abc"),
                gram(b"baa"),
                gram(b"bcd"),
                gram(b"cba"),
                gram(b"dcb")
            ]
        );
    }

    #[test]
    fn literal_and_collector_agree_on_utf8_newlines_and_specials() {
        let text = "One\u{212a}\u{017f}\nTWO\u{212a}\u{017f} three\n\nxyzxyz";
        let mut collected = Collector::new().collect(text).to_vec();
        collected.sort_unstable();
        assert_eq!(collected, literal_trigrams(text.as_bytes()));
    }
}
