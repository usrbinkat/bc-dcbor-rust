//! Shared incremental NFC quick check and Unicode decomposition bounds.
//!
//! Encoding and decoding normalize through `text_cursor::TextContinuation`.
//! The constants here describe the pinned Unicode tables; exhaustive scalar
//! tests establish their maxima independently of the codec's cost model.

import_stdlib!();

use unicode_normalization::{IsNormalized, char::canonical_combining_class, is_nfc_quick};

/// The NFC quick check (`is_nfc_quick`) carried one scalar at a time, so a
/// retained operation can check a text across turns: the pinned release's
/// `quick_check` (`quick_check.rs`) keeps only the last combining class and
/// the result between scalars, a scalar of a lower nonzero class after a
/// higher one is `No`, and each scalar's own quick-check property otherwise
/// decides (ASCII, class zero and `Yes`, its shortcut). The same result over
/// the same scalars as `is_nfc_quick` of the whole text, which
/// `a_scalar_quick_check_is_the_releases_own` checks.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct QuickCheck {
    last_class: u8,
    result: IsNormalized,
}

impl QuickCheck {
    /// Nothing checked: proven so far.
    pub(crate) const fn new() -> Self {
        Self {
            last_class: 0,
            result: IsNormalized::Yes,
        }
    }

    /// The next scalar of the text.
    pub(crate) fn scalar(&mut self, ch: char) {
        let class = canonical_combining_class(ch);
        if class != 0 && self.last_class > class {
            self.result = IsNormalized::No;
        } else if self.result != IsNormalized::No {
            match is_nfc_quick(core::iter::once(ch)) {
                IsNormalized::No => self.result = IsNormalized::No,
                IsNormalized::Maybe => self.result = IsNormalized::Maybe,
                IsNormalized::Yes => {}
            }
        }
        self.last_class = class;
    }

    /// The result over every scalar so far.
    pub(crate) const fn result(&self) -> &IsNormalized {
        &self.result
    }
}

/// The most decomposed parts per UTF-8 byte any scalar value has under the
/// pinned `unicode-normalization` release (`decompose_canonical`, Hangul
/// syllables included), as `(parts, bytes)`: every scalar has
/// `bytes * its parts <= parts * its bytes`, a sum over a text's scalars
/// keeps that, and parts are whole, so a text of `L` bytes decomposes into
/// at most `floor(L * parts / bytes)` parts. Every work and storage bound of
/// normalization scales with it. Established for that release over every
/// scalar value, and attained, by
/// `the_parts_per_byte_maximum_is_the_releases_own`.
pub const PARTS_PER_BYTE: (u64, u64) = (3, 2);

/// The most parts any one scalar value's canonical decomposition has under
/// the pinned release (`decompose_canonical`, Hangul syllables included):
/// the scratch the retained normalizer holds one scalar's parts in
/// ([`TextContinuation`](super::text_cursor::TextContinuation)), which
/// refuses a decomposition longer than it as out of range. In that release
/// a decomposition is a Hangul syllable's two or three jamo
/// (`normalize.rs`, `decompose_hangul`) or one entry of
/// `CANONICAL_DECOMPOSED_KV` (`tables.rs`), whose longest entries hold four
/// parts (U+1F80 through U+1FAF among them, U+1F82 a letter and three
/// marks). Established for that release over every scalar value, and
/// attained, by `the_scalar_parts_maximum_is_the_releases_own`.
pub const MAX_SCALAR_PARTS: usize = 4;

/// The most combining decomposed parts (canonical combining class other than
/// zero) per UTF-8 byte any scalar value has under the pinned release, as
/// `(parts, bytes)`: only these are ever reordered, so ordering work scales
/// with them. Established for that release over every scalar value, and
/// attained, by `the_combining_parts_per_byte_maximum_is_the_releases_own`.
pub const COMBINING_PARTS_PER_BYTE: (u64, u64) = (1, 1);

/// The most UTF-8 bytes of canonical decomposition parts per UTF-8 byte any
/// scalar value has under the pinned release, as `(part bytes, bytes)`: a
/// text of `L` bytes decomposes into at most `L * 3` bytes of parts, and its
/// normal form, never longer than the parts it composes, into no more.
/// Established for that release over every scalar value, and attained, by
/// `the_part_bytes_per_byte_maximum_is_the_releases_own`.
pub const PART_BYTES_PER_BYTE: (u64, u64) = (3, 1);

/// What a text's scalars and parts take of its bytes together: a text of `L`
/// bytes, `S` scalars and `P` parts has
/// `S + P <= SCALARS_AND_PARTS_PER_BYTE * L`. A scalar of one byte is one
/// part; the most parts a scalar has per byte are in scalars of two bytes
/// (U+01D5: three parts). So a text of a scalar per byte has a part per
/// byte, and one of the most parts per byte a scalar per two bytes. The
/// parts, the combining parts and the part bytes per byte are attained by
/// one scalar at once (U+0390), so this is the only trade among a text's
/// counts. Established for that release over every scalar value, and
/// attained, by `the_joint_counts_are_the_releases_own`.
pub const SCALARS_AND_PARTS_PER_BYTE: u64 = 2;

/// The fewest payload bytes of a text the NFC quick check does not prove
/// normal, under the pinned release: every one-byte scalar value is proven
/// normal and a starter, so such a text holds a scalar of at least two bytes.
/// A text strict validation normalizes, with its head of at least a byte,
/// fills at least three. Established for that release over every one-byte
/// scalar value, and attained, by `the_fewest_unproven_text_bytes_are_the_releases_own`.
pub const MIN_UNPROVEN_TEXT_BYTES: u64 = 2;

#[cfg(kani)]
mod proofs;

#[cfg(test)]
mod tests {
    use unicode_normalization::UnicodeNormalization;
    use unicode_normalization::char::decompose_canonical;

    use super::super::tests::{check, limited};
    use super::*;
    use crate::bounded::{BoundedError, LimitRefusal, Limits};
    use crate::{ByteString, CBOR};

    /// Each text's bounded encoding is the symbolic one, which normalizes
    /// through `unicode-normalization`'s own `.nfc()` iterator: the oracle
    /// shares no normalization code with this module.
    fn equivalent(text: &str) -> Vec<u8> {
        let bytes = check(text, &CBOR::from(text).to_cbor_data());
        let expected: String = text.nfc().collect();
        let decoded: String = CBOR::try_from_data(&bytes).unwrap().try_into().unwrap();
        assert_eq!(decoded, expected, "{text:?}");
        bytes
    }

    /// Text the quick check proves normal is copied as it is: its encoding
    /// is the symbolic one, and preparing it requests the plan's arena
    /// alone, nothing for normalization.
    #[test]
    fn normal_text_is_copied_and_matches_the_symbolic_encoding() {
        for text in ["", "a", "sha256:00ff", "\u{c5}\u{3a9}", "caf\u{e9}"] {
            assert_eq!(is_nfc_quick(text.chars()), IsNormalized::Yes, "{text:?}");
            equivalent(text);
        }
        let text = "sha256:00ff";
        let mut limits = Limits::unlimited();
        let encoded = crate::bounded::encode(text, &mut limits).unwrap();
        let mut arena = Limits::unlimited();
        let bytes = crate::bounded::encode(&ByteString::new(text.as_bytes()), &mut arena).unwrap();
        assert_eq!(encoded.as_ref().len(), bytes.as_ref().len());
        assert_eq!(
            limits.requested_bytes(),
            arena.requested_bytes(),
            "a proven text requests what a byte string of its bytes requests: no normalization"
        );
        equivalent(&"x".repeat(70_000));
    }

    /// Text the quick check cannot prove normal is normalized to the
    /// iterator's result: decomposed and composed forms, reordering by
    /// class, equal classes kept in order, blocking, a combining mark
    /// before any starter, Hangul composition across jamo, singletons, and
    /// class-zero boundaries.
    #[test]
    fn text_needing_normalization_matches_the_iterator() {
        let texts = [
            "e\u{301}",
            "A\u{30a}\u{3a9}",
            "a\u{316}\u{301}",
            "a\u{301}\u{316}",
            "a\u{301}\u{302}\u{316}\u{317}",
            "a\u{301}\u{301}",
            "\u{301}a",
            "\u{301}\u{316}",
            "\u{1100}\u{1161}\u{11a8}",
            "\u{1100}\u{1161}x\u{1100}\u{1161}\u{11a8}\u{301}",
            "\u{ac00}\u{11a8}",
            "\u{212b}",
            "\u{2126}",
            "\u{f900}",
            "\u{1e0a}\u{323}",
            "q\u{307}\u{323}",
            "e\u{301}\u{301}e\u{301}",
        ];
        for text in texts {
            equivalent(text);
        }
    }

    /// Strings drawn deterministically from the characters normalization
    /// treats specially, mixed with arbitrary scalar values, normalize as
    /// the iterator does. Each pool targets one rule.
    #[test]
    fn generated_text_matches_the_iterator() {
        const POOLS: [&[char]; 7] = [
            // Hangul leading, vowel and trailing jamo, and syllables with
            // and without a trailing consonant.
            &[
                '\u{1100}', '\u{1112}', '\u{1161}', '\u{1175}', '\u{11a7}', '\u{11a8}', '\u{11c2}',
                '\u{ac00}', '\u{ac01}', '\u{d7a3}',
            ],
            // Combining marks across classes, several sharing one class.
            &[
                '\u{300}', '\u{301}', '\u{302}', '\u{316}', '\u{317}', '\u{323}', '\u{327}',
                '\u{334}', '\u{345}', '\u{5b0}', '\u{93c}', '\u{3099}',
            ],
            // Starters that compose with the marks above.
            &[
                'a', 'e', 'o', 'u', 'A', 'O', '\u{3b1}', '\u{3c9}', '\u{304b}',
            ],
            // Singletons and characters with canonical decompositions.
            &[
                '\u{212b}',
                '\u{2126}',
                '\u{f900}',
                '\u{2f800}',
                '\u{c5}',
                '\u{1e0a}',
                '\u{1f80}',
                '\u{344}',
            ],
            // Quick check `Maybe` and `No` characters.
            &[
                '\u{300}', '\u{306}', '\u{653}', '\u{9be}', '\u{b3e}', '\u{1161}', '\u{340}',
                '\u{374}',
            ],
            // ASCII.
            &['x', '0', ' ', ':'],
            &[],
        ];
        let mut state = 0x853c_49e6_748f_ea9bu64;
        let mut next = move || {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (state >> 33) as u32
        };
        for _ in 0..20_000 {
            let length = next() % 12;
            let mut text = String::new();
            for _ in 0..length {
                let pool = POOLS[(next() as usize) % POOLS.len()];
                let ch = if pool.is_empty() {
                    char::from_u32(next() % 0x11_0000).unwrap_or('\u{fffd}')
                } else {
                    pool[(next() as usize) % pool.len()]
                };
                text.push(ch);
            }
            equivalent(&text);
        }
    }

    /// The quick check one scalar at a time is the pinned release's own over
    /// the whole text: every scalar alone and after a mark of each class,
    /// texts drawn from the pools above, and runs of marks in and out of
    /// canonical order.
    #[test]
    fn a_scalar_quick_check_is_the_releases_own() {
        let check = |text: &str| {
            let mut quick = QuickCheck::new();
            for ch in text.chars() {
                quick.scalar(ch);
            }
            assert_eq!(quick.result(), &is_nfc_quick(text.chars()), "{text:?}");
        };
        for ch in (0..=0x10_ffffu32).filter_map(char::from_u32) {
            let mut alone = [0; 4];
            check(ch.encode_utf8(&mut alone));
            for mark in ['\u{316}', '\u{301}', '\u{345}'] {
                check(&format!("{mark}{ch}"));
            }
        }
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let pool = [
            'a', 'x', '\u{e9}', '\u{301}', '\u{316}', '\u{344}', '\u{1100}', '\u{1161}',
            '\u{ac00}', '\u{212b}', '\u{1d5}', '\u{340}', '\u{653}',
        ];
        for _ in 0..20_000 {
            let mut text = String::new();
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            for _ in 0..(state >> 60) {
                state = state
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                text.push(pool[(state >> 33) as usize % pool.len()]);
            }
            check(&text);
        }
        check(&format!("q{}", "\u{316}\u{301}".repeat(64)));
        check(&format!("q{}", "\u{301}\u{316}".repeat(64)));
    }

    /// A long run of combining marks of mixed classes, which grows every
    /// buffer, is reordered and composed as the iterator does; its
    /// allocations are all released when the preparation drops.
    #[test]
    fn a_long_combining_run_matches_and_releases_its_allocations() {
        let mut text = String::from("a");
        for _ in 0..300 {
            text.push('\u{301}');
            text.push('\u{316}');
        }
        text.push('b');
        assert_ne!(is_nfc_quick(text.chars()), IsNormalized::Yes);
        equivalent(&text);
        let mut limits = Limits::unlimited();
        {
            let encoded = crate::bounded::encode(text.as_str(), &mut limits).unwrap();
            assert!(
                limits.live_bytes() >= encoded.as_ref().len() as u64,
                "the encoding holds the normal form"
            );
        }
        assert!(limits.requested_bytes() > 0);
        assert!(limits.peak_bytes() >= limits.live_bytes());
        assert_eq!(limits.live_bytes(), 0, "every allocation is released");
    }

    /// Normalization pressure is refused before the allocation, or the
    /// comparison, that would pass the allowance: the refusal is the
    /// budget's own, nothing beyond the allowance was requested, and
    /// everything requested is released.
    #[test]
    fn combining_pressure_is_refused_within_its_allowance() {
        let mut text = String::from("a");
        for _ in 0..1_000 {
            text.push('\u{316}');
            text.push('\u{301}');
        }
        let mut scratch = Limits::unlimited().requesting_at_most(256);
        assert_eq!(
            crate::bounded::prepare(text.as_str(), &mut scratch).map(|prepared| prepared.len()),
            Err(BoundedError::Refused(LimitRefusal::Requested))
        );
        assert!(
            scratch.requested_bytes() <= 256,
            "{} requested",
            scratch.requested_bytes()
        );
        assert_eq!(scratch.live_bytes(), 0);
        let mut comparisons = limited(500);
        assert_eq!(
            crate::bounded::prepare(text.as_str(), &mut comparisons).map(|prepared| prepared.len()),
            Err(BoundedError::Refused(LimitRefusal::Work))
        );
        assert!(comparisons.used().values <= 500);
        assert_eq!(comparisons.live_bytes(), 0);
    }

    /// The most decomposed parts per UTF-8 byte the normalization bound
    /// uses is the pinned release's own: no scalar value decomposes into
    /// more parts per byte of its encoding, and one attains it.
    #[test]
    fn the_parts_per_byte_maximum_is_the_releases_own() {
        let (parts, bytes) = PARTS_PER_BYTE;
        let mut attained = false;
        for ch in (0..=0x10_ffffu32).filter_map(char::from_u32) {
            let mut count = 0u64;
            decompose_canonical(ch, |_| count += 1);
            let length = ch.len_utf8() as u64;
            assert!(
                count * bytes <= parts * length,
                "U+{:04X} decomposes into {count} parts in {length} bytes",
                ch as u32
            );
            attained |= count * bytes == parts * length;
        }
        assert!(attained, "{parts}/{bytes} is not attained");
    }

    /// The retained normalizer's scratch holds every scalar value's whole
    /// canonical decomposition under the pinned release, and no less would:
    /// no scalar decomposes into more parts, and one decomposes into as many.
    #[test]
    fn the_scalar_parts_maximum_is_the_releases_own() {
        let mut attained = false;
        for ch in (0..=0x10_ffffu32).filter_map(char::from_u32) {
            let mut count = 0usize;
            decompose_canonical(ch, |_| count += 1);
            assert!(
                count <= MAX_SCALAR_PARTS,
                "U+{:04X} decomposes into {count} parts",
                ch as u32
            );
            attained |= count == MAX_SCALAR_PARTS;
        }
        assert!(attained, "{MAX_SCALAR_PARTS} parts are not attained");
    }

    /// The most combining parts per UTF-8 byte the ordering bound uses is
    /// the pinned release's own: no scalar value decomposes into more parts
    /// of a nonzero combining class per byte of its encoding, and one
    /// attains it.
    #[test]
    fn the_combining_parts_per_byte_maximum_is_the_releases_own() {
        let (parts, bytes) = COMBINING_PARTS_PER_BYTE;
        let mut attained = false;
        for ch in (0..=0x10_ffffu32).filter_map(char::from_u32) {
            let mut count = 0u64;
            decompose_canonical(ch, |part| {
                count += u64::from(canonical_combining_class(part) != 0)
            });
            let length = ch.len_utf8() as u64;
            assert!(
                count * bytes <= parts * length,
                "U+{:04X} decomposes into {count} combining parts in {length} bytes",
                ch as u32
            );
            attained |= count * bytes == parts * length;
        }
        assert!(attained, "{parts}/{bytes} is not attained");
    }

    /// The most decomposed bytes per UTF-8 byte the emission bound uses is
    /// the pinned release's own: no scalar value decomposes into more bytes
    /// of parts per byte of its encoding, and one attains it.
    #[test]
    fn the_part_bytes_per_byte_maximum_is_the_releases_own() {
        let (part_bytes, bytes) = PART_BYTES_PER_BYTE;
        let mut attained = false;
        for ch in (0..=0x10_ffffu32).filter_map(char::from_u32) {
            let mut decomposed = 0u64;
            decompose_canonical(ch, |part| decomposed += part.len_utf8() as u64);
            let length = ch.len_utf8() as u64;
            assert!(
                decomposed * bytes <= part_bytes * length,
                "U+{:04X} decomposes into {decomposed} bytes from {length}",
                ch as u32
            );
            attained |= decomposed * bytes == part_bytes * length;
        }
        assert!(attained, "{part_bytes}/{bytes} is not attained");
    }

    /// The joint counts of a text are the pinned release's own. A text's
    /// counts are sums over its scalars, so the scalars and parts per byte
    /// ([`SCALARS_AND_PARTS_PER_BYTE`]) hold of every text when every scalar
    /// holds them, and one scalar attains them. One scalar also attains the
    /// parts, the combining parts and the part bytes per byte at once, so
    /// those need no trade.
    #[test]
    fn the_joint_counts_are_the_releases_own() {
        let (per, of) = PARTS_PER_BYTE;
        let (c_per, c_of) = COMBINING_PARTS_PER_BYTE;
        let (b_per, b_of) = PART_BYTES_PER_BYTE;
        let (mut scalars_and_parts, mut jointly) = (false, false);
        for ch in (0..=0x10_ffffu32).filter_map(char::from_u32) {
            let (mut parts, mut combining, mut part_bytes) = (0u64, 0u64, 0u64);
            decompose_canonical(ch, |part| {
                parts += 1;
                combining += u64::from(canonical_combining_class(part) != 0);
                part_bytes += part.len_utf8() as u64;
            });
            let bytes = ch.len_utf8() as u64;
            jointly |= parts * of == per * bytes
                && combining * c_of == c_per * bytes
                && part_bytes * b_of == b_per * bytes;
            // The scalar itself and its parts.
            assert!(
                parts < SCALARS_AND_PARTS_PER_BYTE * bytes,
                "U+{:04X}: {parts} parts in {bytes} bytes, beyond the scalars and parts per byte",
                ch as u32
            );
            scalars_and_parts |= parts + 1 == SCALARS_AND_PARTS_PER_BYTE * bytes;
        }
        assert!(
            scalars_and_parts,
            "the scalars and parts per byte are not attained"
        );
        assert!(jointly, "no scalar attains every per-byte maximum at once");
    }

    /// The fewest payload bytes of a text the quick check leaves unproven is
    /// the pinned release's own: every one-byte scalar value is proven normal
    /// and a starter, so a text of them alone is proven, its starters never
    /// out of canonical order; and a text of one two-byte scalar is not.
    #[test]
    fn the_fewest_unproven_text_bytes_are_the_releases_own() {
        for ch in (0..0x80u32).filter_map(char::from_u32) {
            assert_eq!(ch.len_utf8() as u64, MIN_UNPROVEN_TEXT_BYTES - 1);
            assert_eq!(
                is_nfc_quick(core::iter::once(ch)),
                IsNormalized::Yes,
                "U+{:04X}",
                ch as u32
            );
            assert_eq!(canonical_combining_class(ch), 0, "U+{:04X}", ch as u32);
        }
        assert_eq!("\u{301}".len() as u64, MIN_UNPROVEN_TEXT_BYTES);
        assert_ne!(is_nfc_quick("\u{301}".chars()), IsNormalized::Yes);
    }

    /// The parser bound covers what strict validation reports for texts
    /// of every kind the quick check cannot prove normal, valid and not:
    /// long combining runs, maximal decompositions, Hangul jamo, and many
    /// short texts, each measured alone and the bound taken at its length.
    #[test]
    fn the_validation_bound_covers_every_text() {
        let maximal: char = (0..=0x10_ffffu32)
            .filter_map(char::from_u32)
            .max_by_key(|ch| {
                let mut parts = 0u64;
                decompose_canonical(*ch, |_| parts += 1);
                parts
            })
            .unwrap();
        let texts = [
            String::new(),
            "ordinary".into(),
            "q\u{316}\u{301}".repeat(200),
            "a\u{301}\u{316}".repeat(200),
            "\u{1100}\u{1161}\u{11a8}".repeat(100),
            maximal.to_string().repeat(300),
            "\u{301}".repeat(500),
            "e\u{301}".into(),
        ];
        for text in &texts {
            // A byte string has the same length header as text; changing its
            // major type retains the original, possibly non-NFC payload.
            let mut input = CBOR::from(ByteString::new(text.as_bytes())).to_cbor_data();
            input[0] = (input[0] & 0x1f) | 0x60;
            let mut limits = Limits::unlimited();
            let normal = crate::bounded::decode::decode(&input, 0, &mut limits);
            assert_eq!(normal.is_ok(), text.nfc().eq(text.chars()), "{text:?}");
            drop(normal);
            let bound =
                crate::bounded::decode::decode_bound::<Limits, ()>(input.len() as u64, 0).unwrap();
            let used = limits.used();
            assert!(used.values <= bound.values, "{text:?} values");
            assert!(used.bytes <= bound.bytes, "{text:?} bytes");
            assert!(
                limits.requested_bytes() <= bound.allocated,
                "{text:?} allocated"
            );
            assert!(limits.peak_bytes() <= bound.peak, "{text:?} peak");
            assert_eq!(limits.live_bytes(), 0, "{text:?} released");
        }
        assert_eq!(
            crate::bounded::decode::decode_bound::<Limits, ()>(u64::MAX, 0),
            Err(BoundedError::Overflow)
        );
    }
}
