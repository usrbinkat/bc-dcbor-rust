//! The symbolic surface every refinement of dCBOR text shares: a type
//! transparent over its `String` whose `new` checks the type's rule
//! ([`crate::StabilizedText`], [`crate::AsciiText`]). One definition, so the
//! accessors, conversions and encoding of every refinement are the same
//! code; each type states only its rule and its construction.

/// The accessors, the conversions from `String` and `CBOR` and into `CBOR`,
/// and the bounded encoding of `$type`, a refinement transparent over its
/// `String` with `fn new(impl Into<String>) -> Result<Self>` checking its
/// rule.
macro_rules! checked_text {
    ($type:ident) => {
        impl $type {
            /// The text.
            pub fn as_str(&self) -> &str {
                &self.0
            }

            /// The text, taken.
            pub fn into_string(self) -> String {
                self.0
            }
        }

        impl TryFrom<String> for $type {
            type Error = $crate::Error;

            fn try_from(text: String) -> $crate::Result<Self> {
                Self::new(text)
            }
        }

        impl From<$type> for $crate::CBOR {
            fn from(text: $type) -> Self {
                $crate::CBOR::from(text.0)
            }
        }

        /// A CBOR text, accepted as dCBOR accepts it (NFC), then refused by
        /// the type's rule (its `new`); any other value is
        /// [`crate::Error::WrongType`].
        impl TryFrom<$crate::CBOR> for $type {
            type Error = $crate::Error;

            fn try_from(cbor: $crate::CBOR) -> $crate::Result<Self> {
                match cbor.into_case() {
                    $crate::CBORCase::Text(text) => Self::new(text),
                    _ => Err($crate::Error::WrongType),
                }
            }
        }

        /// Bounded encoding: the text, which the value's construction
        /// already proved to keep the type's rule.
        impl $crate::bounded::encoding::Schema for $type {
            fn instruction(&self, index: usize) -> $crate::bounded::encoding::Instruction<'_> {
                $crate::bounded::encoding::Schema::instruction(self.0.as_str(), index)
            }
        }
    };
}

pub(crate) use checked_text;

/// UTF-8 text stored inline, with capacity measured in bytes.
///
/// Construction from application text is ordinary application work. Governed
/// decoding validates the wire text and initializes storage in admitted windows.
/// Encoding uses the same normalization engine as `str`.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct InlineText<const N: usize> {
    bytes: [u8; N],
    len: usize,
}

/// A text exceeds its inline byte capacity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TextCapacityError {
    pub capacity: usize,
    pub actual: usize,
}

impl core::fmt::Display for TextCapacityError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "text has {} bytes, exceeding capacity {}",
            self.actual, self.capacity
        )
    }
}

impl core::error::Error for TextCapacityError {}

impl<const N: usize> InlineText<N> {
    /// Copy text into inline storage without allocating.
    ///
    /// # Errors
    /// Returns the capacity and actual byte length when the text exceeds `N`.
    pub fn try_from_str(value: &str) -> core::result::Result<Self, TextCapacityError> {
        let mut bytes = [0; N];
        // The checked slice is the capacity check: no comparison of lengths
        // outside the slice's own bounds check derives the copied extent.
        let Some(prefix) = bytes.get_mut(..value.len()) else {
            return Err(TextCapacityError {
                capacity: N,
                actual: value.len(),
            });
        };
        prefix.copy_from_slice(value.as_bytes());
        Ok(Self {
            bytes,
            len: value.len(),
        })
    }

    /// The initialized text.
    pub fn as_str(&self) -> &str {
        // SAFETY: constructors copy valid UTF-8 and publish its byte length
        // only after copying. Neither the bytes nor the length is mutable publicly.
        unsafe { core::str::from_utf8_unchecked(&self.bytes[..self.len]) }
    }

    /// The text's byte length.
    pub fn len(&self) -> usize {
        self.len
    }

    /// Whether the text contains no bytes.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Raw projections for the library's incremental initialization engine.
    ///
    /// # Safety
    /// `value` points to exclusive, aligned storage for `Self`. The caller
    /// initializes all bytes and a valid length before exposing `Self`.
    pub(crate) unsafe fn storage(value: *mut Self) -> (*mut u8, *mut usize) {
        // SAFETY: raw projections form no reference to uninitialized storage.
        unsafe {
            (
                core::ptr::addr_of_mut!((*value).bytes).cast::<u8>(),
                core::ptr::addr_of_mut!((*value).len),
            )
        }
    }
}

impl<const N: usize> core::fmt::Debug for InlineText<N> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        core::fmt::Debug::fmt(self.as_str(), f)
    }
}

impl<const N: usize> core::fmt::Display for InlineText<N> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl<const N: usize> AsRef<str> for InlineText<N> {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl<const N: usize> core::str::FromStr for InlineText<N> {
    type Err = TextCapacityError;

    fn from_str(value: &str) -> core::result::Result<Self, Self::Err> {
        Self::try_from_str(value)
    }
}

impl<const N: usize> crate::bounded::encoding::Schema for InlineText<N> {
    fn instruction(&self, index: usize) -> crate::bounded::encoding::Instruction<'_> {
        crate::bounded::encoding::Schema::instruction(self.as_str(), index)
    }
}

// SAFETY: references: encoding borrows only this value's immutable inline text.
// cursors: none, the instruction is a text. recursion: no child instruction.
unsafe impl<const N: usize> crate::bounded::encoding::TransferableSchema for InlineText<N> {}

impl<const N: usize> From<&InlineText<N>> for crate::CBOR {
    fn from(value: &InlineText<N>) -> Self {
        Self::from(value.as_str())
    }
}

impl<const N: usize> From<InlineText<N>> for crate::CBOR {
    fn from(value: InlineText<N>) -> Self {
        Self::from(&value)
    }
}

impl<const N: usize> crate::CBOREncodable for InlineText<N> {
    fn encode_cbor(&self) -> crate::Result<crate::CBOR> {
        Ok(crate::CBOR::from(self))
    }
}

impl<const N: usize> TryFrom<crate::CBOR> for InlineText<N> {
    type Error = crate::Error;

    fn try_from(value: crate::CBOR) -> crate::Result<Self> {
        match value.into_case() {
            crate::CBORCase::Text(text) => Ok(Self::try_from_str(&text)?),
            _ => Err(crate::Error::WrongType),
        }
    }
}

#[cfg(test)]
mod tests {
    extern crate alloc;

    use super::*;
    use crate::bounded::Limits;
    use crate::bounded::decode::decode_typed;

    #[test]
    fn inline_capacity_counts_utf8_bytes() {
        let value = InlineText::<4>::try_from_str("éé").unwrap();
        assert_eq!(value.as_str(), "éé");
        assert_eq!(value.len(), 4);
        assert!(!value.is_empty());
        assert_eq!(
            InlineText::<3>::try_from_str("éé").unwrap_err(),
            TextCapacityError {
                capacity: 3,
                actual: 4
            },
        );
        assert!(InlineText::<0>::try_from_str("").unwrap().is_empty());
    }

    #[test]
    fn inline_decode_uses_text_wire_and_releases_its_owner() {
        let mut policy = Limits::unlimited();
        {
            let value =
                decode_typed::<InlineText<128>, _>(&[0x64, 0xc3, 0xa9, 0xc3, 0xa9], &mut policy)
                    .unwrap();
            assert_eq!(value.value().as_str(), "éé");
            assert_eq!(crate::CBOR::from(value.value()), crate::CBOR::from("éé"));
        }
        assert_eq!(policy.live_bytes(), 0);
    }

    #[test]
    fn inline_decode_rejects_capacity_and_nontext() {
        for wire in [&[0x64, b'a', b'b', b'c', b'd'][..], &[0x01][..]] {
            let mut policy = Limits::unlimited();
            assert!(decode_typed::<InlineText<3>, _>(wire, &mut policy).is_err());
            assert_eq!(policy.live_bytes(), 0);
        }
    }

    #[test]
    fn inline_windows_preserve_state_on_refusal_and_cleanup_every_prefix() {
        use crate::bounded::decode::construction::Standalone;
        use crate::bounded::decode::construction::in_place::{Built, Stage};
        use crate::bounded::decode::construction::reclamation::Reclaimed;
        use core::mem::MaybeUninit;

        // U+00E9 straddles the first copy boundary. Publication must not expose
        // that partial UTF-8 prefix, and the second window must continue it.
        let text = alloc::format!("{}é{}", "a".repeat(63), "b".repeat(63));
        let wire = crate::CBOR::from(text.as_str()).to_cbor_data();
        let mut parser = Limits::unlimited();
        let document = crate::bounded::decode::decode(&wire, 1, &mut parser).unwrap();
        // Bind, two capacity windows, and length publication.
        for prefix in 0..=4 {
            let mut policy = Limits::unlimited();
            let mut destination = MaybeUninit::<InlineText<128>>::uninit();
            let mut driver = Standalone::new(&document, &mut destination);
            for step in 0..prefix {
                let before = driver.observe();
                policy.refuse_next();
                assert!(driver.build_step(&mut policy).is_err());
                assert_eq!(driver.observe(), before);
                assert!(driver.value().is_none());
                policy.clear_refusal();
                assert_eq!(
                    driver.build_step(&mut policy).unwrap(),
                    if step == 3 {
                        Built::Done
                    } else {
                        Built::Progress
                    }
                );
            }
            if prefix == 4 {
                assert_eq!(driver.value().unwrap().as_str(), text);
            } else {
                assert!(driver.value().is_none());
            }
            let remaining = driver.remaining().unwrap();
            for _ in 0..remaining {
                if driver.reclaim_step(&mut policy).unwrap() == Reclaimed::Done {
                    break;
                }
            }
            assert_eq!(driver.stage(), Stage::Released);
            assert_eq!(policy.live_bytes(), 0);
        }
    }
}
