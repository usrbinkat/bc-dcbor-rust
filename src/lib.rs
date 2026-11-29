#![doc(html_root_url = "https://docs.rs/dcbor/0.25.2")]
#![warn(rust_2018_idioms)]
#![cfg_attr(not(feature = "std"), no_std)]
#![cfg_attr(
    feature = "custom-std-collections",
    feature(hashmap_bucket_access, btree_stepped_cursor, btree_in_place)
)]

//! # dCBOR: Deterministic CBOR Codec
//!
//! `dcbor` is a reference implementation of Deterministic CBOR. The current
//! specification of the norms and practices guiding the creation of this
//! implementation are currently found in this IETF Internet Draft:
//! [draft-mcnally-deterministic-cbor](https://datatracker.ietf.org/doc/draft-mcnally-deterministic-cbor/).
//!
//! # Getting Started
//!
//! Add the following to your `Cargo.toml`:
//!
//! ```toml
//! [dependencies]
//! dcbor = "0.25.2"
//! ```
//!
//! # Features
//!
//! ## Multi-threaded
//!
//! The `multithreaded` feature is available but not enabled by default. It uses
//! `Arc` for reference counting instead of `Rc`. To enable it, add the
//! following to your `Cargo.toml`:
//!
//! ```toml
//! [dependencies.dcbor]
//! version = "0.25.2"
//! features = ["multithreaded"]
//! ```
//!
//! ## `no_std`
//!
//! The `dcbor` library is `no_std` compatible. To use it in a `no_std`
//! environment, disable the default features in your `Cargo.toml` and enable
//! the `no_std` feature:
//!
//! ```toml
//! [dependencies.dcbor]
//! version = "0.25.2"
//! default-features = false
//! features = ["no_std"]
//! ```
//!
//! # Usage
//!
//! Encode an array of integers as CBOR.
//!
//! ```
//! # fn main() {
//! # {
//! use dcbor::prelude::*;
//! let array = [1000, 2000, 3000];
//! let cbor: CBOR = array.into();
//! assert_eq!(cbor.hex(), "831903e81907d0190bb8");
//! # }
//! # }
//! ```
//!
//! Decode CBOR binary back to an array of integers.
//!
//! ```
//! # fn main() {
//! # {
//! use dcbor::prelude::*;
//! let data = hex_literal::hex!("831903e81907d0190bb8");
//! let cbor = CBOR::try_from_data(&data).unwrap();
//! assert_eq!(cbor.diagnostic(), "[1000, 2000, 3000]");
//! let array: Vec<u32> = cbor.try_into().unwrap();
//! assert_eq!(format!("{:?}", array), "[1000, 2000, 3000]");
//! # }
//! # }
//! ```
//!
//! See the unit tests For further examples, including encoding and decoding
//! arrays with heterogenous elements, maps, and user-defined types with custom
//! CBOR tags.

#[cfg(not(any(feature = "std", feature = "no_std")))]
compile_error!("dcbor requires the feature `std` or `no_std`");

/// The revision of the dCBOR specification this crate implements, its
/// Internet-Draft's full name: the one definition the conformance vectors'
/// data file (`tests/data/dcbor-appendix-a.md`) must name and every evidence
/// gate's identity records (`gate dcbor-draft`).
pub const DCBOR_DRAFT_REVISION: &str = "draft-mcnally-deterministic-cbor-18";

#[macro_use]
mod stdlib;

mod sync;

mod cbor;
pub use cbor::*;

mod byte_string;
pub use byte_string::ByteString;

mod fixed_bytes;
pub use fixed_bytes::FixedBytes;

mod bool_value;

mod float;

mod array;
pub use array::CBORSortable;

mod error;
pub use error::{Error, Result};

mod date;
pub use date::Date;

mod diag;
pub use diag::DiagFormatOpts;
mod dump;
pub use dump::HexFormatOpts;

mod tags_store;
pub use tags_store::{CBORSummarizer, TagsStore, TagsStoreTrait};

mod tag;
pub use tag::{Tag, TagValue};

mod tags;
pub use tags::*;

mod cbor_codable;
pub use cbor_codable::{CBORCodable, CBORDecodable, CBOREncodable};

mod cbor_tagged;
pub use cbor_tagged::CBORTagged;

mod cbor_tagged_encodable;
pub use cbor_tagged_encodable::CBORTaggedEncodable;
mod cbor_tagged_decodable;
pub use cbor_tagged_decodable::CBORTaggedDecodable;
mod cbor_tagged_codable;
pub use cbor_tagged_codable::CBORTaggedCodable;

mod decode;

mod int;

mod map;
pub use map::{Map, MapIter};

mod set;
pub use set::{Set, SetIter};

mod string;

mod checked_text;
pub use checked_text::{InlineText, TextCapacityError};

mod stabilized_text;
pub use stabilized_text::{StabilizedText, UNICODE_VERSION, is_assigned};

mod ascii_text;
pub use ascii_text::AsciiText;

mod string_util;

mod simple;
pub use simple::Simple;

mod exact;
mod varint;
use exact::ExactFrom;

#[cfg(feature = "num-bigint")]
mod num_bigint;
#[cfg(feature = "num-bigint")]
pub use num_bigint::{
    BigInt, BigUint, Sign, bigint_from_negative_untagged_cbor, biguint_from_untagged_cbor,
};

mod minimal_bigint;
pub use minimal_bigint::MinimalBigInt;

pub mod walk;

pub mod bounded;

pub mod cddl;

/// The exact hashbrown dependency used by the bounded map implementations.
/// Use this re-export to preserve map type identity across consumers.
#[cfg(feature = "hashbrown")]
pub use hashbrown;

pub mod prelude;

mod conveniences;

// Re-export derive macros when the `derive` feature is enabled
#[cfg(feature = "derive")]
pub use dcbor_derive::{
    CBORBoundedDecodable, CBORBoundedEncodable, CBORCddl, CBORCodable, CBORDecodable, CBOREncodable,
};

/// The crate's own name inside its unit tests, so the paths the derives
/// generate (`dcbor::...`) resolve where a unit test derives a record: the
/// generated code itself is what those tests measure. Gated as the one
/// module that derives is (`in_place`'s `derived` census).
#[cfg(all(test, feature = "std", feature = "derive"))]
extern crate self as dcbor;

#[doc(hidden)]
pub mod __derive;

// Re-export standard library types used in our public API
#[doc(hidden)]
pub use stdlib::public_exports::*;
