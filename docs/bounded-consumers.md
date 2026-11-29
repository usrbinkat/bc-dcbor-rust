# Consumer integration

## Governed serialization

Use `Governor` for ordinary synchronous serialization. Select aggregate and per-call ceilings; the
library owns codec accounting, allocation permits and cleanup. Returned encodings and decoded values
retain their storage, including when moved to another thread. Dropping them releases that storage.

```rust
use dcbor::bounded::{Ceilings, WriteWork};
use dcbor::bounded::governance::Governor;

# fn main() -> Result<(), Box<dyn std::error::Error>> {
let policy = Ceilings {
    work: WriteWork::new(1_000_000, 1_000_000),
    requested: 1_000_000,
    live: 1_000_000,
};
let governor = Governor::new(policy);
let mut serialization = governor.serialization(policy);
let encoded = serialization.encode("hello")?;
let decoded = serialization.decode::<String>(encoded.as_ref())?;
assert_eq!(decoded.value(), "hello");
drop((decoded, encoded));
assert_eq!(governor.live_bytes(), 0);
# Ok(())
# }
```

The scope shares one lifetime authorization across all its calls. Releasing a result returns live
capacity but never refunds foreground work or cumulative allocation requests. `Governor::encode` and
`Governor::decode` are single-call conveniences with a fresh per-call authorization under the same
aggregate group ceilings.

These calls use the existing bounded engines without scheduler turns. Concurrent calls wait at a
contended admission inside the library: the codec retains its progress, and no admitted work is
replayed. Waiting yields the thread under `std`, or spins under `no_std`, and checks cancellation
and deadline on every retry. There is no fairness or wall-clock completion guarantee. Resource
exhaustion and malformed input return typed errors and release partial state; storage exhaustion
does not wait for an application to drop retained results.

`Serialization::cancellation()` supplies a cross-thread cancellation handle.
`Serialization::deadline(instant)` tightens a scope's deadline without extending it. Cleanup remains
authorized after either stop. `Serialization::usage()` observes work, cleanup, cumulative requested
bytes, live storage and peak storage; its fields are independently sampled.

`governance::Encoded` and `governance::Decoded<T>` name the owned results without requiring
consumers to select permit or allocator types. Existing input allocations and application work
performed on returned values remain outside codec accounting.

## Advanced codec integration

`examples/bounded_record.rs` contains runnable before/after publication adapters.
`tests/bounded_examples.rs` executes their literal wire, resource-refusal, transport-failure and
reservation-cleanup assertions in the workspace suite. The module documentation also runs
before/after dynamic-map and borrowed-decoder examples as doctests.

```sh
cargo run --features derive --example bounded_record
```

## Ownership and errors

`bounded::encode(&value, &mut allocator)` returns `Encoded<A::Permit>`. Its bytes are borrowed with
`AsRef<[u8]>`; the output allocation is freed before its permit. The output is the preparation's own
plan arena, published in place: its permit holds at least the encoding's bytes and at most what
`bounded::encode_bound` retains for the value's shape (its extent and a widest head per map). A
caller needing storage of exactly the encoding's length prepares with `bounded::prepare` and writes
with `Prepared::encode_owned(&mut policy)`, under a policy that may differ from the preparation's:
the output's release is admitted first, its storage is then requested from that policy at exactly
the encoding's length, its permit minted by the call and published with the bytes, and then the
write is admitted. A caller cannot supply a permit of another size. `encoding::owned_emit_bound`
bounds it, the output's release, storage and retained bytes included. Retain the owner while
hashing, signing, transmitting or persisting its bytes. Encoding failure discards the partial
buffer. Transmission is a separate operation: a writer can fail after transmitting a prefix and may
need application framing or a storage transaction.

`BoundedError::Refused` preserves the allocator's refusal type; heap failure, arithmetic overflow,
duplicate canonical keys, profile errors and invariant failures are distinct. `decode::DecodeError`
separates resource failures from malformed bytes and nesting refusal. Both error families implement
`Display` and `Error` when the refusal implements `Debug + Display`.

Each `Limits` instance is driven by one worker at a time. `Limits::share()` creates an independent
policy over the same atomic live-storage pool, and reservations may be released on another thread.
Sharing preserves the storage ceiling, but creates unlimited work and requested-byte allowances and
does not inherit the original deadline. `Limits` is the measurement instrument; a service governs
with `governance`.

## Governing a group of operations

`governance::Governor::new(ceilings)` is a group under aggregate `Ceilings`: the lifetime work of
every operation together, their cumulative requested bytes, and their live storage.
`Governor::operation(ceilings)` makes one operation's `OperationBudget`, under ceilings of its own
(its live ceiling at most the group's), a quantum per unit (`TURN`) and turns its scheduler grants
(`turn`, `turn_with`, `exhaust`). An operation run in one call that no scheduler steps
(`decode::decode_typed`, `encode`) runs `unscheduled`, bounded by the ceilings alone.

Every admission is decided by one accounting core: the operation's ceilings, quantum and turn first,
then the group's ceilings, and only then is anything committed, so a refusal at either level commits
nothing at either. A refusal names what it exhausted, and `LimitRefusal::recovery` says what the
caller does next: `NextTurn` for a spent turn or a `Contended` group admission (another operation of
the group was admitting at that instant; nothing was admitted), `CapacityRelease` for live storage
held elsewhere, `Stop` for an exhausted lifetime allowance or an impossible unit or request. Group
admission through an explicitly stepped `OperationBudget` never blocks. The synchronous
`Serialization` driver handles contention internally at the same admission boundary.

Cleanup is never refused for either level's lifetime ceilings: it returns what an operation holds.
Each cleanup unit is still at most one quantum and spends the operation's turn. It is accounted
apart (`OperationBudget::cleanup_used`, `Governor::cleanup_used`); `used` at either level is both,
and `remaining` the foreground's allowance alone. A governed permit releases its bytes from both its
operation's and its group's live totals when it drops, on any thread. Existing input allocations and
a policy's own counters are outside an operation's storage accounting.

An operation's foreground admissions are held to its standing before anything else.
`OperationBudget::cancellation()` and `Governor::cancellation()` return a `Cancellation` that
cancels one operation or every operation of the group, from any thread; it is sticky, and every
later foreground admission is refused `LimitRefusal::Cancelled`. Under `std`,
`OperationBudget::deadline(Some(instant))` refuses every foreground admission
`LimitRefusal::Deadline` from that instant of the monotonic clock on. A cancellation is named before
the deadline; both stop the operation, and neither refuses its cleanup. `Limits::expire_at_call` is
the test instrument's simulated expiry at a call index, not a clock.

## Interpreting codec performance evidence

Admission bounds and the test suite's cost records count logical work and requested storage. They do
not establish a nanosecond cost, a throughput ceiling, or a foreground-latency bound. Passing the
concurrent lifecycle tests establishes the exercised ownership and accounting contracts, not
measured multicore scaling.

For codec measurements, record actual input/output bytes, values per operation, calls to the
continuation's `step`, admission attempts, successful admissions, refusals, and admission-free
release steps separately. `AdmissionTrace` records admission callbacks, not scheduler turns, and
retains only a recent window. Neither its retained entries nor its total callback count is a
complete count of continuation steps.

Elapsed operation time divided by step count is average elapsed cost per step, including useful
codec work and stalls. It is not dispatch overhead. Isolating dispatch requires paired kernels
performing equivalent useful work with different dispatch-boundary counts, while preserving
canonicality and refusal semantics. For UTF-8 comparisons, include a validation-only baseline and
report bytes actually validated, time and instructions per byte, and branch misses; do not infer an
algorithmic speedup from modeled dispatch costs.

Measure preparation, emission, parsing, construction and reclamation CPU service demand separately
from wall time. Measure independent-operation scaling at fixed payload distributions and stated
worker counts. Measure large-document parallelism separately at a fixed total CPU allocation. Under
retirement pressure, record pending bytes, oldest pending age, cleanup service rate, resource
refusals and active-operation tail latency.

Attach the dCBOR capability being qualified to each result, together with exact dCBOR,
compiler/standard-library fork, dependency and allocator identities, hardware and workload
configuration. Distinguish measurements, derivations and unmeasured hypotheses. Superseded results
must retain explicit links to their corrections. The fork's performance evidence must be
reproducible using its own public interfaces and standalone codec workloads.

## Schema composition and application validation

Application schemas compose library carriers and derive `CBORBoundedEncodable` and
`CBORBoundedDecodable`. The generated implementations delegate construction, admission and cleanup
to the library engines. Application code selects policy and retains the returned `Decoded<T>`;
domain validation borrows `Decoded::value()`. A validated wrapper keeps that complete owner,
including when shared through `Arc`. The application's validation and the `Arc` control block are
outside codec accounting.

```rust
use dcbor::{CBORBoundedDecodable, CBORBoundedEncodable, InlineText};
use dcbor::bounded::governance::Decoded;

#[derive(CBORBoundedDecodable, CBORBoundedEncodable)]
#[cbor(closed)]
pub struct Record {
    #[cbor(n = 0)]
    version: u64,
    #[cbor(n = 1)]
    name: InlineText<24>,
    #[cbor(n = 2)]
    note: Option<InlineText<24>>,
}

pub struct ValidatedRecord {
    decoded: Decoded<Record>,
}

impl ValidatedRecord {
    pub fn new(decoded: Decoded<Record>) -> Result<Self, &'static str> {
        let record = decoded.value();
        if record.version != 1 {
            return Err("unsupported version");
        }
        if record.name.is_empty() {
            return Err("empty name");
        }
        Ok(Self { decoded })
    }

    pub fn value(&self) -> &Record {
        self.decoded.value()
    }
}
```

Rejection drops the decoded owner and releases its governed storage. Successful validation retains
that owner; it neither extracts nor replaces its value. Share the wrapper with
`Arc<ValidatedRecord>` when needed. Validation runs after decoding, outside codec work accounting;
no application callback runs inside construction. Application schemas supply no codec cost
predictions, allocation permits or cleanup implementations.

The macro-support interface is public because derive expansions run in another crate. Its unsafe
operations retain their documented safety obligations; documentation hiding is not an access
restriction. Supported carrier composition and derives are the application interface.

## Wire semantics

- Standalone `Option<T>` is nullable: `None` is null, `Some(v)` is `v`. Consequently `None` and
  `Some(null)` have the same bytes. Derived optional map fields still omit `None`.
- Dynamic Rust maps sort canonical encoded keys and refuse collisions, including NFC-equivalent
  source keys. They retain a complete encoding in preparation.
- `Tagged { tag, value }` explicitly tags a bounded representation. There is no blanket conversion
  through the allocating `CBORTaggedEncodable` method.
- Dates and feature-gated bignums preserve this crate's symbolic wire semantics.
- Symbolic CBOR is accepted up to `bounded::SYMBOLIC_DEPTH` (128) frames per nesting path, the root
  and each element, key, value and tagged item one frame deeper; the symbolic decoder refuses deeper
  input (`Error::DepthLimit`). Out-of-profile negative arguments are refused. Construction and
  destruction of that existing symbolic input are caller operations.
- The bounded decoder produces a flat borrowed document and validates canonical dCBOR structure.
  Semantic interpretation of arbitrary tags is application work.
- `decode::decode_bound::<A, R>` and `decode_bound_with::<A, R>` expose the shared parser's work and
  storage bounds for advanced integration. `A` selects the actual permit and credit-origin layout;
  synchronous, stepped and owned parsing use the same parser and cost model. Ordinary governed
  serialization calculates and enforces these internally. A schema whose texts are always ASCII
  decodes under `Options::quick_only`, which refuses text the NFC quick check does not prove
  (`DecodeError::UnprovenText`) instead of normalizing it. The bound includes parser initialization,
  growth, publication and cleanup, including conservative spare capacity.

Numeric corrections can change historical hashes/signatures. Applications must test their actual
persisted fixtures; these examples do not establish compatibility with an external consumer's
existing records.

## Typed domains above dCBOR conformance

dCBOR itself requires only that text be in NFC (draft section 2.5); a decoder accepts every NFC
text, whatever version of Unicode assigned its code points. The types below layer stricter rules on
top. They never sit inside the decoder: a value the decoder accepts and a typed domain refuses is
still valid dCBOR.

### Stabilized text

`StabilizedText` is NFC text that holds only code points assigned in the Unicode version this crate
pins (`dcbor::UNICODE_VERSION`, the pinned `unicode-normalization`'s). A code point unassigned today
may be assigned by a later version with a decomposition or a combining class, and NFC text holding
it could then stop being normal; text holding none keeps the same normal form under every later
version (UAX #15, section 12, the normalization process for stabilized strings). `is_assigned`
answers for one code point.

- Construction (`StabilizedText::new`, `TryFrom<String>`, `TryFrom<CBOR>`) refuses text not in NFC
  (`Error::NonCanonicalString`), then its first unassigned code point
  (`Error::UnassignedCodePoint`).
- Bounded decoding (`InPlace`) checks the decoded text, which the decoder has already proved NFC, in
  windows of at most a quantum ending on a scalar, each admitted before it is inspected (one value
  and the window's bytes), before the binding allocates anything of its own (the document is already
  parsed and held by the caller). A refusal is `DecodeError::Invalid(Error::UnassignedCodePoint)`,
  of class `Invalid`. The text is then built and reclaimed exactly as a `String` is. Its `COST` is a
  `String`'s plus that check: one more value per window and every byte inspected once more.
- Bounded encoding writes its text, as a `String` does.
- `Option<StabilizedText>` decodes in bounded mode: the text is built in governed scratch and moved
  into `Some` once complete, as every native option's payload is.

The assigned set is generated at build time (`build.rs`) from the package's one copy of that
version's `DerivedAge.txt` (`data/unicode`), and the build fails unless its version equals the
pinned normalization's. The version is part of every evidence gate's identity. Moving the pin means
moving `data/unicode/<version>/DerivedAge.txt` and `tests/data/NormalizationTest.txt` with it;
anything else fails to build or fails the conformance suite.

### ASCII text

`AsciiText` is text holding only ASCII code points, U+0000 to U+007F: identifiers, names and tokens
read by machines. Every ASCII text is in NFC, and the NFC quick check proves it (every ASCII code
point is `NFC_Quick_Check=Yes` with combining class 0) under every Unicode version, so an ASCII
text's canonical form never depends on Unicode data.

- Construction (`AsciiText::new`, `TryFrom<String>`, `TryFrom<CBOR>`) refuses the first code point
  at or past U+0080 (`Error::NonAsciiText`). `AsciiText::empty` is the empty text.
- Bounded decoding declares the wire profile `Options::quick_only(0)` (`TextPolicy::QuickOnly`): a
  text the quick check cannot prove is refused as `DecodeError::UnprovenText` before any
  normalization runs, so decoding a type made of ASCII text never pays for normalization. A derived
  record or sequence of ASCII fields composes the profile (`Options::either`, `Options::nested`);
  one `String` field restores strict validation. A quick-proven text that is not ASCII reaches the
  binding, which refuses it as `DecodeError::Invalid(Error::NonAsciiText)`. The check is
  `StabilizedText`'s engine (`in_place/checked.rs`) under the ASCII rule: the same windows,
  admissions and `COST`.
- `Option<AsciiText>` decodes in bounded mode, its text moved into `Some` once complete.
- Its CDDL is `tstr .regexp "[\u0000-\u007F]*"`, checked against both decoders by the independent
  validator (`tests/cddl`).

### Inline text

`InlineText<N>` stores UTF-8 text inline with a capacity of `N` bytes, not characters.
`try_from_str` rejects excess capacity with `TextCapacityError`; it does not impose ASCII or
normalize application text. Encoding delegates to the existing text normalization engine. Governed
decoding validates canonical wire text, copies and pads storage in admitted windows, and publishes
its length only after initialization completes. No partial text is exposed.

Derived schemas can use it directly, including optional fields. Native `Option<T>` constructs its
child in governed scratch and admits the complete `Some(child)` publication before moving it. The
complete native option must fit one publication quantum; `StableOption` supports larger payloads
without moving them. A refused publication retains completed child custody for retry or cleanup. Its
CDDL is `tstr .size (0..N)`.

### Fixed-length byte string

`FixedBytes<N>` is a byte string of exactly `N` bytes: a digest, a key, an identifier whose length
its type fixes. It is a CBOR byte string (major type 2), unlike `[u8; N]`, which is an array of `N`
integers. Its bytes are held inline, so it owns no allocation.

- Construction (`FixedBytes::new`, `from_slice`, `TryFrom<&[u8]>`, `TryFrom<CBOR>`) refuses a byte
  string of another length as `Error::WrongLength { expected, actual }`, and any other value as
  `Error::WrongType`.
- Bounded decoding (`InPlace`) refuses a node of another length or kind in one admitted unit, before
  anything is written, then copies the document's bytes into the value's own place in units of at
  most a quantum, each admitted before it is copied. Nothing is allocated, and cleanup is one unit
  whatever was copied. Its `COST` is one value per quantum and every byte once, plus the last copy
  and the cleanup unit; its wire profile is a scalar's (no nesting, no text).
- Bounded encoding writes the byte string's head and its bytes.
- Its CDDL is `bstr .size N` (RFC 8610, section 3.8.1).

### Minimal big integer

`MinimalBigInt` is an integer of any size with exactly one encoding, in every build: a plain integer
(major type 0 or 1) inside dCBOR's integer range, `[-2^63, 2^64 - 1]`, and a bignum (tag 2 or 3)
outside it, whose byte string has no leading zero byte. Decoding then encoding is byte-identical, so
one value has one identity.

dCBOR places no rule on tags 2 and 3 beyond those on every byte string (draft 18, section 8.5,
"Limiting Principles"): the decoder keeps `c2 41 01` and `c2 42 00 01` as two distinct tagged byte
strings, and `BigInt`'s conversion keeps its own wire behaviour. `MinimalBigInt` refuses, as
`Error::NonCanonicalNumeric`, a bignum whose byte string is empty or has a leading zero byte, and
then one whose value a plain integer carries (`c2 40`, `c2 41 01`, `c3 41 00`); anything but an
integer or a bignum is `Error::WrongType`.

Its identity is its bytes, so it holds them: whether it is negative, and the argument `n` of its
encoding, big-endian, with no leading zero byte (the value is `n`, or `-1 - n` when negative, as
major type 1 and tag 3 both mean). `from_parts` builds one, `as_parts` reads one; `u64` and `i64`
convert in.

- Bounded encoding writes the plain integer's head inside the range, and outside it the tag's head
  and the magnitude as a byte string.
- Bounded decoding (`InPlace`) reads the node, and a tag's byte string, checking the length and
  first byte in the one unit that writes the sign; then builds the magnitude exactly as a byte
  string is built, from the document's bytes or the plain integer's argument. A refusal is
  `DecodeError::Invalid`, made before the binding allocates its own magnitude or metadata; the
  document it reads, already parsed and held by the caller, is accounted by the parse, not by this
  guarantee. Its `COST` is a byte string's and one write of a `bool`.
- With `num-bigint`, `BigInt` converts to and from it, and `BigUint` into it, at the symbolic edge,
  outside any policy: the magnitude's bytes are the vector num-bigint's `to_bytes_be` allocates,
  moved in without a second copy.

## Hidden callback work and process limits

An in-process Rust trait cannot intercept work that its implementation does not report or announce.
Neither the admitted work nor requested allocator capacity is a hard CPU-time/RSS guarantee.

For native callbacks that are outside the cooperative trust boundary, run the operation in a worker
process. `examples/run-bounded-worker.sh` supplies a Linux user-systemd launcher with a 96 MiB
cgroup memory limit, disabled swap, a two-second per-process CPU limit, and a five-second service
runtime limit. The controls continue to apply when code ignores its budget. Failure to start the
service is an error; the script does not retry without isolation.

```sh
cargo build --example bounded_worker
sh examples/run-bounded-worker.sh "$PWD/target/debug/examples/bounded_worker" < record.cbor > validated.cbor
```

The example worker accepts at most 1 MiB, validates under finite work/storage limits and a nesting
limit, then publishes the original canonical bytes. Its standard-I/O runtime is covered by the
process boundary, not by the library's allocation permits. Check the exit status before publishing
the output file.

This launcher requires working user-systemd and delegated cgroup-v2 memory controls. `MemoryMax` is
cgroup memory accounting, **not a precise process RSS ceiling**; CPU-limit granularity and service
termination scheduling also apply. It is resource containment, not a security sandbox. Enforcement
on a deployment requires actual runaway CPU/memory and timeout probes there. No such successful
deployment run is recorded by merely adding this launcher.
