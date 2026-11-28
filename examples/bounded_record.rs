//! Before/after adapter for a hypothetical record publisher. The writer belongs
//! to the application; the encoded bytes retain their permit during write_all.
use dcbor::bounded::governance::{Governor, Serialization};
use dcbor::bounded::{BoundedError, Ceilings, LimitRefusal, WriteWork};
use dcbor::{CBORBoundedEncodable, CBOREncodable};
use std::io::Write;

#[derive(CBOREncodable, CBORBoundedEncodable)]
struct Record {
    #[cbor(n = 0)]
    sequence: u64,
    #[cbor(n = 1)]
    name: String,
    #[cbor(n = 2)]
    note: Option<String>,
}

/// The symbolic encoding: unbounded, its refusal (a field that does not
/// encode) returned before the writer sees a byte.
fn before(record: &Record, writer: &mut impl Write) -> Result<(), PublishError> {
    let bytes = record.encode_cbor_data().map_err(PublishError::Symbolic)?;
    writer.write_all(&bytes).map_err(PublishError::Transport)
}

#[derive(Debug)]
enum PublishError {
    /// This record's fields always encode, so no path reads the error; it is
    /// reported through `Debug` should one be added that does not.
    Symbolic(#[expect(dead_code, reason = "reported through Debug only")] dcbor::Error),
    Encoding(BoundedError<LimitRefusal>),
    Transport(std::io::Error),
}

fn after(
    record: &Record,
    writer: &mut impl Write,
    serialization: &mut Serialization,
) -> Result<(), PublishError> {
    let bytes = serialization
        .encode(record)
        .map_err(PublishError::Encoding)?;
    // An encoding failure cannot expose partial CBOR to the writer. Transport
    // writes can still fail partially; framing/transactionality is its contract.
    writer
        .write_all(bytes.as_ref())
        .map_err(PublishError::Transport)
}

pub fn main() {
    let record = Record {
        sequence: 24,
        name: "e\u{301}".into(),
        note: None,
    };
    let mut old_wire = Vec::new();
    before(&record, &mut old_wire).unwrap();
    let mut new_wire = Vec::new();
    let policy = Ceilings {
        work: WriteWork::new(10_000, 100_000),
        requested: 640_000,
        live: 64_000,
    };
    let governor = Governor::new(policy);
    let mut serialization = governor.serialization(policy);
    after(&record, &mut new_wire, &mut serialization).unwrap();
    assert_eq!(old_wire, new_wire);
    assert_eq!(new_wire, [0xa2, 0, 0x18, 24, 1, 0x62, 0xc3, 0xa9]);
    assert_eq!(serialization.usage().live, 0);

    let mut untouched = Vec::new();
    let mut exhausted = governor.serialization(Ceilings {
        work: WriteWork::new(0, 0),
        requested: 0,
        live: 0,
    });
    assert!(matches!(
        after(&record, &mut untouched, &mut exhausted),
        Err(PublishError::Encoding(BoundedError::Refused(
            LimitRefusal::Work
        )))
    ));
    assert!(untouched.is_empty());

    struct Disconnected;
    impl Write for Disconnected {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::ErrorKind::BrokenPipe.into())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    match after(&record, &mut Disconnected, &mut serialization) {
        Err(PublishError::Transport(error)) => {
            assert_eq!(error.kind(), std::io::ErrorKind::BrokenPipe)
        }
        other => panic!("unexpected publication result: {other:?}"),
    }
    assert_eq!(serialization.usage().live, 0);
    assert_eq!(governor.live_bytes(), 0);
}
