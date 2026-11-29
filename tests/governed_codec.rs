//! Ordinary serialization selects policy and retains owned results.
#![cfg(feature = "std")]

use dcbor::bounded::governance::Governor;
use dcbor::bounded::{BoundedError, Ceilings, LimitRefusal};

#[cfg(feature = "derive")]
#[test]
fn unit_schemas_delegate_null_validation_and_cleanup() {
    #[derive(Debug, PartialEq, dcbor::CBORBoundedDecodable)]
    #[repr(align(64))]
    struct Aligned;

    #[derive(Debug, PartialEq, dcbor::CBORBoundedDecodable)]
    #[cbor(tag = 42)]
    struct TaggedUnit;

    let governor = Governor::new(Ceilings::UNLIMITED);
    let mut serialization = governor.serialization(Ceilings::UNLIMITED);
    let native = serialization.decode::<()>(b"\xf6").unwrap();
    let aligned = serialization.decode::<Aligned>(b"\xf6").unwrap();
    let tagged = serialization.decode::<TaggedUnit>(b"\xd8\x2a\xf6").unwrap();
    assert_eq!(native.value(), &());
    assert_eq!(aligned.value(), &Aligned);
    assert_eq!(tagged.value(), &TaggedUnit);
    drop((native, aligned, tagged));
    assert_eq!(serialization.usage().live, 0);

    for wire in [&b"\x00"[..], &b"\x80"[..], &b"\xf5"[..]] {
        assert!(serialization.decode::<()>(wire).is_err());
        assert!(serialization.decode::<Aligned>(wire).is_err());
        assert_eq!(serialization.usage().live, 0);
    }
    assert!(serialization.decode::<TaggedUnit>(b"\xd8\x2a\x00").is_err());
    assert!(serialization.decode::<TaggedUnit>(b"\xd8\x2b\xf6").is_err());
    assert_eq!(governor.live_bytes(), 0);
}

#[test]
fn results_outlive_the_call_and_release_on_another_thread() {
    let governor = Governor::new(Ceilings::UNLIMITED);
    let encoded = governor.encode("hello", Ceilings::UNLIMITED).unwrap();
    assert_eq!(encoded.as_ref(), b"\x65hello");
    let decoded = governor
        .decode::<String>(encoded.as_ref(), Ceilings::UNLIMITED)
        .unwrap();
    assert_eq!(decoded.value(), "hello");
    assert!(governor.live_bytes() > 0);
    std::thread::spawn(move || drop((encoded, decoded)))
        .join()
        .unwrap();
    assert_eq!(governor.live_bytes(), 0);
    assert!(governor.cleanup_used().values > 0);
}

#[test]
fn refusal_and_cancellation_leave_no_storage() {
    let governor = Governor::new(Ceilings::UNLIMITED);
    let tiny = Ceilings {
        live: 0,
        ..Ceilings::UNLIMITED
    };
    assert!(governor.encode("hello", tiny).is_err());
    assert_eq!(governor.live_bytes(), 0);
    governor.cancellation().cancel();
    assert!(matches!(
        governor.encode("hello", Ceilings::UNLIMITED),
        Err(BoundedError::Refused(LimitRefusal::Cancelled))
    ));
    assert!(
        governor
            .decode::<String>(b"\x65hello", Ceilings::UNLIMITED)
            .is_err()
    );
    assert_eq!(governor.live_bytes(), 0);
}

#[test]
fn concurrent_calls_share_one_storage_ceiling() {
    use std::sync::{Arc, Barrier};

    let governor = Governor::new(Ceilings {
        live: 4096,
        ..Ceilings::UNLIMITED
    });
    let start = Arc::new(Barrier::new(4));
    std::thread::scope(|threads| {
        let mut workers = Vec::new();
        for _ in 0..4 {
            let governor = governor.clone();
            let start = start.clone();
            workers.push(threads.spawn(move || {
                start.wait();
                for _ in 0..32 {
                    match governor.encode("hello", Ceilings::UNLIMITED) {
                        Ok(encoded) => assert_eq!(encoded.as_ref(), b"\x65hello"),
                        Err(BoundedError::Refused(LimitRefusal::Storage)) => {}
                        Err(error) => panic!("unexpected concurrent encoding failure: {error}"),
                    }
                    assert!(governor.live_bytes() <= 4096);
                }
            }));
        }
        for worker in workers {
            worker.join().unwrap();
        }
    });
    assert_eq!(governor.live_bytes(), 0);
    assert!(governor.peak_bytes() <= 4096);
    // Once contention ends, the same group remains usable.
    let encoded = governor.encode("hello", Ceilings::UNLIMITED).unwrap();
    assert_eq!(encoded.as_ref(), b"\x65hello");
    drop(encoded);
    assert_eq!(governor.live_bytes(), 0);
}

#[test]
fn concurrent_encoding_and_decoding_complete_without_consumer_retries() {
    use std::sync::{Arc, Barrier};

    let governor = Governor::new(Ceilings::UNLIMITED);
    let start = Arc::new(Barrier::new(4));
    std::thread::scope(|threads| {
        let mut workers = Vec::new();
        for _ in 0..4 {
            let governor = governor.clone();
            let start = start.clone();
            workers.push(threads.spawn(move || {
                let mut serialization = governor.serialization(Ceilings::UNLIMITED);
                start.wait();
                for _ in 0..32 {
                    let encoded = serialization.encode("hello").unwrap();
                    let decoded = serialization.decode::<String>(encoded.as_ref()).unwrap();
                    assert_eq!(encoded.as_ref(), b"\x65hello");
                    assert_eq!(decoded.value(), "hello");
                    drop((encoded, decoded));
                    assert_eq!(serialization.usage().live, 0);
                }
            }));
        }
        for worker in workers {
            worker.join().unwrap();
        }
    });
    assert_eq!(governor.live_bytes(), 0);

    let sequential = Governor::new(Ceilings::UNLIMITED);
    let mut serialization = sequential.serialization(Ceilings::UNLIMITED);
    for _ in 0..128 {
        let encoded = serialization.encode("hello").unwrap();
        let decoded = serialization.decode::<String>(encoded.as_ref()).unwrap();
        drop((encoded, decoded));
    }
    assert_eq!(
        governor.used(),
        sequential.used(),
        "contention replayed work"
    );
    assert_eq!(governor.cleanup_used(), sequential.cleanup_used());
    assert_eq!(
        governor.requested_bytes(),
        sequential.requested_bytes(),
        "contention repeated an allocation request"
    );
}

#[test]
fn malformed_input_releases_partial_construction() {
    let governor = Governor::new(Ceilings::UNLIMITED);
    for input in [&b"\x65hell"[..], &b"\x82\x65hello\x65hell"[..]] {
        assert!(
            governor
                .decode::<Vec<String>>(input, Ceilings::UNLIMITED)
                .is_err()
        );
        assert_eq!(governor.live_bytes(), 0);
    }
}

#[test]
fn releasing_results_does_not_replenish_scope_authorization() {
    let measuring = Governor::new(Ceilings::UNLIMITED);
    drop(measuring.encode("hello", Ceilings::UNLIMITED).unwrap());
    let requested = measuring.requested_bytes();
    assert!(requested > 0);

    let governor = Governor::new(Ceilings::UNLIMITED);
    let mut serialization = governor.serialization(Ceilings {
        requested,
        ..Ceilings::UNLIMITED
    });
    let output = serialization.encode("hello").unwrap();
    assert!(serialization.usage().live > 0);
    drop(output);
    assert_eq!(serialization.usage().live, 0);
    assert_eq!(serialization.usage().requested, requested);
    assert!(matches!(
        serialization.encode("hello"),
        Err(BoundedError::Refused(LimitRefusal::Requested))
    ));
    assert_eq!(serialization.usage().live, 0);
    assert_eq!(serialization.usage().requested, requested);
    drop(governor.encode("hello", Ceilings::UNLIMITED).unwrap());
    assert_eq!(governor.live_bytes(), 0);
}

#[test]
fn retained_values_survive_scope_cancellation_and_destruction() {
    let governor = Governor::new(Ceilings::UNLIMITED);
    let mut serialization = governor.serialization(Ceilings::UNLIMITED);
    let encoded = serialization.encode("hello").unwrap();
    let decoded = serialization.decode::<String>(encoded.as_ref()).unwrap();
    serialization.cancellation().cancel();
    assert!(serialization.encode("later").is_err());
    drop(serialization);
    assert_eq!(decoded.value(), "hello");
    assert_eq!(encoded.as_ref(), b"\x65hello");
    assert!(governor.live_bytes() > 0);
    std::thread::spawn(move || drop((encoded, decoded)))
        .join()
        .unwrap();
    assert_eq!(governor.live_bytes(), 0);
}

#[test]
fn scope_deadline_cannot_be_extended_and_does_not_gate_release() {
    use std::time::{Duration, Instant};

    let governor = Governor::new(Ceilings::UNLIMITED);
    let mut serialization = governor.serialization(Ceilings::UNLIMITED);
    let retained = serialization.decode::<String>(b"\x65hello").unwrap();
    serialization.deadline(Instant::now());
    serialization.deadline(Instant::now() + Duration::from_secs(3600));
    assert!(matches!(
        serialization.encode("hello"),
        Err(BoundedError::Refused(LimitRefusal::Deadline))
    ));
    drop(retained);
    assert_eq!(serialization.usage().live, 0);
    assert_eq!(governor.live_bytes(), 0);
}

#[cfg(feature = "derive")]
#[test]
fn derived_records_need_only_schema_and_policy() {
    use dcbor::{CBORBoundedDecodable, CBORBoundedEncodable};

    #[derive(Debug, PartialEq, CBORBoundedEncodable, CBORBoundedDecodable)]
    #[cbor(closed)]
    struct Record {
        #[cbor(n = 0)]
        sequence: u64,
        #[cbor(n = 1)]
        label: String,
    }

    let policy = Ceilings {
        work: dcbor::bounded::WriteWork::new(1_000_000, 1_000_000),
        requested: 1_000_000,
        live: 1_000_000,
    };
    let governor = Governor::new(policy);
    let mut serialization = governor.serialization(policy);
    let record = Record {
        sequence: 24,
        label: "hello".into(),
    };
    let encoded = serialization.encode(&record).unwrap();
    let wire = b"\xa2\x00\x18\x18\x01\x65hello";
    assert_eq!(encoded.as_ref(), wire);
    let decoded = serialization.decode::<Record>(wire).unwrap();
    assert_eq!(decoded.value(), &record);
    let reencoded = serialization.encode(decoded.value()).unwrap();
    assert_eq!(reencoded.as_ref(), wire);
    // Key 2 is not in the closed schema.
    let unknown = b"\xa3\x00\x18\x18\x01\x65hello\x02\x00";
    assert!(serialization.decode::<Record>(unknown).is_err());
    drop((encoded, decoded, reencoded));
    assert_eq!(serialization.usage().live, 0);
    assert_eq!(governor.live_bytes(), 0);
}

#[cfg(feature = "derive")]
#[test]
fn inline_optional_records_retain_custody_through_validation_and_sharing() {
    use dcbor::{CBORBoundedDecodable, CBORBoundedEncodable, InlineText};
    use std::sync::Arc;

    #[derive(Debug, PartialEq, CBORBoundedEncodable, CBORBoundedDecodable)]
    #[cbor(closed)]
    struct Record {
        #[cbor(n = 0)]
        label: InlineText<16>,
        #[cbor(n = 1)]
        values: Option<Vec<u64>>,
    }

    let governor = Governor::new(Ceilings::UNLIMITED);
    let mut serialization = governor.serialization(Ceilings::UNLIMITED);
    let expected = Record {
        label: InlineText::try_from_str("é").unwrap(),
        values: Some(vec![7, 8]),
    };
    let encoded = serialization.encode(&expected).unwrap();
    assert_eq!(encoded.as_ref(), b"\xa2\x00\x62\xc3\xa9\x01\x82\x07\x08");
    let decoded = serialization.decode::<Record>(encoded.as_ref()).unwrap();
    assert_eq!(decoded.value(), &expected);
    // Domain validation borrows the value; the complete governed owner is
    // shared. Arc's control block is ordinary application storage.
    assert!(!decoded.value().label.is_empty());
    let shared = Arc::new(decoded);
    let worker = Arc::clone(&shared);
    serialization.cancellation().cancel();
    drop((serialization, encoded));
    std::thread::spawn(move || {
        assert_eq!(worker.value().values.as_deref(), Some(&[7, 8][..]));
    })
    .join()
    .unwrap();
    assert!(governor.live_bytes() > 0);
    assert_eq!(shared.value(), &expected);
    drop(shared);
    assert_eq!(governor.live_bytes(), 0);
}

#[test]
fn inline_optional_rejection_and_release_preserve_lifetime_authorization() {
    use dcbor::InlineText;

    let measuring = Governor::new(Ceilings::UNLIMITED);
    drop(
        measuring
            .decode::<Option<InlineText<16>>>(b"\x62\xc3\xa9", Ceilings::UNLIMITED)
            .unwrap(),
    );
    let requested = measuring.requested_bytes();
    let governor = Governor::new(Ceilings::UNLIMITED);
    let mut serialization = governor.serialization(Ceilings {
        requested,
        ..Ceilings::UNLIMITED
    });
    let decoded = serialization
        .decode::<Option<InlineText<16>>>(b"\x62\xc3\xa9")
        .unwrap();
    assert_eq!(decoded.value().as_ref().unwrap().as_str(), "é");
    drop(decoded);
    assert_eq!(serialization.usage().live, 0);
    assert_eq!(serialization.usage().requested, requested);
    assert!(
        serialization
            .decode::<Option<InlineText<16>>>(b"\x62\xc3\xa9")
            .is_err()
    );
    assert_eq!(serialization.usage().requested, requested);
    assert_eq!(governor.live_bytes(), 0);

    for wire in [&b"\x64abcd"[..], &b"\x01"[..]] {
        assert!(
            governor
                .decode::<Option<InlineText<3>>>(wire, Ceilings::UNLIMITED)
                .is_err()
        );
        assert_eq!(governor.live_bytes(), 0);
    }
    let absent = governor
        .decode::<Option<InlineText<0>>>(b"\xf6", Ceilings::UNLIMITED)
        .unwrap();
    assert!(absent.value().is_none());
    drop(absent);
    assert_eq!(governor.live_bytes(), 0);
}
