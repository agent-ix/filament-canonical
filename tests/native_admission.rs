// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX
//! FR-001-AC-1/2/3/4/5: caller admission is shared by the existing reader,
//! document traversal and writer owners, with no work or initialization after
//! a denied request.

use quire_canonical::{
    Document, Encode, Error, InitializedKind, LimitKind, Limits, ReadError, Reservation,
    ReservationDenied, ReservationRequest, WorkKind, Writer, read, read_with_reservation, to_vec,
};

#[derive(Default)]
struct Ledger {
    events: Vec<ReservationRequest>,
    deny_at: Option<usize>,
}

impl Ledger {
    fn denying(index: usize) -> Self {
        Self {
            events: Vec::new(),
            deny_at: Some(index),
        }
    }

    fn admitted() -> Self {
        Self::default()
    }
}

impl Reservation for Ledger {
    fn reserve(&mut self, _: usize) -> Result<(), ReservationDenied> {
        Ok(())
    }

    fn request(&mut self, request: ReservationRequest) -> Result<(), ReservationDenied> {
        let index = self.events.len();
        self.events.push(request);
        if self.deny_at == Some(index) {
            Err(ReservationDenied)
        } else {
            Ok(())
        }
    }
}

const MAX_INPUT: u64 = u64::MAX;
const LIMITS: Limits = Limits::new(1 << 20);
const INPUT: &[u8] = br#"{"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaab":0,"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa":1,"z":2}"#;

#[test]
/// FR-001-AC-1/2: all-permit reader results match and every denial stops at its event.
fn reader_admission_preserves_results_and_stops_at_each_denial() {
    let expected = read(INPUT, MAX_INPUT).expect("legacy read");
    let mut allowed = Ledger::admitted();
    let actual = read_with_reservation(INPUT, MAX_INPUT, &mut allowed).expect("admitted read");
    assert_eq!(actual, expected);
    assert!(allowed.events.iter().any(|event| matches!(
        event,
        ReservationRequest::Work {
            kind: WorkKind::ReaderNameCompare,
            units: 1
        }
    )));

    let events = allowed.events;
    for (denied_at, request) in events.iter().copied().enumerate() {
        let mut ledger = Ledger::denying(denied_at);
        let outcome = read_with_reservation(INPUT, MAX_INPUT, &mut ledger);
        match request {
            ReservationRequest::Capacity { bytes } => assert!(matches!(
                outcome,
                Err(ReadError::ReservationDenied { requested }) if requested == bytes
            )),
            _ => assert!(matches!(
                outcome,
                Err(ReadError::AdmissionDenied { request: found }) if found == request
            )),
        }
        assert_eq!(ledger.events, events[..=denied_at], "event {denied_at}");
    }
}

#[test]
/// FR-001-AC-3: initialized lengths are independent of physical list capacity.
fn reader_reports_actual_initialized_lengths_separately_from_capacity() {
    let input = br#"{"k":[1,"v"],"z":null}"#;
    let mut ledger = Ledger::admitted();
    let document = read_with_reservation(input, MAX_INPUT, &mut ledger).expect("read");
    let initialized = |kind| {
        ledger
            .events
            .iter()
            .filter_map(|event| match event {
                ReservationRequest::Initialized { kind: found, bytes } if *found == kind => {
                    Some(*bytes)
                }
                _ => None,
            })
            .sum::<usize>()
    };

    // Independently derived from two names, one string, one number and five
    // nodes: ranges are 8 bytes and tags 1 byte at this input width; the
    // array has two item ids and the object has two 12-byte members.
    assert_eq!(initialized(InitializedKind::ReaderText), 4);
    assert_eq!(initialized(InitializedKind::ArenaEntry), 5 * (8 + 1));
    assert_eq!(initialized(InitializedKind::IndexEntry), 2 * 4 + 2 * 12);
    assert!(document.retained_bytes() >= 4 + 5 * (8 + 1) + 2 * 4 + 2 * 12);
    let mut fragmented = Ledger::admitted();
    read_with_reservation(br#""a\nb""#, MAX_INPUT, &mut fragmented).expect("escaped string");
    let text_events: Vec<_> = fragmented
        .events
        .iter()
        .enumerate()
        .filter_map(|(index, event)| {
            matches!(
                event,
                ReservationRequest::Initialized {
                    kind: InitializedKind::ReaderText,
                    ..
                }
            )
            .then_some(index)
        })
        .collect();
    assert!(text_events.windows(2).any(|pair| {
        !fragmented.events[pair[0] + 1..pair[1]]
            .iter()
            .any(|event| matches!(event, ReservationRequest::Capacity { .. }))
    }));
    assert!(
        ledger
            .events
            .iter()
            .any(|event| matches!(event, ReservationRequest::Capacity { .. }))
    );
}

fn encode_document(
    document: &Document,
    ledger: &mut Ledger,
    sink: &mut Vec<u8>,
) -> Result<u64, Error> {
    let mut writer = Writer::with_reservation(sink, LIMITS, ledger);
    document.encode_into(&mut writer)?;
    writer.finish()
}

#[test]
/// FR-001-AC-1/4: Document uses the same ledger, existing Writer and caller sink.
fn document_uses_the_original_writer_sink_and_one_admission_ledger() {
    let mut ledger = Ledger::admitted();
    let document = read_with_reservation(br#""x""#, MAX_INPUT, &mut ledger).expect("read");
    let mut sink = Vec::new();
    let output_length = encode_document(&document, &mut ledger, &mut sink).expect("encode");
    let expected = to_vec(&document, LIMITS).expect("legacy bytes");
    assert_eq!(sink, expected);
    assert_eq!(output_length, expected.len() as u64);
    assert!(ledger.events.iter().any(|event| matches!(
        event,
        ReservationRequest::Work {
            kind: WorkKind::DocumentVisit,
            ..
        }
    )));
    let output_initialized = ledger
        .events
        .iter()
        .filter_map(|event| match event {
            ReservationRequest::Initialized {
                kind: InitializedKind::WriterBuffer,
                bytes,
            } => Some(*bytes),
            _ => None,
        })
        .sum::<usize>();
    assert_eq!(output_initialized, expected.len());
    let task_bytes = ledger
        .events
        .iter()
        .filter_map(|event| match event {
            ReservationRequest::Initialized {
                kind: InitializedKind::EncodeTask,
                bytes,
            } => Some(*bytes),
            _ => None,
        })
        .sum::<usize>();
    assert_eq!(task_bytes, 3 * core::mem::size_of::<usize>());
}

#[test]
/// FR-001-AC-2/4/5: writer denial preserves the request prefix and publishes nothing.
fn document_writer_denial_keeps_the_event_prefix_and_publishes_no_bytes() {
    let document = read(
        r#"{"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaab":1,"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa":2,"a\u0001":3,"😀":4,"":5}"#
            .as_bytes(),
        MAX_INPUT,
    )
    .expect("read");
    let mut allowed = Ledger::admitted();
    let mut expected_sink = Vec::new();
    encode_document(&document, &mut allowed, &mut expected_sink).expect("admitted");
    let events = allowed.events;
    assert!(events.iter().any(|event| matches!(
        event,
        ReservationRequest::Work {
            kind: WorkKind::DocumentVisit,
            ..
        }
    )));
    assert!(events.iter().any(|event| matches!(
        event,
        ReservationRequest::Initialized {
            kind: InitializedKind::EncodeTask,
            ..
        }
    )));
    assert!(events.iter().any(|event| matches!(
        event,
        ReservationRequest::Work {
            kind: WorkKind::WriterSort,
            ..
        }
    )));
    assert!(events.iter().any(|event| matches!(
        event,
        ReservationRequest::Work {
            kind: WorkKind::WriterNameCompare,
            units: 1
        }
    )));
    assert!(events.iter().any(|event| matches!(
        event,
        ReservationRequest::Work {
            kind: WorkKind::WriterNameDecode,
            units: 1
        }
    )));

    for (denied_at, request) in events.iter().copied().enumerate() {
        let mut ledger = Ledger::denying(denied_at);
        let mut sink = Vec::new();
        let outcome = encode_document(&document, &mut ledger, &mut sink);
        match request {
            ReservationRequest::Capacity { bytes } => assert!(matches!(
                outcome,
                Err(Error::ReservationDenied { requested }) if requested == bytes
            )),
            _ => assert!(matches!(
                outcome,
                Err(Error::AdmissionDenied { request: found }) if found == request
            )),
        }
        assert_eq!(ledger.events, events[..=denied_at], "event {denied_at}");
        assert!(
            sink.is_empty(),
            "event {denied_at} published partial output"
        );
    }
}

#[test]
/// FR-001-AC-2/5: the in-order writer admits decoded-name comparison bytes.
fn in_order_name_comparison_can_be_refused_before_the_next_byte_pair() {
    let write = |ledger: &mut Ledger, sink: &mut Vec<u8>| {
        let mut writer = Writer::in_order_with_reservation(sink, LIMITS, ledger);
        writer.begin_object()?;
        writer.name("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")?;
        writer.integer(1)?;
        writer.name("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaab")?;
        writer.integer(2)?;
        writer.end_object()?;
        writer.finish()
    };
    let mut allowed = Ledger::admitted();
    let mut expected = Vec::new();
    write(&mut allowed, &mut expected).expect("admitted");
    assert_eq!(expected, br#"{"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa":1,"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaab":2}"#);
    let comparisons: Vec<_> = allowed
        .events
        .iter()
        .enumerate()
        .filter(|(_, event)| {
            matches!(
                event,
                ReservationRequest::Work {
                    kind: WorkKind::WriterNameCompare,
                    units: 1
                }
            )
        })
        .map(|(index, request)| (index, *request))
        .collect();
    assert!(!comparisons.is_empty(), "comparison work event");
    for (denied_at, request) in comparisons {
        let mut ledger = Ledger::denying(denied_at);
        let mut sink = Vec::new();
        let outcome = write(&mut ledger, &mut sink);
        assert!(matches!(
            outcome,
            Err(Error::AdmissionDenied { request: found }) if found == request
        ));
        assert_eq!(ledger.events, allowed.events[..=denied_at]);
    }
}

#[test]
/// FR-001-AC-1/5: the input-byte limit still precedes input scanning.
fn input_limit_precedes_utf8_admission() {
    let mut ledger = Ledger::admitted();
    let result = read_with_reservation(b"\xff\xff", 1, &mut ledger);
    assert!(matches!(
        result,
        Err(ReadError::Limit(limit)) if limit.kind == LimitKind::InputBytes
    ));
    assert!(ledger.events.is_empty());
}

#[test]
/// FR-001-AC-2: UTF-8 continuation admission stops before an invalid byte's successor.
fn utf8_scan_denial_and_invalid_continuation_keep_the_exact_prefix() {
    let input = b"\"\xe2(\xa1\"";
    let mut allowed = Ledger::admitted();
    let result = read_with_reservation(input, MAX_INPUT, &mut allowed);
    assert!(matches!(
        result,
        Err(ReadError::Malformed {
            offset: 1,
            kind: quire_canonical::Malformed::InvalidUtf8
        })
    ));
    let expected = [0, 1, 2].map(|_| ReservationRequest::Work {
        kind: WorkKind::InputScan,
        units: 1,
    });
    assert_eq!(allowed.events, expected);

    for denied_at in 0..expected.len() {
        let mut ledger = Ledger::denying(denied_at);
        let result = read_with_reservation(input, MAX_INPUT, &mut ledger);
        assert!(matches!(
            result,
            Err(ReadError::AdmissionDenied {
                request: ReservationRequest::Work {
                    kind: WorkKind::InputScan,
                    units: 1
                }
            })
        ));
        assert_eq!(ledger.events, expected[..=denied_at]);
    }
}

#[test]
/// FR-001-AC-2: a surrogate-pair lookahead admits each prefix byte before checking it.
fn surrogate_lookahead_denials_keep_the_exact_prefix() {
    let input = br#""\ud800\x""#;
    let mut allowed = Ledger::admitted();
    let result = read_with_reservation(input, MAX_INPUT, &mut allowed);
    assert!(matches!(
        result,
        Err(ReadError::Malformed {
            offset: 1,
            kind: quire_canonical::Malformed::LoneSurrogate
        })
    ));
    let lookahead = &allowed.events[allowed.events.len() - 2..];
    assert_eq!(
        lookahead,
        [
            ReservationRequest::Work {
                kind: WorkKind::InputScan,
                units: 1,
            },
            ReservationRequest::Work {
                kind: WorkKind::InputScan,
                units: 1,
            },
        ]
    );

    for denied_at in allowed.events.len() - 2..allowed.events.len() {
        let mut ledger = Ledger::denying(denied_at);
        let result = read_with_reservation(input, MAX_INPUT, &mut ledger);
        assert!(matches!(
            result,
            Err(ReadError::AdmissionDenied {
                request: ReservationRequest::Work {
                    kind: WorkKind::InputScan,
                    units: 1
                }
            })
        ));
        assert_eq!(ledger.events, allowed.events[..=denied_at]);
    }
}
