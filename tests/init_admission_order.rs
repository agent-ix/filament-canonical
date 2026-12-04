// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX
//! FR-001-AC-6: every reached initialization owner admits its initialized
//! length before the physical capacity request that serves it.

use quire_canonical::{
    read, read_exact_with_reservation, read_with_reservation, to_vec, Document, Encode, Error,
    InitializedKind, Limits, ReadError, Reservation, ReservationDenied, ReservationRequest, Writer,
};

const MAX_INPUT: u64 = u64::MAX;
const LIMITS: Limits = Limits::new(1 << 20);

/// Records every request; denies the first `Initialized` event that would
/// push the initialized total past `allowance`, or the event at `deny_at`.
#[derive(Default)]
struct Ledger {
    events: Vec<ReservationRequest>,
    allowance: Option<usize>,
    deny_at: Option<usize>,
    spent: usize,
    refused: bool,
}

impl Ledger {
    fn denying(index: usize) -> Self {
        Self {
            deny_at: Some(index),
            ..Self::default()
        }
    }

    fn with_allowance(allowance: usize) -> Self {
        Self {
            allowance: Some(allowance),
            ..Self::default()
        }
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
            self.refused = true;
            return Err(ReservationDenied);
        }
        if let (ReservationRequest::Initialized { bytes, .. }, Some(allowance)) =
            (request, self.allowance)
        {
            if self.spent + bytes > allowance {
                self.refused = true;
                return Err(ReservationDenied);
            }
            self.spent += bytes;
        }
        Ok(())
    }
}

fn initialized_total(events: &[ReservationRequest]) -> usize {
    events
        .iter()
        .map(|event| match event {
            ReservationRequest::Initialized { bytes, .. } => *bytes,
            _ => 0,
        })
        .sum()
}

/// The event immediately before every capacity request, ignoring work, is an
/// initialization request: each growth is paid for by the initialization it
/// serves, admitted first.
fn assert_init_precedes_capacity(events: &[ReservationRequest]) {
    let mut previous: Option<&ReservationRequest> = None;
    for (index, event) in events.iter().enumerate() {
        match event {
            ReservationRequest::Capacity { .. } => assert!(
                matches!(previous, Some(ReservationRequest::Initialized { .. })),
                "capacity request {index} does not follow its initialization request: {events:?}"
            ),
            ReservationRequest::Work { .. } => continue,
            _ => {}
        }
        previous = Some(event);
    }
}

fn is_denial(error: &Error) -> bool {
    matches!(error, Error::AdmissionDenied { .. })
}

const READER_INPUTS: &[&[u8]] = &[
    br#"{"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaab":[1,"v\n",{"k":null}],"z":2,"a":{"b":[]}}"#,
    br#"[[[1,2],[3]],"s",{"x":{"y":{"z":true}}}]"#,
    // Error paths build a pointer and copy the lexeme.
    br#"{"a":[0,{"b":1e999}]}"#,
    br#"{"a":1,"b":{"c":2,"c":3}}"#,
];

const OBJECT_DOCUMENT: &str = r#"{"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaab":{"q":[1,2,{"r":3}]},"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa":2,"a\u0001":3,"😀":[],"":5}"#;

fn encode_document(
    document: &Document,
    ledger: &mut Ledger,
    sink: &mut Vec<u8>,
) -> Result<u64, Error> {
    let mut writer = Writer::with_reservation(sink, LIMITS, ledger);
    document.encode_into(&mut writer)?;
    writer.finish()
}

type Reader = fn(&[u8], u64, &mut Ledger) -> Result<Document, ReadError>;

fn growing(input: &[u8], max: u64, ledger: &mut Ledger) -> Result<Document, ReadError> {
    read_with_reservation(input, max, ledger)
}

fn exact(input: &[u8], max: u64, ledger: &mut Ledger) -> Result<Document, ReadError> {
    read_exact_with_reservation(input, max, ledger)
}

const READERS: [Reader; 2] = [growing, exact];

#[test]
/// FR-001-AC-6: reader initialization precedes the capacity request it needs,
/// for the growing and the exact reader.
fn reader_admits_initialization_before_physical_growth() {
    for reader in READERS {
        for input in READER_INPUTS {
            let mut ledger = Ledger::default();
            let _ = reader(input, MAX_INPUT, &mut ledger);
            assert_init_precedes_capacity(&ledger.events);
        }
    }
}

#[test]
/// FR-001-AC-6: with every event permitted, both readers match the legacy
/// reader: the document, or the malformed offset and kind, and the input limit.
fn permitted_readers_match_the_legacy_reader() {
    for reader in READERS {
        for input in READER_INPUTS {
            let mut ledger = Ledger::default();
            assert_eq!(
                reader(input, MAX_INPUT, &mut ledger),
                read(input, MAX_INPUT),
                "{}",
                String::from_utf8_lossy(input)
            );
        }
        let input = READER_INPUTS[0];
        let mut ledger = Ledger::default();
        let limited = reader(input, 4, &mut ledger);
        assert!(matches!(limited, Err(ReadError::Limit(_))), "{limited:?}");
        assert_eq!(limited, read(input, 4));
        assert!(ledger.events.is_empty(), "input limit precedes admission");
    }
}

#[test]
/// FR-001-AC-6: document traversal and writer state, buffers and names do too.
fn document_encoding_admits_initialization_before_physical_growth() {
    let document = read(OBJECT_DOCUMENT.as_bytes(), MAX_INPUT).expect("read");
    let mut ledger = Ledger::default();
    let mut sink = Vec::new();
    encode_document(&document, &mut ledger, &mut sink).expect("encode");
    assert_init_precedes_capacity(&ledger.events);
}

#[test]
/// FR-001-AC-6: an exhausted ledger refuses the first buffered write before any growth.
fn consumed_ledger_refuses_first_writer_initialization_without_growth() {
    for build in [
        |writer: &mut Writer<'_, Vec<u8>>| writer.begin_array(),
        |writer: &mut Writer<'_, Vec<u8>>| writer.begin_object(),
        |writer: &mut Writer<'_, Vec<u8>>| writer.string("x"),
    ] {
        let mut ledger = Ledger::with_allowance(0);
        let mut sink = Vec::new();
        let mut writer = Writer::with_reservation(&mut sink, LIMITS, &mut ledger);
        let outcome = build(&mut writer);
        assert!(is_denial(&outcome.expect_err("refused")));
        assert!(
            !ledger
                .events
                .iter()
                .any(|event| matches!(event, ReservationRequest::Capacity { .. })),
            "capacity requested before the refused initialization: {:?}",
            ledger.events
        );
        assert!(matches!(
            ledger.events.last(),
            Some(ReservationRequest::Initialized { .. })
        ));
        assert!(sink.is_empty());
    }
}

#[test]
/// FR-001-AC-6: zero, N-1, N and N+1 allowances stop at the exact first denial.
fn reader_allowance_boundaries_preserve_the_first_denial_and_prefix() {
    for reader in READERS {
        for input in READER_INPUTS {
            let mut full = Ledger::default();
            let baseline = reader(input, MAX_INPUT, &mut full);
            let total = initialized_total(&full.events);
            assert!(total > 0);
            for allowance in [0, total - 1, total, total + 1] {
                let mut ledger = Ledger::with_allowance(allowance);
                let outcome = reader(input, MAX_INPUT, &mut ledger);
                if allowance >= total {
                    assert!(!ledger.refused);
                    assert_eq!(ledger.events, full.events);
                    assert_eq!(outcome, baseline);
                } else {
                    assert!(ledger.refused);
                    let denied = ledger.events.len();
                    assert_eq!(ledger.events, full.events[..denied]);
                    let Some(request @ ReservationRequest::Initialized { .. }) =
                        ledger.events.last().copied()
                    else {
                        panic!("denial is not on an initialization: {:?}", ledger.events);
                    };
                    assert_eq!(
                        outcome,
                        Err(ReadError::AdmissionDenied { request }),
                        "allowance {allowance}"
                    );
                    assert_init_precedes_capacity(&ledger.events);
                }
            }
        }
    }
}

#[test]
/// FR-001-AC-6: a ledger that refuses its first initialization sees no capacity
/// request from either reader.
fn consumed_ledger_refuses_the_first_reader_initialization_without_growth() {
    for reader in READERS {
        let mut ledger = Ledger::with_allowance(0);
        let outcome = reader(READER_INPUTS[0], MAX_INPUT, &mut ledger);
        assert!(matches!(outcome, Err(ReadError::AdmissionDenied { .. })));
        assert!(
            !ledger
                .events
                .iter()
                .any(|event| matches!(event, ReservationRequest::Capacity { .. })),
            "{:?}",
            ledger.events
        );
    }
}

#[test]
/// FR-001-AC-6: document and writer allowances preserve prefix, sink and bytes.
fn writer_allowance_boundaries_preserve_the_first_denial_and_prefix() {
    let document = read(OBJECT_DOCUMENT.as_bytes(), MAX_INPUT).expect("read");
    let expected = to_vec(&document, LIMITS).expect("legacy bytes");
    let mut full = Ledger::default();
    let mut full_sink = Vec::new();
    encode_document(&document, &mut full, &mut full_sink).expect("encode");
    assert_eq!(full_sink, expected);
    let total = initialized_total(&full.events);
    // Sorting, moving and replacing initialized cells admits nothing further:
    // the total is the sum of the buffered bytes, rows and tasks only.
    assert!(total >= expected.len());
    for allowance in [0, total - 1, total, total + 1] {
        let mut ledger = Ledger::with_allowance(allowance);
        let mut sink = Vec::new();
        let outcome = encode_document(&document, &mut ledger, &mut sink);
        if allowance >= total {
            assert_eq!(outcome.expect("permitted"), expected.len() as u64);
            assert_eq!(sink, expected);
            assert_eq!(ledger.events, full.events);
        } else {
            assert!(is_denial(&outcome.expect_err("denied")));
            assert!(sink.is_empty());
            let denied = ledger.events.len();
            assert_eq!(ledger.events, full.events[..denied]);
            assert!(matches!(
                ledger.events.last(),
                Some(ReservationRequest::Initialized { .. })
            ));
            assert_init_precedes_capacity(&ledger.events);
        }
    }
}

#[test]
/// FR-001-AC-6: a multi-byte name or error path is admitted once, whole.
fn single_allocation_initializations_are_admitted_whole_before_growth() {
    let mut ledger = Ledger::default();
    let _ = read_with_reservation(br#"{"a":[0,{"b":1e999}]}"#, MAX_INPUT, &mut ledger);
    let path_events: Vec<_> = ledger
        .events
        .iter()
        .filter_map(|event| match event {
            ReservationRequest::Initialized {
                kind: InitializedKind::ReaderScratch,
                bytes,
            } => Some(*bytes),
            _ => None,
        })
        .collect();
    // The path "/a/1/b" is six bytes, admitted as one request.
    assert!(path_events.contains(&6), "{path_events:?}");
}

#[test]
/// FR-001-AC-6: a work refusal inside the pointer write keeps the whole pointer
/// length paid, and nothing after it is requested.
fn work_refusal_inside_the_pointer_write_keeps_the_paid_prefix() {
    let input = br#"{"a":[0,{"b":1e999}]}"#;
    let mut full = Ledger::default();
    let _ = read_with_reservation(input, MAX_INPUT, &mut full);
    let paid = full
        .events
        .iter()
        .position(|event| {
            matches!(
                event,
                ReservationRequest::Initialized {
                    kind: InitializedKind::ReaderScratch,
                    bytes: 6
                }
            )
        })
        .expect("pointer admitted");
    let refused = paid
        + 1
        + full.events[paid + 1..]
            .iter()
            .position(|event| matches!(event, ReservationRequest::Work { .. }))
            .expect("work after the pointer admission");
    let mut ledger = Ledger::denying(refused);
    let outcome = read_with_reservation(input, MAX_INPUT, &mut ledger);
    assert!(matches!(outcome, Err(ReadError::AdmissionDenied { .. })));
    assert_eq!(ledger.events, full.events[..=refused]);
}

#[cfg(feature = "serde_json")]
#[test]
/// FR-001-AC-6: the serde_json Value encoder admits each traversal task before
/// growing its stack, and its allowances stop at the exact first denial.
fn value_encoder_admits_initialization_before_physical_growth() {
    let value: serde_json::Value =
        serde_json::from_str(r#"{"a":[1,[2,{"b":[]}]],"c":{"d":null}}"#).expect("value");
    let expected = to_vec(&value, LIMITS).expect("legacy bytes");
    let run = |ledger: &mut Ledger, sink: &mut Vec<u8>| {
        let mut writer = Writer::with_reservation(sink, LIMITS, ledger);
        value.encode_into(&mut writer)?;
        writer.finish()
    };
    let mut full = Ledger::default();
    let mut full_sink = Vec::new();
    run(&mut full, &mut full_sink).expect("encode");
    assert_eq!(full_sink, expected);
    assert!(full.events.iter().any(|event| matches!(
        event,
        ReservationRequest::Initialized {
            kind: InitializedKind::EncodeTask,
            ..
        }
    )));
    assert_init_precedes_capacity(&full.events);
    let total = initialized_total(&full.events);
    for allowance in [0, total - 1, total, total + 1] {
        let mut ledger = Ledger::with_allowance(allowance);
        let mut sink = Vec::new();
        let outcome = run(&mut ledger, &mut sink);
        if allowance >= total {
            assert!(outcome.is_ok());
            assert_eq!(sink, expected);
            assert_eq!(ledger.events, full.events);
        } else {
            assert!(is_denial(&outcome.expect_err("denied")));
            assert!(sink.is_empty());
            assert_eq!(ledger.events, full.events[..ledger.events.len()]);
            assert_init_precedes_capacity(&ledger.events);
        }
    }
}
