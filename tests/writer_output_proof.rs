// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX
//! Native writer-output proof, ownership and caller admission.

use filament_canonical::{
    CanonicalOutput, Error, Reservation, ReservationDenied, ReservationRequest, Writer,
};

const TRANSITION: &[u8] =
    "{\"action\":\"move\\n\\\"east\\\"\",\"state\":[\"😀\",\"é\",3],\"target\":true}".as_bytes();

fn transition(writer: &mut Writer<'_, CanonicalOutput<'_>>) -> Result<(), Error> {
    writer.begin_object()?;
    writer.name("target")?;
    writer.bool(true)?;
    writer.name("state")?;
    writer.begin_array()?;
    writer.string("😀")?;
    writer.string("é")?;
    writer.integer(3)?;
    writer.end_array()?;
    writer.name("action")?;
    writer.string("move\n\"east\"")?;
    writer.end_object()
}

#[derive(Default)]
struct Ledger {
    events: Vec<ReservationRequest>,
    deny_at: Option<usize>,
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

fn append_admitted(length: usize, capacity: usize, bytes: &[u8]) -> Result<usize, Error> {
    Ok(capacity.max(length + bytes.len()))
}

#[test]
/// Trace: FR-002-AC-1, FR-002-AC-2, FR-002-AC-4
fn native_output_is_retained_and_repeatedly_borrowed_without_source_admission() {
    use filament_canonical::{CanonicalValue, Limits, WorkKind};
    let mut ledger = Ledger::default();
    let mut output_initialization = 0;
    let mut admit = |length, capacity, bytes: &[u8]| {
        output_initialization += bytes.len();
        append_admitted(length, capacity, bytes)
    };
    let source = CanonicalValue::write_with_reservation(
        Limits::new(TRANSITION.len() as u64),
        &mut ledger,
        &mut admit,
        transition,
    )
    .unwrap();
    assert_eq!(source.as_bytes(), TRANSITION);
    assert_eq!(output_initialization, TRANSITION.len());
    let original_address = source.as_bytes().as_ptr();
    let admitted_events = ledger.events.clone();
    let retained = source;
    assert_eq!(retained.as_bytes().as_ptr(), original_address);
    let validated = CanonicalValue::new(TRANSITION, TRANSITION.len() as u64).unwrap();
    let mut expected = Vec::new();
    let mut writer = Writer::new(&mut expected, Limits::new(1024));
    writer.begin_array().unwrap();
    for _ in 0..3 {
        writer.canonical_value(&validated).unwrap();
    }
    writer.end_array().unwrap();
    writer.finish().unwrap();
    let mut actual = Vec::new();
    let mut outgoing = Ledger::default();
    let mut writer = Writer::with_reservation(&mut actual, Limits::new(1024), &mut outgoing);
    writer.begin_array().unwrap();
    for _ in 0..3 {
        writer.canonical_value(&retained).unwrap();
    }
    writer.end_array().unwrap();
    writer.finish().unwrap();
    assert_eq!(actual, expected);
    assert_eq!(
        ledger.events, admitted_events,
        "borrowing never re-enters the source ledger"
    );
    assert!(outgoing.events.iter().any(|event| matches!(
        event,
        ReservationRequest::Work {
            kind: WorkKind::WriterVisit,
            ..
        }
    )));
    assert!(!ledger.events.iter().any(|event| matches!(
        event,
        ReservationRequest::Work {
            kind: WorkKind::InputScan | WorkKind::DocumentVisit,
            ..
        }
    )));
    assert_eq!(retained.as_bytes().as_ptr(), original_address);
}

#[test]
/// Trace: FR-002-AC-3
fn every_original_writer_denial_preserves_the_prefix_and_publishes_no_proof() {
    use filament_canonical::{CanonicalValue, Limits};
    let mut allowed = Ledger::default();
    CanonicalValue::write_with_reservation(
        Limits::new(1024),
        &mut allowed,
        &mut append_admitted,
        transition,
    )
    .unwrap();
    for denied_at in 0..allowed.events.len() {
        let mut denied = Ledger {
            deny_at: Some(denied_at),
            ..Ledger::default()
        };
        let mut output_calls = 0;
        let mut admit = |length, capacity, bytes: &[u8]| {
            output_calls += 1;
            append_admitted(length, capacity, bytes)
        };
        let error = CanonicalValue::write_with_reservation(
            Limits::new(1024),
            &mut denied,
            &mut admit,
            transition,
        )
        .unwrap_err();
        match allowed.events[denied_at] {
            ReservationRequest::Capacity { bytes } => assert!(matches!(error,
                Error::ReservationDenied { requested } if requested == bytes)),
            request => assert!(
                matches!(error, Error::AdmissionDenied { request: actual } if actual == request)
            ),
        }
        assert_eq!(denied.events, allowed.events[..=denied_at]);
        assert_eq!(output_calls, 0);
    }
}

#[test]
/// Trace: FR-002-AC-3, FR-002-AC-4
fn output_and_retained_storage_limits_keep_the_original_first_refusal() {
    use filament_canonical::{CanonicalValue, LimitKind, Limits};
    for limit in [0, TRANSITION.len() - 1, TRANSITION.len()] {
        let mut ledger = Ledger::default();
        let mut calls = 0;
        let mut admit = |length, capacity, bytes: &[u8]| {
            calls += 1;
            append_admitted(length, capacity, bytes)
        };
        let result = CanonicalValue::write_with_reservation(
            Limits::new(limit as u64),
            &mut ledger,
            &mut admit,
            transition,
        );
        if limit == TRANSITION.len() {
            assert_eq!(result.unwrap().as_bytes(), TRANSITION);
            assert_eq!(calls, 1);
        } else {
            assert!(
                matches!(result, Err(Error::Limit(found)) if found.kind == LimitKind::CanonicalBytes && found.bound == limit as u64)
            );
            assert_eq!(calls, 0);
        }
    }
    for storage in [0, TRANSITION.len() - 1, TRANSITION.len()] {
        let mut ledger = Ledger::default();
        let mut prefix = 0;
        let mut admit = |length, capacity, bytes: &[u8]| {
            prefix += 1;
            if length + bytes.len() > storage {
                return Err(Error::ReservationDenied {
                    requested: bytes.len(),
                });
            }
            append_admitted(length, capacity, bytes)
        };
        let result = CanonicalValue::write_with_reservation(
            Limits::new(1024),
            &mut ledger,
            &mut admit,
            transition,
        );
        if storage == TRANSITION.len() {
            assert_eq!(result.unwrap().as_bytes(), TRANSITION);
        } else {
            assert!(
                matches!(result, Err(Error::ReservationDenied { requested }) if requested == TRANSITION.len())
            );
        }
        assert_eq!(prefix, 1);
    }
    let mut ledger = Ledger::default();
    let result = CanonicalValue::write_with_reservation(
        Limits::new(1024),
        &mut ledger,
        &mut |_, _, _| {
            Err(Error::Internal {
                invariant: "original cancellation",
            })
        },
        transition,
    );
    assert!(matches!(
        result,
        Err(Error::Internal {
            invariant: "original cancellation"
        })
    ));
}

#[test]
/// Trace: FR-002-AC-2, FR-002-AC-3, FR-002-AC-4
fn incomplete_refused_and_invalid_output_admission_never_publish_proof() {
    use filament_canonical::{CanonicalValue, Limits, ProtocolViolation};
    let mut ledger = Ledger::default();
    let incomplete = CanonicalValue::write_with_reservation(
        Limits::new(1024),
        &mut ledger,
        &mut append_admitted,
        |writer| writer.begin_array(),
    );
    assert!(matches!(
        incomplete,
        Err(Error::Protocol(ProtocolViolation::Incomplete))
    ));
    let refused = CanonicalValue::write_with_reservation(
        Limits::new(0),
        &mut ledger,
        &mut append_admitted,
        |writer| {
            assert!(writer.null().is_err());
            Ok(())
        },
    );
    assert!(matches!(
        refused,
        Err(Error::Protocol(ProtocolViolation::AfterRefusal))
    ));
    let invalid = CanonicalValue::write_with_reservation(
        Limits::new(1024),
        &mut ledger,
        &mut |_, _, _| Ok(0),
        |writer| writer.null(),
    );
    assert!(matches!(
        invalid,
        Err(Error::Internal {
            invariant: "output admission covers initialized bytes"
        })
    ));
}

#[test]
/// Trace: FR-002-AC-3
fn unrepresentable_admitted_capacity_is_a_typed_allocation_refusal() {
    use filament_canonical::{CanonicalValue, Limits};
    let mut ledger = Ledger::default();
    let result = CanonicalValue::write_with_reservation(
        Limits::new(4),
        &mut ledger,
        &mut |_, _, _| Ok(usize::MAX),
        |writer| writer.null(),
    );
    assert!(matches!(
        result,
        Err(Error::Allocation {
            requested: usize::MAX
        })
    ));
}

#[test]
/// Trace: FR-002-AC-1, FR-002-AC-2, FR-002-AC-4
fn proof_outlives_temporary_admission_and_can_share_its_original_owner() {
    use filament_canonical::{CanonicalValue, Limits};
    use std::sync::Arc;
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<CanonicalValue>();
    let proof = {
        let mut ledger = Ledger::default();
        let mut remaining = TRANSITION.len();
        let mut admission = |length: usize, capacity: usize, bytes: &[u8]| {
            assert!(bytes.len() <= remaining);
            remaining -= bytes.len();
            append_admitted(length, capacity, bytes)
        };
        CanonicalValue::write_with_reservation(
            Limits::new(1024),
            &mut ledger,
            &mut admission,
            transition,
        )
        .unwrap()
    };
    let owner = Arc::new(proof);
    let shared = Arc::clone(&owner);
    assert!(Arc::ptr_eq(&owner, &shared));
    drop(owner);
    let mut bytes = Vec::new();
    let mut writer = Writer::new(&mut bytes, Limits::new(1024));
    writer.canonical_value(&shared).unwrap();
    writer.finish().unwrap();
    assert_eq!(bytes, TRANSITION);
    let original = Arc::try_unwrap(shared).unwrap().into_bytes();
    assert_eq!(original, TRANSITION);
}
