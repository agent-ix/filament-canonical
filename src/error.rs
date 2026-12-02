// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX
//! The refusals the encoder returns.
//!
//! Every variant is a refusal of the whole encoding. The encoder never
//! returns a shortened or partial result as success: a digest is only
//! produced when the complete canonical text was hashed, and a byte vector is
//! only returned when it holds the complete canonical text.

use alloc::string::{String, ToString as _};
use core::fmt;

use crate::ReservationRequest;

/// Which configured limit an encoding reached.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[non_exhaustive]
pub enum LimitKind {
    /// The number of canonical output bytes ([`crate::Limits::max_bytes`]).
    CanonicalBytes,
    /// The number of input bytes a reader accepts (the `max_input_bytes`
    /// of [`crate::read`]).
    InputBytes,
    /// The bytes of heap a reader may grow (the `max_working_bytes` of
    /// [`crate::read_bounded`]).
    WorkingBytes,
    /// The bytes one open object buffers for sorting. Member offsets are
    /// 32-bit, so this bound is fixed at `u32::MAX` and only matters when
    /// [`crate::Limits::max_bytes`] is set above it.
    ObjectBytes,
}

impl fmt::Display for LimitKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::CanonicalBytes => "canonical bytes",
            Self::InputBytes => "input bytes",
            Self::WorkingBytes => "working bytes",
            Self::ObjectBytes => "object buffer bytes",
        })
    }
}

/// A configured limit was reached. The encoding was refused, not truncated.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct LimitExceeded {
    /// The limit that was reached.
    pub kind: LimitKind,
    /// The configured bound for that limit.
    pub bound: u64,
    /// The amount needed when it was refused: the output length including
    /// the bytes being written, the input length, or the working bytes
    /// charged including the refused growth. Always greater than
    /// `bound`.
    pub required: u64,
}

impl fmt::Display for LimitExceeded {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{} limit exceeded: required {}, bound {}",
            self.kind, self.required, self.bound
        )
    }
}

impl core::error::Error for LimitExceeded {}

impl From<ReservationRequest> for Error {
    fn from(request: ReservationRequest) -> Self {
        Self::AdmissionDenied { request }
    }
}

/// Events reached the [`crate::Writer`] out of order: from a caller of the
/// event API, or from a `Serialize` implementation (serde requires each map
/// value to follow exactly one key; a derived `Serialize` never violates
/// this).
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[non_exhaustive]
pub enum ProtocolViolation {
    /// A member name while the previous name still had no value.
    NameWithoutValue,
    /// A value inside an object with no preceding member name.
    ValueWithoutName,
    /// An object closed after a member name that has no value.
    ObjectEndedAfterName,
    /// A member name where no object is open.
    NameOutsideObject,
    /// An `end_array` or `end_object` that does not match the innermost
    /// open container, or with none open.
    MismatchedEnd,
    /// A second top-level value after the first was complete.
    SecondValue,
    /// `finish` before one complete top-level value was written.
    Incomplete,
    /// An event after the writer had already refused one.
    AfterRefusal,
}

impl fmt::Display for ProtocolViolation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::NameWithoutValue => "a map key was followed by another key, not a value",
            Self::ValueWithoutName => "a map value was written with no key",
            Self::ObjectEndedAfterName => "a map ended with a key that has no value",
            Self::NameOutsideObject => "a member name was written outside an object",
            Self::MismatchedEnd => "a container end does not match the open container",
            Self::SecondValue => "a second top-level value was written",
            Self::Incomplete => "the value was not complete",
            Self::AfterRefusal => "an event followed a refused event",
        })
    }
}

/// Why a value could not be encoded.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// A configured limit was reached.
    #[error(transparent)]
    Limit(#[from] LimitExceeded),
    /// A NaN or infinite float. RFC 8785 §3.2.2.3 has no representation for
    /// either.
    #[error("non-finite number {0} has no RFC 8785 representation")]
    NonFiniteNumber(f64),
    /// A signed integer whose magnitude exceeds `2^53` (9007199254740992):
    /// the bound past which the encoder refuses every integer, exact double
    /// or not. There is no mode that accepts a larger integer; an exact
    /// integer past this bound must travel as a decimal string instead.
    #[error("integer {0} exceeds the maximum integer magnitude of 2^53 (9007199254740992)")]
    IntegerMagnitudeAboveMaximum(i128),
    /// An unsigned integer above `i128::MAX` whose magnitude exceeds the same
    /// `2^53` bound.
    #[error("integer {0} exceeds the maximum integer magnitude of 2^53 (9007199254740992)")]
    UnsignedIntegerMagnitudeAboveMaximum(u128),
    /// An integer too wide for 64 bits in a `serde_json::Number`, which only
    /// serde_json's `arbitrary_precision` feature can hold; carries its
    /// decimal text. Its magnitude exceeds the same `2^53` bound. Only the
    /// `serde_json` feature's `Value` encoder produces it.
    #[error("integer {0} exceeds the maximum integer magnitude of 2^53 (9007199254740992)")]
    WideIntegerMagnitudeAboveMaximum(String),
    /// An object member name that is not a string.
    #[error("object member name must be a string, found {found}")]
    NonStringMemberName {
        /// The serde data-model kind that was offered as a name.
        found: &'static str,
    },
    /// Two members of one object have the same name.
    #[error("duplicate object member name {name:?}")]
    DuplicateMemberName {
        /// The repeated name.
        name: String,
    },
    /// An in-order writer ([`crate::Writer::in_order_with_reservation`]) was
    /// given a member name that does not sort strictly after the previous
    /// member name of the same object by UTF-16 code unit (RFC 8785 §3.2.3):
    /// the members are out of canonical order, or the name repeats.
    ///
    /// It takes the place of two refusals of the sorting writer: a repeated
    /// name, which that writer refuses with [`Error::DuplicateMemberName`]
    /// when the object closes, and an out-of-order name, which that writer
    /// accepts and sorts.
    ///
    /// Differences a caller can see against the sorting writer:
    ///
    /// * Members out of order whose canonical form is past
    ///   [`crate::Limits::max_bytes`]: when the misordered name comes before
    ///   the point where the ceiling is reached, this writer refuses
    ///   `MemberOrder` where the sorting writer refuses [`Error::Limit`].
    /// * The in-order writer counts each comma between members against the
    ///   ceiling when it writes it; the sorting writer counts them all when
    ///   the object closes. Both refuse a value past the ceiling with
    ///   [`Error::Limit`], but its `required` amount can differ, and a value
    ///   that also holds another refusal can meet the ceiling first in one
    ///   writer and the other refusal first in the other.
    /// * The in-order writer buffers nothing, so it never refuses with
    ///   [`LimitKind::ObjectBytes`].
    #[error("member name out of canonical order in an object at depth {depth}")]
    MemberOrder {
        /// The number of open containers enclosing the object: 0 for a
        /// top-level object. serde's one-member `{"variant":value}` wrapper for
        /// an externally tagged enum is a container here, so an object inside
        /// a top-level enum variant is at depth 1.
        depth: usize,
    },
    /// A `serde_json` private-token struct, emitted when `serde_json`'s
    /// `arbitrary_precision` or `raw_value` feature is on. Its fields do not
    /// describe the JSON value it stands for, so encoding them would produce
    /// the wrong canonical text.
    #[error(
        "serde_json private token {0} is not supported; disable arbitrary_precision/raw_value"
    )]
    SerdeJsonPrivateToken(&'static str),
    /// A heap reservation for buffered canonical bytes or member offsets failed.
    #[error("allocation of {requested} bytes for canonical output failed")]
    Allocation {
        /// The size of the reservation that failed.
        requested: usize,
    },
    /// The caller's [`crate::Reservation`] refused a heap growth the writer
    /// needed. Nothing was allocated for it.
    #[error("heap reservation of {requested} bytes for canonical output was denied")]
    ReservationDenied {
        /// The bytes of growth the reservation was asked for.
        requested: usize,
    },
    /// The caller refused a native work or initialized-data request.
    #[error("caller admission of {request:?} was denied")]
    AdmissionDenied {
        /// The exact typed request the caller refused.
        request: ReservationRequest,
    },
    /// The byte sink refused a write.
    #[cfg(feature = "std")]
    #[error("canonical output sink failed: {0}")]
    Sink(#[from] std::io::Error),
    /// Events reached the writer out of order.
    #[error("serializer protocol violation: {0}")]
    Protocol(ProtocolViolation),
    /// An invariant of the encoder itself did not hold. This is a bug in this
    /// crate, never a property of the input.
    #[error("internal fault: {invariant}")]
    Internal {
        /// The invariant that failed.
        invariant: &'static str,
    },
    /// The value's own `Serialize` implementation reported an error.
    #[error("{0}")]
    Serialize(String),
}

impl serde::ser::Error for Error {
    fn custom<T: fmt::Display>(message: T) -> Self {
        Self::Serialize(message.to_string())
    }
}
