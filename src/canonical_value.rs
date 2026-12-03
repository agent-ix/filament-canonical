// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX
//! An owned proof that bytes are one complete RFC 8785 value.

use alloc::vec::Vec;

use crate::{read, to_vec, Error, Limits, ReadError, Reservation, Sink, Writer};

/// A complete value whose bytes have been validated as RFC 8785 canonical JSON.
///
/// Construct values with [`CanonicalValue::new`] or
/// [`CanonicalValue::write_with_reservation`]. Its private bytes can then
/// be embedded by a [`Writer`](crate::Writer) without another encoding pass.
///
/// The value owns its payload independently of construction-time admission
/// borrows and is `Send` and `Sync`. `Clone` copies its payload; callers sharing
/// proof should share this immutable owner rather than clone its bytes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CanonicalValue {
    bytes: Vec<u8>,
}

/// Native output storage for [`CanonicalValue::write_with_reservation`].
///
/// Only the native writer can access this destination during construction.
/// The admission callback sees immutable outgoing bytes and allocation sizes;
/// it cannot alter the bytes subsequently certified by the writer.
pub struct CanonicalOutput<'a> {
    bytes: Vec<u8>,
    admit: AppendAdmission<'a>,
}

type AppendAdmission<'a> = &'a mut dyn FnMut(usize, usize, &[u8]) -> Result<usize, Error>;

impl Sink for CanonicalOutput<'_> {
    /// Implements: FR-002-AC-1, FR-002-AC-2, FR-002-AC-3
    fn write_bytes(&mut self, bytes: &[u8]) -> Result<(), Error> {
        let needed = self
            .bytes
            .len()
            .checked_add(bytes.len())
            .ok_or(Error::Allocation {
                requested: bytes.len(),
            })?;
        let target = (self.admit)(self.bytes.len(), self.bytes.capacity(), bytes)?;
        if target < needed {
            return Err(Error::Internal {
                invariant: "output admission covers initialized bytes",
            });
        }
        if target > self.bytes.capacity() {
            self.bytes
                .try_reserve_exact(target - self.bytes.len())
                .map_err(|_| Error::Allocation { requested: target })?;
        }
        self.bytes.extend_from_slice(bytes);
        Ok(())
    }
}

/// Why bytes could not be validated as a canonical value.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum CanonicalValueError {
    /// The bytes were not exactly one valid JSON value.
    #[error(transparent)]
    Read(#[from] ReadError),
    /// Encoding the parsed value failed.
    #[error(transparent)]
    Encode(#[from] Error),
    /// The input parsed, but was not already in canonical form.
    #[error("input is valid JSON but is not RFC 8785 canonical text")]
    NotCanonical,
}

impl CanonicalValue {
    /// Write one value through the native writer and retain its original output.
    ///
    /// `admit` is the caller's existing output admission operation. Before each
    /// append it receives the current initialized length, physical capacity and
    /// outgoing bytes. It must admit the actual output work and initialization,
    /// and any physical growth, returning the admitted full target capacity.
    /// Return the current capacity when no growth is needed. Native code alone
    /// allocates and initializes that storage. An allocation failure reports
    /// the requested full target capacity.
    ///
    /// `reservation` retains the existing writer scratch, work and initialized
    /// data admission contract. Output storage is admitted separately by `admit`,
    /// just as for a caller-owned sink. Neither callback receives a default
    /// allowance. Both may retain their original first refusal or cancellation.
    ///
    /// Successful completion moves the original output allocation into this
    /// value without parsing, re-encoding or copying it to establish proof.
    /// Borrow it repeatedly with [`Writer::canonical_value`]. On any failure
    /// the output and scratch are released and no canonical value is returned.
    ///
    /// # Errors
    ///
    /// The original writer, reservation or output admission refusal; allocation
    /// failure; or [`Error::Internal`] if the returned capacity cannot hold the
    /// proposed append. Incomplete and previously refused event streams retain
    /// the same protocol refusals as [`Writer::finish`].
    ///
    /// Implements: FR-002-AC-1, FR-002-AC-2, FR-002-AC-3, FR-002-AC-4
    pub fn write_with_reservation(
        limits: Limits,
        reservation: &mut dyn Reservation,
        admit: AppendAdmission<'_>,
        encode: impl FnOnce(&mut Writer<'_, CanonicalOutput<'_>>) -> Result<(), Error>,
    ) -> Result<Self, Error> {
        let mut output = CanonicalOutput {
            bytes: Vec::new(),
            admit,
        };
        let mut writer = Writer::with_reservation(&mut output, limits, reservation);
        encode(&mut writer)?;
        writer.finish()?;
        Ok(Self {
            bytes: output.bytes,
        })
    }

    /// Validate `bytes` as one complete canonical JSON value.
    ///
    /// The input limit applies before parsing. Construction parses the input,
    /// encodes the parsed value canonically once, and retains those bytes only
    /// when they exactly match the input.
    ///
    /// # Errors
    ///
    /// [`CanonicalValueError::Read`] for malformed, incomplete, or oversized
    /// input; [`CanonicalValueError::NotCanonical`] for valid JSON with
    /// noncanonical spelling; or [`CanonicalValueError::Encode`] if canonical
    /// encoding fails.
    pub fn new(bytes: &[u8], max_input_bytes: u64) -> Result<Self, CanonicalValueError> {
        let document = read(bytes, max_input_bytes)?;
        let canonical = to_vec(&document, Limits::new(u64::MAX))?;
        if canonical != bytes {
            return Err(CanonicalValueError::NotCanonical);
        }
        Ok(Self { bytes: canonical })
    }

    /// Release the original byte vector, surrendering its canonical proof.
    ///
    /// This moves the existing allocation without copying or initializing its
    /// payload. Callers retaining reusable proof should keep this owner and
    /// borrow [`CanonicalValue::as_bytes`] instead.
    ///
    /// Implements: FR-002-AC-2
    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }

    /// The validated canonical bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
}
