// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX
//! A caller's admission decisions for native canonical work.
//!
//! A [`Reservation`] receives distinct requests for physical capacity,
//! operation work and initialized data. Capacity requests retain the
//! established full-capacity accounting contract; work units and initialized
//! lengths are logical events and are never folded into capacity bytes.

use alloc::string::String;
use alloc::vec::Vec;

use crate::Error;

/// Why a [`Provision`] refused a growth: the caller's reservation said no,
/// or the allocator did.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Refusal {
    Denied { requested: usize },
    Allocation { requested: usize },
}

impl From<Refusal> for Error {
    fn from(refusal: Refusal) -> Self {
        match refusal {
            Refusal::Denied { requested } => Error::ReservationDenied { requested },
            Refusal::Allocation { requested } => Error::Allocation { requested },
        }
    }
}

/// The kind of native work a caller can admit before the operation begins.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[non_exhaustive]
pub enum WorkKind {
    /// Inspecting bytes in the JSON input.
    InputScan,
    /// Converting a validated JSON number lexeme to its IEEE 754 value.
    NumberParse,
    /// Comparing UTF-8 name bytes already decoded by the reader.
    ReaderNameCompare,
    /// Comparing source offsets after equal reader names.
    ReaderNameOffset,
    /// Decoding an escaped name spelling from the writer's buffer.
    WriterNameDecode,
    /// Comparing decoded writer name bytes.
    WriterNameCompare,
    /// Sorting reader object-member indexes.
    ReaderSort,
    /// Sorting writer object members.
    WriterSort,
    /// Building temporary reader error paths or copied lexemes.
    ReaderScratch,
    /// Visiting one node or task while encoding a document.
    DocumentVisit,
    /// Processing a canonical writer event.
    WriterVisit,
}

/// The kind of initialized data a caller can admit before it is written.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[non_exhaustive]
pub enum InitializedKind {
    /// Decoded UTF-8 text retained by the reader.
    ReaderText,
    /// A node range or tag in the document arena.
    ArenaEntry,
    /// An item or member index retained by the document.
    IndexEntry,
    /// A member, child, or closed-object index retained by the writer.
    WriterIndexEntry,
    /// A temporary reader stack, member, duplicate-sort, pointer, or lexeme.
    ReaderScratch,
    /// A task in the document encoder's explicit stack.
    EncodeTask,
    /// A state or traversal task in the canonical writer.
    WriterStateEntry,
    /// A decoded writer member name retained for sorting or an error.
    WriterNameBuffer,
    /// A byte in a writer-owned buffer or staged output.
    WriterBuffer,
}

/// One caller-admission request from an existing native owner.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[non_exhaustive]
pub enum ReservationRequest {
    /// Physical heap capacity needed for one growth.
    Capacity {
        /// Full requested capacity in bytes.
        bytes: usize,
    },
    /// Native work to perform before proceeding.
    Work {
        /// The owner operation being performed.
        kind: WorkKind,
        /// Exact event-local work amount.
        units: usize,
    },
    /// Data length to initialize before writing it.
    Initialized {
        /// The owner data being initialized.
        kind: InitializedKind,
        /// Exact newly initialized length in bytes.
        bytes: usize,
    },
}

/// The smallest capacity a writer-owned list grows to.
const MIN_CAPACITY: usize = 4;

/// A caller's decision on native admission.
///
/// Every physical growth calls [`Reservation::request`] with a `Capacity`
/// request before asking the allocator. The default implementation delegates
/// that request to [`Reservation::reserve`], preserving existing providers.
/// Native work and initialized-data requests have their own typed kinds and
/// units; the default permits them.
///
/// # Accounting unit and retention
///
/// Capacity is measured in bytes of the full new allocation. A growth that
/// cannot extend in place holds the old and new blocks while copying, so the
/// charged capacity covers that peak; nothing is credited back when the old
/// block goes. Work units and initialized byte lengths are reported exactly
/// as defined by their request kinds, including when a list already has spare
/// capacity. Each initialization is admitted before the capacity request
/// that serves it, once for its whole length when one allocation holds it.
/// The destination of canonical output (the [`crate::Sink`]) is
/// not writer-owned heap and is never subject to a capacity request.
pub trait Reservation {
    /// Admit or refuse `bytes` of heap growth.
    ///
    /// # Errors
    ///
    /// [`ReservationDenied`] to refuse. The writer allocates nothing for the
    /// refused growth, drops everything it holds, and refuses the event with
    /// [`Error::ReservationDenied`]. Whatever else the caller needs to know
    /// about the denial (which budget, what remained) stays with the caller.
    fn reserve(&mut self, bytes: usize) -> Result<(), ReservationDenied>;

    /// Admit one typed native work, initialization, or physical-capacity
    /// request. Existing implementations keep their capacity behavior and
    /// permit the new logical events by default.
    fn request(&mut self, request: ReservationRequest) -> Result<(), ReservationDenied> {
        match request {
            ReservationRequest::Capacity { bytes } => self.reserve(bytes),
            ReservationRequest::Work { .. } | ReservationRequest::Initialized { .. } => Ok(()),
        }
    }
}

/// A [`Reservation`] refused a growth.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct ReservationDenied;

/// The writer's reservation, if its caller supplied one.
#[derive(Default)]
pub(crate) struct Provision<'r>(Option<&'r mut dyn Reservation>);

impl<'r> Provision<'r> {
    pub(crate) fn new(reservation: &'r mut dyn Reservation) -> Self {
        Self(Some(reservation))
    }

    /// Whether a caller supplied a reservation.
    pub(crate) fn is_metered(&self) -> bool {
        self.0.is_some()
    }

    /// Make room in `list` for `additional` more items, asking the
    /// reservation first.
    pub(crate) fn grow<T>(&mut self, list: &mut Vec<T>, additional: usize) -> Result<(), Refusal> {
        let size = core::mem::size_of::<T>();
        let Some(target) = self.admit(list.len(), list.capacity(), additional, size)? else {
            return Ok(());
        };
        list.try_reserve_exact(target - list.len())
            .map_err(|_| allocation::<T>(target - list.capacity()))
    }

    /// As [`Provision::grow`], for the bytes of `text`.
    pub(crate) fn grow_text(
        &mut self,
        text: &mut String,
        additional: usize,
    ) -> Result<(), Refusal> {
        let Some(target) = self.admit(text.len(), text.capacity(), additional, 1)? else {
            return Ok(());
        };
        text.try_reserve_exact(target - text.len())
            .map_err(|_| Refusal::Allocation {
                requested: target - text.capacity(),
            })
    }

    /// The capacity a list of `length` items and `capacity` must grow to for
    /// `additional` more, after the reservation admitted the whole new
    /// capacity; `None` when it already fits.
    fn admit(
        &mut self,
        length: usize,
        capacity: usize,
        additional: usize,
        item_size: usize,
    ) -> Result<Option<usize>, Refusal> {
        let Some(needed) = length.checked_add(additional) else {
            return Err(Refusal::Allocation {
                requested: item_size.saturating_mul(additional),
            });
        };
        if needed <= capacity {
            return Ok(None);
        }
        let target = needed.max(capacity.saturating_mul(2)).max(MIN_CAPACITY);
        self.charge(item_size.saturating_mul(target))?;
        Ok(Some(target))
    }

    /// Ask the reservation for `bytes` that the caller is about to allocate
    /// itself.
    pub(crate) fn charge(&mut self, bytes: usize) -> Result<(), Refusal> {
        if let Some(reservation) = self.0.as_deref_mut() {
            if reservation
                .request(ReservationRequest::Capacity { bytes })
                .is_err()
            {
                return Err(Refusal::Denied { requested: bytes });
            }
        }
        Ok(())
    }

    /// Admit caller work before the corresponding native operation.
    pub(crate) fn work(&mut self, kind: WorkKind, units: usize) -> Result<(), ReservationRequest> {
        self.request(ReservationRequest::Work { kind, units })
    }

    /// Admit actual initialized bytes before writing them.
    pub(crate) fn initialized(
        &mut self,
        kind: InitializedKind,
        bytes: usize,
    ) -> Result<(), ReservationRequest> {
        self.request(ReservationRequest::Initialized { kind, bytes })
    }

    fn request(&mut self, request: ReservationRequest) -> Result<(), ReservationRequest> {
        if self
            .0
            .as_deref_mut()
            .is_some_and(|reservation| reservation.request(request).is_err())
        {
            return Err(request);
        }
        Ok(())
    }
}

fn allocation<T>(additional: usize) -> Refusal {
    Refusal::Allocation {
        requested: core::mem::size_of::<T>().saturating_mul(additional),
    }
}
