// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX
//! Physical allocation failure and release of the native proof payload.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

use filament_canonical::{
    CanonicalValue, Error, Limits, Reservation, ReservationDenied, Sink, Writer,
};

thread_local! {
    static FAIL_NEXT: Cell<bool> = const { Cell::new(false) };
    static FAILED_SIZE: Cell<usize> = const { Cell::new(0) };
    static WATCHED: Cell<*mut u8> = const { Cell::new(std::ptr::null_mut()) };
    static RELEASED: Cell<usize> = const { Cell::new(0) };
    static COUNT: Cell<Option<usize>> = const { Cell::new(None) };
}

struct Allocator;
// SAFETY: every successful allocation, reallocation and deallocation is
// forwarded unchanged to System; the injected null follows GlobalAlloc's
// failure contract and is enabled only for the next native output growth.
unsafe impl GlobalAlloc for Allocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let _ = COUNT.try_with(|count| count.set(count.get().map(|value| value + 1)));
        if FAIL_NEXT
            .try_with(|flag| flag.replace(false))
            .unwrap_or(false)
        {
            let _ = FAILED_SIZE.try_with(|size| size.set(layout.size()));
            return std::ptr::null_mut();
        }
        // SAFETY: the caller supplies a valid layout.
        unsafe { System.alloc(layout) }
    }

    unsafe fn realloc(&self, pointer: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        let _ = COUNT.try_with(|count| count.set(count.get().map(|value| value + 1)));
        if FAIL_NEXT
            .try_with(|flag| flag.replace(false))
            .unwrap_or(false)
        {
            let _ = FAILED_SIZE.try_with(|failed| failed.set(size));
            return std::ptr::null_mut();
        }
        // SAFETY: the unchanged arguments satisfy the allocator contract.
        unsafe { System.realloc(pointer, layout, size) }
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        if WATCHED
            .try_with(|watched| watched.get() == pointer)
            .unwrap_or(false)
        {
            let _ = RELEASED.try_with(|released| released.set(released.get() + 1));
        }
        // SAFETY: the caller supplies the original pointer and layout.
        unsafe { System.dealloc(pointer, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Allocator = Allocator;

struct Permit;
impl Reservation for Permit {
    fn reserve(&mut self, _: usize) -> Result<(), ReservationDenied> {
        Ok(())
    }
}

#[test]
/// Trace: FR-002-AC-1, FR-002-AC-2, FR-002-AC-3
fn physical_failure_and_native_payload_release_preserve_the_original_allocation() {
    const TARGET: usize = 128;
    let mut calls = 0;
    let error = CanonicalValue::write_with_reservation(
        Limits::new(4),
        &mut Permit,
        &mut |length, capacity, bytes| {
            assert_eq!((length, capacity, bytes), (0, 0, b"null".as_slice()));
            calls += 1;
            FAIL_NEXT.with(|flag| flag.set(true));
            Ok(TARGET)
        },
        |writer| writer.null(),
    )
    .unwrap_err();
    assert!(matches!(error, Error::Allocation { requested: TARGET }));
    assert_eq!(FAILED_SIZE.with(Cell::get), TARGET);
    assert_eq!(calls, 1);
    assert!(!FAIL_NEXT.with(Cell::get));

    let mut initialized = 0;
    let value = CanonicalValue::write_with_reservation(
        Limits::new(4),
        &mut Permit,
        &mut |length, capacity, bytes| {
            assert_eq!((length, capacity), (0, 0));
            initialized += bytes.len();
            COUNT.with(|count| count.set(Some(0)));
            Ok(TARGET)
        },
        |writer| writer.null(),
    )
    .unwrap();
    let allocations = COUNT.with(|count| count.replace(None));
    assert_eq!(
        allocations,
        Some(1),
        "proof adds no second payload allocation"
    );
    assert_eq!(value.as_bytes(), b"null");
    assert_eq!(initialized, 4, "spare capacity is not initialized payload");
    struct Outgoing(usize);
    impl Sink for Outgoing {
        fn write_bytes(&mut self, bytes: &[u8]) -> Result<(), Error> {
            assert_eq!(bytes, b"null");
            self.0 += bytes.len();
            Ok(())
        }
    }
    let mut outgoing = Outgoing(0);
    COUNT.with(|count| count.set(Some(0)));
    for _ in 0..3 {
        let mut writer = Writer::new(&mut outgoing, Limits::new(4));
        writer.canonical_value(&value).unwrap();
        assert_eq!(writer.finish().unwrap(), 4);
    }
    let reuse_allocations = COUNT.with(|count| count.replace(None));
    assert_eq!(
        reuse_allocations,
        Some(0),
        "borrowed embedding creates no source payload"
    );
    assert_eq!(
        outgoing.0, 12,
        "every outgoing write still reaches its original sink"
    );
    WATCHED.with(|watched| watched.set(value.as_bytes().as_ptr().cast_mut()));
    let retained = value;
    for _ in 0..3 {
        let borrowed = &retained;
        assert_eq!(borrowed.as_bytes(), b"null");
        assert_eq!(RELEASED.with(Cell::get), 0);
    }
    drop(retained);
    assert_eq!(RELEASED.with(Cell::get), 1);
    WATCHED.with(|watched| watched.set(std::ptr::null_mut()));

    let value = CanonicalValue::write_with_reservation(
        Limits::new(4),
        &mut Permit,
        &mut |_, _, _| Ok(TARGET),
        |writer| writer.null(),
    )
    .unwrap();
    let address = value.as_bytes().as_ptr();
    COUNT.with(|count| count.set(Some(0)));
    let original = value.into_bytes();
    let release_allocations = COUNT.with(|count| count.replace(None));
    assert_eq!(release_allocations, Some(0));
    assert_eq!(original.as_ptr(), address);
    assert_eq!(original.capacity(), TARGET);
    assert_eq!(original.len(), 4);
}
