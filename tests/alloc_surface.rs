// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX
//! The `no_std` + `alloc` surface: encoding into an in-memory buffer and
//! minting a SHA-256 identity.
//!
//! `make test-no-std` runs the suite on the host with `--no-default-features`,
//! so this file exercises the crate's std-off code paths (no `WriteSink`, no
//! `Error::Sink`). It does not prove that nothing from `std` is linked: the
//! test harness links `std`, and the dev-dependencies turn on `serde/std` in
//! the library. That proof is `make build-no-std`, which builds the library
//! for `thumbv7em-none-eabi`, a target with no `std`. The expected digest was
//! computed by `sha256sum` over the canonical text, not by this crate.

use filament_canonical::{encode, read, sha256, to_vec, FixedShape, Limits, Sink};
use serde::Serialize;

const LIMITS: Limits = Limits::new(1 << 10);

/// A preimage shaped like a compound-unit identity record. Fields are declared
/// out of canonical order so the encoder's member sort is exercised.
#[derive(Serialize, FixedShape)]
struct Preimage {
    unit: &'static str,
    b: bool,
    a: (u8, f64, &'static str),
}

const PREIMAGE: Preimage = Preimage {
    unit: "filament.value.compound-unit/v1",
    b: true,
    a: (1, 2.5, "x"),
};

const CANONICAL: &[u8] = br#"{"a":[1,2.5,"x"],"b":true,"unit":"filament.value.compound-unit/v1"}"#;
const DIGEST: &str = "b8b71ae53c73210bcb207711ff4f9a5bed62b2f33a104cde58a642bb40f40544";

#[test]
fn encodes_into_a_vec_and_mints_a_sha256_identity() {
    assert_eq!(to_vec(&PREIMAGE, LIMITS).expect("encodes"), CANONICAL);
    assert_eq!(
        sha256(&PREIMAGE, LIMITS).expect("hashes").to_string(),
        DIGEST
    );
}

#[test]
fn one_pass_feeds_a_vec_and_a_hasher_together() {
    let mut both = (Vec::new(), <sha2::Sha256 as sha2::Digest>::new());
    let written = encode(&mut both, &PREIMAGE, LIMITS).expect("encodes");
    assert_eq!(both.0, CANONICAL);
    assert_eq!(written, u64::try_from(CANONICAL.len()).expect("fits"));
    let digest: String = sha2::Digest::finalize(both.1)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    assert_eq!(digest, DIGEST);
}

/// A caller-defined sink works through the public trait alone.
#[test]
fn a_caller_sink_receives_the_canonical_bytes() {
    struct Counting(usize);
    impl Sink for Counting {
        fn write_bytes(&mut self, bytes: &[u8]) -> Result<(), filament_canonical::Error> {
            self.0 += bytes.len();
            Ok(())
        }
    }
    let mut sink = Counting(0);
    encode(&mut sink, &PREIMAGE, LIMITS).expect("encodes");
    assert_eq!(sink.0, CANONICAL.len());
}

/// The reader and the tree encoder need nothing from `std` either.
#[test]
fn reads_json_and_mints_the_same_identity() {
    let document = read(
        br#"{"unit": "filament.value.compound-unit/v1", "b": true, "a": [1, 2.5, "x"]}"#,
        1 << 10,
    )
    .expect("reads");
    assert_eq!(to_vec(&document, LIMITS).expect("encodes"), CANONICAL);
    assert_eq!(
        sha256(&document, LIMITS).expect("hashes").to_string(),
        DIGEST
    );
}
