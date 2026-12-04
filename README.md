# filament-canonical

[![Discord](https://img.shields.io/badge/Discord-Join%20us-5865F2?logo=discord&logoColor=white)](https://discord.gg/k8DVhuYBR2)
[![Filament](https://img.shields.io/badge/Filament-Specification%20Language-1F6FEB)](https://github.com/agent-ix/filament-spec-language)

filament-canonical is a `no_std` Rust crate that encodes a JSON value as its
canonical byte string, defined by RFC 8785 (the JSON Canonicalization Scheme),
and hashes the bytes with SHA-256 as it writes them. It also contains the
shared JSON reader that feeds the encoder.

Filament repositories use it to name content by digest. The digest is independent
of key order, whitespace and number spelling. It is computed in constant stack
space without building the whole text in memory.

| Input | Canonical bytes | Digest |
| --- | --- | --- |
| `{"b": 2.50, "a": 1.0}` | `{"a":1,"b":2.5}` | same |
| `{"a": 1, "b": 2.5e0}` | `{"a":1,"b":2.5}` | same |

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/hero-dark.svg">
  <img alt="Two JSON texts that differ in key order and number spelling, {&quot;b&quot;: 2.50, &quot;a&quot;: 1.0} and {&quot;a&quot;: 1, &quot;b&quot;: 2.5e0}, are both read and encoded to the same canonical bytes, {&quot;a&quot;:1,&quot;b&quot;:2.5}, and so to the same SHA-256 digest." src="docs/images/hero-light.svg">
</picture>

> **Status: public prerelease.** The API is still changing and the crate is not
> published yet (`publish = false`). Expect breaking changes.

## Input paths

A value reaches the encoder in one of four ways. All four end in the same
`Writer`, which pushes canonical bytes, in order, to a `Sink`. A hasher, a
`Vec<u8>` and an `io::Write` adapter are sinks, so hashing needs no
intermediate string.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/pipeline-dark.svg">
  <img alt="A value reaches the Writer as pushed events, as a Document from read, as a serde_json::Value or through serde for a FixedShape type. The Writer emits canonical bytes in order into a Sink: a SHA-256 hasher, a byte vector or an io::Write." src="docs/images/pipeline-light.svg">
</picture>

Nothing recurses in proportion to its input, and depth is unbounded. Only byte
limits apply, and a value over a limit is refused with an error.
Arrays and scalars stream to the sink. While an object is open its bytes are
buffered so its members can be sorted, so a top-level object is held whole
before the first byte is hashed. A caller whose members already arrive in
canonical order can use the in-order writer instead, which streams objects too
and checks the order rather than sorting. See [docs/encoding.md](docs/encoding.md).

## Usage

Encode a typed value, from the crate documentation in `src/lib.rs` (run as a
doc-test):

```rust
use filament_canonical::{to_vec, FixedShape, Limits};

#[derive(serde::Serialize, FixedShape)]
struct Example { b: f64, a: &'static str }

let bytes = to_vec(&Example { b: 1e21, a: "ö" }, Limits::new(1024))?;
assert_eq!(bytes, "{\"a\":\"ö\",\"b\":1e+21}".as_bytes());
# Ok::<(), filament_canonical::Error>(())
```

Push events yourself for data whose depth follows its input (from `src/writer.rs`,
also a doc-test):

```rust
use filament_canonical::{Limits, Writer};

let mut bytes = Vec::new();
let mut writer = Writer::new(&mut bytes, Limits::new(64));
writer.begin_object()?;
writer.name("b")?;
writer.begin_array()?;
writer.integer(1)?;
writer.null()?;
writer.end_array()?;
writer.name("a")?;
writer.string("ö")?;
writer.end_object()?;
assert_eq!(writer.finish()?, 23);
assert_eq!(bytes, "{\"a\":\"ö\",\"b\":[1,null]}".as_bytes());
# Ok::<(), filament_canonical::Error>(())
```

To hash instead of collect, call `sha256(&value, limits)`, or
`sha256_with_domain(label, &value, limits)` to bind a digest to a domain label.
To parse untrusted JSON, call `read(bytes, max_input_bytes)`, which returns a
`Document` that `to_vec` and `sha256` accept directly.

## Reference

| Item | What it does |
| --- | --- |
| `to_vec`, `sha256`, `sha256_with_domain`, `encode` | Encode any `Encode` value to bytes, to a digest, to a domain-labeled digest, or into a `Sink`. |
| `Writer` | Push-event encoder; refuses events out of order. |
| `Writer::with_reservation`, `encode_with_reservation` | Metered encoder; its `Reservation` receives distinct physical-capacity, native-work and initialized-data requests. A denial stops the operation and leaves no certified output in the sink. |
| `Writer::in_order_with_reservation`, `encode_in_order_with_reservation` | Metered encoder for members supplied in canonical order: streams every byte, refuses `Error::MemberOrder` instead of sorting, and holds heap in proportion to depth and name length, not to the value's length. |
| `read`, `Document`, `NodeRef` | The shared reader of untrusted JSON, into an arena tree. Refuses malformed input with the byte offset, and numbers with no finite double with their JSON pointer. |
| `read_with_reservation`, `read_exact_with_reservation` | The reader with a caller's `Reservation` asked before physical growth, native work and initialized data; the exact form reads twice and allocates each list of the document once, at its final size. |
| `Document::extract_with_reservation` | Copies chosen subtrees into a new, exact-size `Document`, each list reserved once at its final size, so a caller can keep its payloads and drop the full document. |
| `NodeId` | The opaque per-document node handle returned by `NodeRef::id` and taken by `Document::node`. |
| `FixedShape` and `#[derive(FixedShape)]` | Marks serde types whose depth is fixed by their schema; a recursive type fails to compile. |
| `Limits` | The canonical byte ceiling. There is no depth limit. |
| `AuthorityQualifiedSubjectReference` and its parts | A five-member identity key (authority, revision, digest, kind, object) with componentwise comparison. |

| Feature | Default | Effect |
| --- | --- | --- |
| `std` | on | Adds `WriteSink` and `Error::Sink`. Off, the crate is `no_std` + `alloc`. |
| `serde_json` | off | `Encode` for `serde_json::Value`, plus `drop_value` for deep values. |

Encoding rules: member names sort by UTF-16 code unit; numbers use ECMAScript
`Number::toString`; a Rust integer past 2^53 is refused, so an exact larger
integer must travel as a decimal string; strings are escaped per RFC 8785 with
no Unicode normalization. Golden vectors are in
[`tests/vectors/jcs-vectors.json`](tests/vectors/jcs-vectors.json).

## Filament ecosystem

filament-canonical depends on no other Filament repository
and is one of the shared libraries at the bottom of the figure.
filament-spec-language (public) depends on it.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/ecosystem-dark.svg">
  <img alt="The Filament repositories. The main chain runs from the standard, filament-specification, to the compiler, filament-spec-language, then filament-contract-ir, filament-contract-codegen and filament-contract-runtime. filament-spec-language also feeds filament-protocol, and filament-contract-ir feeds filament-analyze. filament-observation feeds filament-protocol and filament-mltl. Above the chain, filament-driver runs it, filament-integration tests it and filament-verification plans verification. Below it, shared libraries used throughout: filament-eval, filament-exact, filament-semantic-value, filament-walk, filament-canonical and filament-verification-contracts." src="docs/images/ecosystem-light.svg">
</picture>

## Dependency versions

Before the alpha cut, pin each Agent IX Git dependency to a full commit revision
from `main`. Package-manager pins are also allowed where published. At the cut,
per-crate release tags become the supported form. Existing tags remain and may
lag `main`; check the latest tag before choosing one.

## Building and testing

```bash
make test       # default (+serde_json), preserve_order, no-std and arbitrary_precision lanes
make ci         # fmt-check, lint, test, no-std build, deny, docs
```

`make help` lists every target. The toolchain is pinned by `rust-toolchain.toml`
and includes the `thumbv7em-none-eabi` target.

Figures in `docs/images` are defined in `docs/images/figures.json`. `make figures`
regenerates them and `make figures-check` reports stale or missing files without
writing, both through `ixd-figures` from agent-ix/ix-diagrams.

## Contributing

Contributions require a signed CLA; see [CONTRIBUTING.md](CONTRIBUTING.md) and
[CLA.md](CLA.md). Questions go to an issue or [Discord](https://discord.gg/k8DVhuYBR2).

## License

AGPL-3.0-or-later. See [LICENSE](LICENSE).
