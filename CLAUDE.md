# filament-canonical

Streaming RFC 8785 (JCS) canonical JSON writer that hashes as it encodes.

## Hash / digest / pin antipattern: present, slated for removal

This repository still contains hashes, digests, SHAs, pins, checksum catalogs and
records that track files, versions or tools. That is an antipattern and it is slated
for removal. Do not introduce any new use of it. When you touch code or specs that
contain one, remove it as part of the change. Package versions
live in Cargo.toml / package.json and their lockfiles only; reports name the app
version they ran.

## Commands

```bash
make fmt            # format with rustfmt
make fmt-check      # verify formatting (CI gate)
make lint           # clippy with -D warnings
make test           # cargo test: default (+serde_json feature), serde_json/preserve_order, --no-default-features and serde_json/arbitrary_precision (tests/value.rs) lanes
make build-no-std   # build without std for thumbv7em-none-eabi, with and without serde_json (proves no_std + alloc)
make build          # release build
make clean          # cargo clean
make deny           # cargo deny check (advisories, bans, licenses, sources)
make ci             # fmt-check + lint + test + build-no-std + deny + docs
```

## Safety scaffolding

- `deny.toml` allow-lists licenses and denies unknown registries/git sources
- Workspace Clippy lints deny undocumented unsafe blocks.
- `rustfmt.toml` uses 100-char width (stable options only). CI fails on drift.

## Layout

```
src/lib.rs             # crate root
filament-canonical-derive/ # #[derive(FixedShape)] proc-macro crate (workspace member)
tests/vectors.rs       # golden vectors (tests/vectors/jcs-vectors.json)
tests/limits.rs        # byte limits and the heap stacks they bound
tests/depth.rs         # 100,000-deep values on a 512 KiB stack
tests/read.rs          # the shared JSON reader and its refusals
tests/encode.rs        # serde data model mapping, event API and refusals
tests/value.rs         # serde_json::Value encoding and drop_value (`serde_json` feature)
tests/derive.rs        # #[derive(FixedShape)]; a recursive type fails with E0391
tests/memory.rs        # peak heap per shape, writer and reader
tests/drop_value.rs    # drop_value frees everything (counting allocator; `serde_json` feature)
benches/               # criterion benchmarks (opt-in; add criterion to dev-deps)
spec/                  # requirements artifacts (from /spec-create-spec)
```
