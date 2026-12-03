---
id: FR-002
title: "Reuse proof of native canonical writer output"
type: FR
---
# FR-002: Reuse proof of native canonical writer output

## Description

The native canonical writer shall deliver reusable proof of its complete output
under exclusive native payload ownership, so callers can retain and repeatedly
borrow that output for embedding without validating or initializing the source
payload a second time merely to establish its canonical form.

## Inputs

- Events supplied to the existing native writer.
- The original caller's output owner, admission control, cancellation decisions,
  and canonical-byte limit.
- Previously completed native canonical values to embed.

## Outputs

- On successful completion, a proof-bearing canonical value retaining the
  original admitted payload, with immutable borrowing for repeated embedding.
- The existing typed refusal on failure, with no proof of partial output.

## Behavior

- Proof shall arise only from successful completion of the native writer over
  bytes held exclusively by the native output owner. Arbitrary bytes, public
  sink claims, addresses, equality, or guessed provenance shall not establish
  proof.
- The native output owner shall retain and lend completed output without
  parsing, semantically encoding, allocating or copying its payload again merely
  to establish proof.
- The native output owner shall release its payload through the existing
  ownership lifecycle without introducing a second content table.
- The completed native value shall outlive the temporary admission, budget,
  reservation and cancellation borrows and retain the Send and Sync properties
  needed by shared model states.
- The completed native value shall allow consuming conversion back to its
  original byte vector without copying, surrendering the proof on that route.
- Embedding borrowed completed output shall use the existing writer's value
  event and byte-production path. Every actual outgoing write shall still
  perform and admit its original work, storage initialization and physical
  growth under the original caller, including cancellation and first failure.
- Scratch and returned storage shall remain distinct. Initialized length shall
  not be inferred from spare capacity. The feature shall not add an allowance,
  alter existing limits, or replace the parser or encoder.
- Existing untrusted-byte construction and writer entrypoints shall retain
  their canonicalization, protocol and typed refusal behavior.

## Acceptance Criteria

| ID | Criteria | Verification |
|----|----------|--------------|
| FR-002-AC-1 | A native transition-shaped write containing Unicode and escaped text yields reusable proof; repeated borrowed embedding produces the same bytes as the existing owned-value route, without a second source parse, semantic encode or payload initialization for proof, while actual outgoing writes remain observable. | Test |
| FR-002-AC-2 | Retention, borrowing and release preserve the original payload allocation and exclusive ownership across temporary admission borrows, shared immutable use and consuming release to the original vector; no payload clone, second content table, arbitrary-byte constructor or public sink claim can establish proof. | Test |
| FR-002-AC-3 | Zero, exact and one-short output and storage allowances, original caller cancellation and injected physical allocation failures preserve the first cause, spent event prefix, requested physical size and encoded limit; scratch, retained initialization and spare capacity remain distinguishable. | Test |
| FR-002-AC-4 | Malformed and noncanonical untrusted input remains refused and legacy writer and owned-value behavior remains compatible; the native owner can be used with caller-controlled per-write admission without a parser, encoder, certificate shortcut or default allowance. | Test |

## Dependencies

- [FR-001](./FR-001-native-canonical-admission.md) owns admission at existing
  reader, document and writer operation sites. Its initialization-ordering
  criteria remain separate from proof reuse.
- The downstream model-key owner supplies its existing admission and retains
  the native completed payload for product-key embedding.
