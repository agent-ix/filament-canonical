---
type: master-requirements
name: quire-canonical
org: agent-ix
component_type: rust-library
implementation_language: rust
standards_alignment:
  - iso-iec-ieee-29148
---
# Master Requirements Specification

## Purpose

This specification owns the QSL-4045 functional contract for original-caller
admission on quire-canonical's native JSON reader, document encoder, and writer.
It does not restate the crate's full RFC 8785 behavior.

## Scope

### In Scope

- Caller admission before native reader and document-encoding work.
- Actual initialized-data admission, distinct from physical capacity.
- Preservation of legacy results, cancellation/refusal ordering, and sink
  ownership on these paths.

### Out of Scope

- QSL-4033 S2–S5 SemanticValue construction, runtime, minting, and object-closure
  provider work.
- New parser or encoder implementations, replacement output sinks, or returned
  byte-vector integration APIs.
- Unrelated canonicalization features, consumer policy, alpha movement, and
  dependency-pin changes.

## System Overview

quire-canonical provides the shared JSON reader, arena-backed `Document`,
canonical writer, and native document re-encoding used by downstream callers.
The owned change is limited to adding admission points within those existing
owners so a downstream caller can fund the work and initialized data reached by
ModelTransition validation and embedding.

## Requirements Architecture

| Requirement | Scope |
|-------------|-------|
| [FR-001](./functional/FR-001-native-canonical-admission.md) | Admit native canonical reader and document-writer work. |

## References

- QSL-4045: quire-canonical caller work and initialized-data admission.
- QSL-4013 S1: native ModelTransition validation and embedding.
- QSL-4033 scope-freeze comment `c717f489-6a9b-4846-9a8b-81627e30c091`.
