---
id: FR-001
title: "Admit native canonical reader and document-writer work"
type: FR
---
# FR-001: Admit native canonical reader and document-writer work

## Description

The filament-canonical reader and document encoder shall admit caller-owned work
and actual initialized data at their existing native operation sites, while
continuing to use the existing parser, document representation, encoder, and
caller-owned sink.

## Inputs

- JSON bytes and the existing input-byte limit.
- A caller-owned admission control shared by native read, document traversal,
  and writer operations.
- The existing sink and canonical byte limit for writer operations.

## Outputs

- The same native `Document`, canonical output, or typed refusal as the
  corresponding legacy operation when all admission events are permitted.
- The original caller refusal or cancellation at the first denied event, with
  the caller's already-consumed event prefix preserved and no partial document
  publication.

## Behavior

- The shared reader shall request caller admission before each reached unit of
  lexical, grammar, numeric, duplicate-name, traversal, and comparison work;
  an input-length estimate shall not replace admission at the native owner.
- The shared reader, document, and writer owners shall request admission for
  the actual initialized length of strings, arena/index entries, scratch,
  traversal tasks, and output buffers before initializing those bytes or
  entries. Those owners shall report initialized length separately from
  reserved capacity, including initialization within existing spare capacity.
- Each such owner shall request admission for the initialized length before it
  requests physical capacity or allocates for that initialization, so a caller
  that refuses the initialization sees no corresponding capacity request or
  allocation. An initialization served by one allocation (a decoded name, an
  error path, a batch of index rows) is admitted once for its whole length
  before that allocation, even when a later work refusal in the write of that
  allocation stops it before every byte is written: the admitted length is
  the length the allocation was made for. Moving, replacing or sorting cells
  that are already initialized is not initialized again.
- Existing physical reservation requests shall remain distinct from work and
  initialized-data requests. An allocator failure shall remain distinct from
  a caller refusal and retain its existing requested-capacity information.
- A refusal or cancellation shall stop the current operation before the
  corresponding work or initialization and before every later event or action.
  Failed operations shall not publish a partial document or certify partial
  canonical output.
- Encoding a native document shall traverse that document through the existing
  writer and its original caller-owned sink. The operation shall not substitute
  a parser, encoder, returned byte vector, or sink.
- Existing entrypoints shall use the same native owners with permitting
  admission and retain their established grammar, canonical bytes, typed and
  located refusals, first-denial order, limit precedence, and allocation
  behavior.

## Acceptance Criteria

| ID | Criteria | Verification |
|----|----------|--------------|
| FR-001-AC-1 | When every admission event is permitted, controlled and legacy reader/encoder paths return identical strict results and canonical bytes for deep and wide inputs, preserve typed and located malformed-input causes, and preserve the existing input and encoded-limit precedence. | Test |
| FR-001-AC-2 | When a caller refuses or cancels at each reached work, initialized-data, or physical-growth event in turn, the operation returns the original caller outcome after the exact already-consumed event prefix, requests no later event, performs no denied or later action, and publishes no partial document or certified output. | Test |
| FR-001-AC-3 | For reader strings, document arena/index rows, and reached scratch data, and for writer tasks and buffers, tests independently establish actual initialized lengths and show that admission occurs before initialization, including initialization within spare capacity; physical capacity requests remain separately observed. | Test |
| FR-001-AC-4 | Encoding an existing native document under one original admission owner traverses the document and writes through the caller's existing writer and sink, preserving native output and refusal order without a substitute parser, encoder, or returned vector. | Demonstration |
| FR-001-AC-5 | Existing entrypoints share the controlled native owners with permitting admission, and tests preserve the distinction between allocation failure, physical capacity refusal, work refusal, initialized-data refusal, and cancellation, including their original causes and requested sizes. | Test |
| FR-001-AC-6 | For every reached reader (growing and exact), document and writer initialization owner (strings, arena and index rows, scratch, traversal tasks, writer state and buffers), a caller ledger that refuses the initialization request sees no earlier physical capacity request for it, at zero, N-1, N and N+1 initialization allowances, with the original refusal, the exact consumed prefix, and no later action; with every event permitted, bytes, strict results, malformed-input location and limit precedence are unchanged, and capacity or allocator refusal stays distinct from logical denial. | Test |

## Dependencies

- The provider contract is consumed by QSL-4013's ModelTransition validation
  and embedding path through the native reader, document encoder, and writer.
- The FSL `Scope::canonical` caller-owned sink remains the consumer's output
  owner; this requirement does not replace that sink.
