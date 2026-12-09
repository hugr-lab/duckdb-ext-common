# Spec 021: the statement's trace on the connection, and a minted trace on the audit event

- **Status**: accepted
- **Date**: 2026-12-09
- **Author**: hugr lab (the duckdb-acl session; duckdb-acl spec 204, accepted by the owner 2026-12-09)
- **Consumer side**: duckdb-acl spec 204 (the producer of both contracts); tresor spec 054 (reads the trace); acl-otel
  (reads the mark)

## Summary

Two contracts change in one tag:
- `acl_connection` (ACLC 3) publishes the running statement's trace context on the connection, with or without a
  session (`AclStatementTrace`, `PublishTrace` / `CurrentTrace`).
- `acl_audit` (ACLA 4) marks a trace acl minted itself (`AuditEvent::trace_minted`).

Together they let one OTel trace run from a statement through acl to tresor and tresor-server, also for work the
node does as itself.

## Problem

tresor sends a statement's `traceparent` to tresor-server only when it reads an acl session on the connection
(`AclSessionView`). The node's own work for a statement has no session view, so its calls carry no trace. That covers
duckdb-acl spec 192's addendum (a native user written and granted by the node, as itself) and a gateway's prefixed
statements. tresor-server's audit then cannot be joined to acl's event for the statement that caused the write.

## Design

`contracts/acl_connection.hpp`:
- `struct AclStatementTrace { string traceparent; string correlation_id; bool minted = false; }`. `traceparent` is W3C
  version 00, well-formed as acl checked it. `minted` means acl made it because the caller sent none: random ids,
  flags 00.
- `AclConnection::PublishTrace(AclStatementTrace)`: acl's, at the statement's QueryBegin, and around acl's own work for
  that statement on an internal connection.
- `bool AclConnection::CurrentTrace(AclStatementTrace &out) const`: anyone's; false when nothing is published.
- `Withdraw()` takes the trace away with the session, so a shared connection never shows one statement's trace to the
  next.
- `AclSessionView::traceparent` / `correlation_id` stay. acl fills them with the same effective trace.
- A layout change of `AclConnection`: `AclConnectionContract::VERSION` = 3 (R4).

`contracts/acl_audit.hpp`:
- `AuditEvent::trace_minted`: true when `traceparent` is the one acl minted. acl-otel then keeps such a trace as not
  the caller's: no span under `linked`; under `all`, a root on the minted id.
- A layout change: `AuditHooks::CONTRACT_VERSION` = 4.

## Enforcement

- The trace is no credential and carries no identity: no claim value, handle or statement text (R7 holds for the audit
  field; the connection contract's stricter rule holds unchanged).
- A reader sends the trace on (tresor: the `traceparent` header and its own event) and grants nothing on it. acl
  validates what it takes and publishes, and readers validate again.

## Coupling

A consumer built for ACLC 2 refuses an ACLC 3 connection state through `Reach`, and the other way round. tresor then
refuses every call made for a statement on that connection, the node's own included. So acl, tresor and acl-otel
re-pin to this tag the same day, and hugr-node takes all three together (it compares the headers byte for byte).

## Tests

`scripts/check_headers.sh` compiles both headers standalone against the pinned duckdb. There is no header-only test of
the object: `AclSessionView`'s principal holds duckdb's case-insensitive map, which needs libduckdb to link. The
semantics are tested by the consumers:
- duckdb-acl: a trace published with and without a session, carried onto the internal connection, withdrawn at
  QueryEnd, minted and marked;
- tresor: its stub publishes a trace with no session, and the header and the event carry it.
