# Spec 022: the user's context on the connection

- **Status**: accepted
- **Date**: 2026-12-10
- **Author**: hugr lab (the duckdb-acl session; duckdb-acl spec 207, accepted by the owner 2026-12-10)
- **Consumer side**: duckdb-acl spec 207 (the producer); tresor (reads it: delegation only in the user's context)

## Summary

`acl_connection` (ACLC 4) says, with the session it publishes, whether the running statement is in the user's
context: `AclSessionView::user_context`. A service acting for sessions resolves the session's own secrets only there,
and the node's everywhere else.

## Problem

acl publishes a session on the connection of every statement that runs under one (spec 005), and tresor, acting for
sessions, answers every secret lookup there through a delegation grant - the user's secrets. A session's statement
also reads what only the node may read: DuckLake's data files, whose secret is the node's. Under delegation that
lookup is the user's, so the user needs a grant of the node's secret in the secrets service besides the one in acl,
and without it the read fails. Whose secrets a lookup takes depends on the call, not on the session.

duckdb-acl spec 207 makes the user's context an explicit, narrow place: a call it runs on a connection of its own,
bound to the reader's session. The session stays published on the session's own connections - the service still
needs to know who runs a statement (its own calls, the owner of a secret a user creates, its audit) - so the session
alone can no longer mean "delegate".

## Design

`contracts/acl_connection.hpp`:
- `AclSessionView::user_context` (bool, default false): true only for a statement on a connection acl made for a
  call in the user's context (duckdb-acl spec 207); false on a door's connection, a gateway's, a session's.
- A layout change of `AclSessionView`: `AclConnectionContract::VERSION` = 4 (R4).

A service acting for sessions reads it with the session: `user_context` true - the user's secrets (tresor: a
delegation grant, never the node's in its place); false - the node's own, as with no session. Outside an acl node
nothing is published and nothing changes.

## Enforcement

- The flag is acl's to set and is set only on its own connections; no statement, door or gateway sets it.
- It narrows, never widens: a consumer that ignores it (an older rule, "a session, so delegate") delegates on more
  connections, not fewer - which is the behaviour this spec ends.

## Coupling

A consumer built for ACLC 3 refuses an ACLC 4 connection state through `Reach`, and the other way round. So acl,
tresor and acl-otel re-pin to this tag the same day, and hugr-node takes all three together (it compares the headers
byte for byte).

## Tests

`scripts/check_headers.sh` compiles the header standalone against the pinned duckdb. The semantics are tested by the
consumers:
- duckdb-acl: a session's connection publishes `user_context` false, a call's connection true;
- tresor: delegation where it is true, the node's secrets where it is false, with a session published.
