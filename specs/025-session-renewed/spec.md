# Spec 025: a session's token was renewed (ACLC 6)

- **Status**: draft
- **Date**: 2026-12-22
- **Author**: hugr lab (the duckdb-acl session; the direction approved by the owner 2026-12-22)
- **Consumer side**: duckdb-acl spec 229 (the producer); tresor (reads it: a grant for the renewed token)

## Summary

`SessionObserver` hears that an open session's client now holds a newer token: `OnSessionRenewed(info, access_token)`,
with the verified token by reference, valid only during the call, as at the open.

## Problem

`OnSessionOpen` is the only moment a token crosses to an observer. A service acting for sessions makes its delegation
grant from it, and the grant ends with that token. A session outlives its first token: duckdb-acl judges `exp` only when
the session opens (its spec 059), and a Flight client sends its renewed token on every call. Nobody tells the service.

Seen live (hugr-platform spec 033, Entra, 2026-12-22): a session opened at 10:55 got a grant to 11:41. At 12:31 it still
ran `SELECT 1`, and its read of the user's storage was refused: there was no grant left to find the user's secret with.

## Design

`contracts/acl_connection.hpp`:

- `virtual void OnSessionRenewed(const SessionOpenInfo &info, const string &access_token)`, a no-op by default.
  - `info` is the session's own: the same `session_id`, principal, door and `opened_at`; `expires_at` and
    `token_issuer` are the renewed token's.
  - acl calls it only for a token it verified in full, `exp` included, of the very principal the session has (issuer,
    subject, roles, claims), whose `exp` is later than that of the last token it announced for the session.
  - Order: after the session's `OnSessionOpen`, before its `OnSessionClose`; one session's renewals one after another,
    each later than the one before.
  - On the thread of the client's call, which waits: return promptly, never fail the call (an exception is counted and
    dropped).
- The observer's virtual table changes: `AclConnectionContract::VERSION` = 6 (R4). `acl_audit`, `acl_principal` and
  `tresor_audit` do not change.

What a consumer that keeps something made from the old token does: makes the new thing first, then drops the old; what
it holds stays in use meanwhile.

## Enforcement

- The rule of the open holds: the token crosses by reference during the call, acl keeps none, no event carries it.
- It widens nothing: the same principal, and a token the client could open a session with at that moment. Another
  principal's token on the connection is a new session (`OnSessionClose`, `OnSessionOpen`), never a renewal.
- An expired token that a client keeps sending is not announced.

## Coupling

A consumer built for ACLC 5 refuses an ACLC 6 registry through `Reach`, and the other way round. duckdb-acl, tresor and
acl-otel re-pin to this tag together, and hugr-node takes the three at once (it compares the headers byte for byte).
acl-otel uses none of this; its pin moves for the comparison alone.

## Tests

`contracts/test/test_acl_connection.cpp`: an observer written for the open and the close alone still compiles and hears
a renewal as a no-op; one that overrides it gets the session's info and the token; a registry stamped with version 5 is
refused. The semantics (who is announced, the order) are duckdb-acl's tests, the grant's are tresor's.

## Alternatives

- **The service renews by itself** (a refresh token of the exchange): the service would keep a user's long-lived
  credential for every session, whether the client is still there or not.
- **The token on `AclSessionView`**: it would lie on the connection for a whole statement, readable by any extension.
- **Close and open the session again**: loses `USE`, settings and temporary tables for a token nobody was asked about.
