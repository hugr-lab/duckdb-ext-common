# Spec 023: who acts for a principal (ACLA 5, ACLC 5, TRSA 2)

- **Status**: implemented (accepted 2026-12-19; tag v0.20.0 on the owner's word)
- **Date**: 2026-12-19
- **Author**: hugr lab (the duckdb-acl session; duckdb-acl spec 223)
- **Consumer side**: duckdb-acl spec 223 (the producer: a service's pool acts for its users); tresor spec 061 (an
  acting session's delegation and caches); acl-otel (renders the actor)

## Summary

A service connected to the platform - an MCP server, a GraphQL interface - keeps a pool of connections and runs its
users' statements over them. duckdb-acl spec 223 makes each such call a statement of the user's: the call declares the
user's token, and acl runs it in a session of the user's that the pool's session opened. The principal is the user's;
the pool's principal acts for it. `Principal` gains `actor`, so everything the principal travels with - an audit
event, the session published on a connection, a session-open notice - says who acts for it.

## Problem

Today a statement has one principal, and a consumer cannot tell a user who connected from a service acting for that
user:
- the audit names the user and never the service. The owner's rule for impersonation is that the audit names the real
  principal (duckdb-acl spec 120.3);
- tresor acts for the session as for any other: it delegates at its open and caches the user's secrets for its life
  (tresor spec 008). A session a pool holds open for its user lives as long as the pool uses it, so tresor needs to
  know such a session to keep nothing of the user's between its calls (tresor spec 061).

## Design

`contracts/acl_principal.hpp`:

```cpp
//! Spec 023: who acts for the principal - the session of a service's pool that runs this principal's statements over
//! its own channel (duckdb-acl spec 223). Empty when the principal acts for itself.
struct Actor {
	string subject;       // the pool principal's subject within its issuer
	string issuer;        // the issuer that vouched for it
	string client;        // the client its token was issued to (azp, else client_id), when the token names one
	vector<string> roles; // the pool principal's roles
	string session;       // the pool session's ops id - never its handle
	bool Empty() const {
		return session.empty();
	}
};

struct Principal {
	...
	string session;
	//! spec 023: who acts for this principal; empty when it acts for itself
	Actor actor;
};
```

`contracts/acl_connection.hpp`:

```cpp
struct AclSessionView {
	...
	bool user_context = false;
	//! spec 023: acl's id of the decided statement this work is part of - the same on every connection the
	//! statement's work runs on (a user call's bind and execution, a scalar call per chunk, a call script);
	//! increasing per instance, never reused; 0 = none
	int64_t statement = 0;
};
```

A consumer that keeps something per statement (tresor spec 061: an acting session's views) keys it by
(`session_id`, `statement`): a query on a user call's connection is not the statement - one statement runs many.

- **ACLA 4 → 5**: `Principal` is a member of `AuditEvent` by value (R4).
- **ACLC 4 → 5**: `Principal` is a member of `AclSessionView` and `SessionOpenInfo`; `AclSessionView::statement`.
- No claim value of the actor is carried (R7): who it is, by name.
- Nothing else in either contract changes.

`contracts/tresor_audit.hpp` (tresor's, R6 - changed by tresor spec 061, shipped in the same tag):
- `TresorAuditEvent::actor` - the pool's principal, as `principal` / `user` name one (`subject:<issuer>|<sub>`), and `actor_session` - the pool session's
  ops id; both empty off an acting session.
- **TRSA 1 → 2**.

### What it means

- acl sets `actor` only on a statement a pool's call runs as its user, and on the record acl keeps for that user of
  the pool session (duckdb-acl spec 223: an **acting session** - a session record with no connection of its own),
  from the pool session it verified - never from a value a client wrote. Its audit events, the session view
  published for the statement (on the pool's connection, and on a user call's connection - ACLC 4's
  `user_context`), and the record's open notice to the observers carry it.
- A consumer reads `principal.actor.Empty()`: empty - the principal's own session, as before; set - a session a pool
  acts in.
- **tresor** (spec 061): delegation as for the user's own session (the observer gets the user's token at the open);
  nothing fetched for the session served to another statement (keyed by `statement`); its audit names the actor.
- **acl-otel**: the actor's attributes on the audit records (`acl.actor.subject`, `.issuer`, `.client`, `.session`);
  the lineage identity facet stays the principal's.

## Compatibility

Checked against duckdb `v2.0.1`. Ships in tag **v0.20.0** (ACLA 5, ACLC 5, TRSA 2). A consumer built for ACLA 4 /
ACLC 4 / TRSA 1 refuses the new stamps through `Reach`, and the other way round. So duckdb-acl, tresor and acl-otel re-pin to v0.20.0 the same day, and
hugr-node takes all three together (it compares the headers byte for byte).

## Testing

`scripts/check_headers.sh` compiles both headers standalone. The semantics are the consumers':
- duckdb-acl: an acting session's statement events, published view and open notice carry the actor; an own session's
  carry none;
- tresor: an acting session delegates and serves nothing across statements;
- acl-otel: the attributes on a record of an acting session, none on an own session's.

## Alternatives considered

- **A field on each of `AuditEvent`, `AclSessionView` and `SessionOpenInfo`**: three places to fill, three to forget.
  `Principal` is what travels; the actor belongs to it.
- **The actor as a nested `Principal`**: recursive, and the actor's claims are nobody's business - its name and roles
  say who acted.
- **A flag (`acting = true`)**: enough for tresor's caches, not for the audit, which must name who acted.

## Follow-ups

- tresor-server's delegation request names only the node's client and the user; naming the pool too is a protocol
  change there, if its audit needs it.
