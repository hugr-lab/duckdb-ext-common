# Specs

One **lightweight spec per change** — deliberately not full spec-kit: no plan/tasks machinery, just a
short, honest document so decisions are written down and reviewable.

## Process

1. Before (or alongside) a change, create `specs/NNN-slug/spec.md` from `TEMPLATE.md` (`NNN` = next
   zero-padded number, `slug` = short kebab-case).
2. A change that spans repositories is specced on both sides: the part landing here in a spec here,
   the consumer's part in the consumer's repository, each referencing the other.
3. Keep the spec current; set `Status: implemented` when it lands; reference it in the commit/PR.
4. Supersede, don't rewrite: a reversed decision gets a new spec, the old one `superseded by NNN`.

Research and thinking-out-loud live in the local, gitignored `design/` folder.

## Index

| Spec | Title | Status |
| --- | --- | --- |
| [001](001-charter/spec.md) | the charter — what this repository is, and the rules everything in it follows | accepted |
| [002](002-acl-migration/spec.md) | the duckdb-acl migration — the audit contract and the OIDC core arrive | implemented |
| [003](003-oidc-auth-code/spec.md) | the OIDC core for people — authorization code + PKCE, loopback redirect; the TLS gate fixed | implemented |
| [004](004-oidc-token-exchange/spec.md) | the OIDC core exchanges tokens — RFC 8693 token exchange, Entra On-Behalf-Of | implemented |
| [005](005-acl-connection/spec.md) | the acl_connection contract — whose session a statement runs under, and session open/close | implemented |
| [006](006-exchange-refresh/spec.md) | token exchange that keeps a refresh token, when asked (`with_refresh`) | implemented |
| [007](007-publisher-mark/spec.md) | the publisher mark - a consumer can tell acl is publishing sessions (`ACLC` 2) | implemented |
| [008](008-hooks-tresor-audit/spec.md) | the hooks base and tresor's audit contract (`TRSA` 1) | implemented |
| [009](009-audit-gauges-under-lock/spec.md) | the audit gauges read under their lock (no layout change, ACLA stays 2) | implemented |
| [010](010-keychain/spec.md) | the keychain module — a credential in the operating system's own store | implemented |
| [011](011-oidc-revocation-scope/spec.md) | the OIDC core revokes (RFC 7009), and refreshes for another scope | implemented |
| [012](012-oidc-service-identities/spec.md) | the OIDC core for services without a shared secret — private_key_jwt, federated assertions, Azure managed identity, an audience parameter | implemented |
| [013](013-oidc-transport/spec.md) | a consumer's HTTP transport for the OIDC core (tresor in DuckDB-wasm) | implemented |
| [014](014-acl-audit-lineage/spec.md) | `acl_audit` v3 - the lineage kind (duckdb-acl spec 107); charter R7 amended | implemented |
| [015](015-acl-lineage-sources/spec.md) | `acl_lineage_sources` - who names a source in lineage (`ACLS` 1; duckdb-acl spec 112) | implemented |
| [016](016-oidc-ca-bundle/spec.md) | a CA bundle for the OIDC core's built-in client, beside the system's roots (tresor spec 030) | implemented |
| [017](017-device-pkce/spec.md) | PKCE on the device flow, where the issuer advertises S256 (Keycloak with PKCE enforced) | implemented |
| [018](018-oidc-no-builtin/spec.md) | the OIDC core without its built-in client under wasm: no httplib, sockets, threads or OpenSSL | implemented |
| [019](019-assertion-type/spec.md) | a client assertion's type - a JWT-SVID as jwt-spiffe (Keycloak's SPIFFE authentication; tresor spec 046) | implemented |
| [020](020-secret-compute/spec.md) | secret_compute - a secret's storage computes a parameter from the consumer's input; a neutral contract (R6 amended; tresor spec 048, mssql spec 087) | implemented |
| [021](021-acl-statement-trace/spec.md) | the statement's trace on the connection (ACLC 3) and a minted trace on the audit event (ACLA 4) - one trace from acl to tresor-server (duckdb-acl spec 204, tresor spec 054) | accepted |
| [022](022-acl-user-context/spec.md) | the user's context on the connection (ACLC 4) - a service acting for sessions delegates only for a call acl runs in the user's context (duckdb-acl spec 207) | accepted |
| [023](023-acl-actor/spec.md) | who acts for a principal (ACLA 5, ACLC 5, TRSA 2) - a service's pool runs its users' statements; the audit, the published session and the open notice name the pool (duckdb-acl spec 223, tresor spec 061) | implemented |
| [024](024-oidc-ca-bundle-only/spec.md) | a CA bundle alone, without the system's roots - a request that carries a service account's token (duckdb-acl spec 225) | implemented |
| [025](025-session-renewed/spec.md) | a session's token was renewed (ACLC 6) - a service acting for sessions gets the client's newer token (duckdb-acl spec 229) | implemented |
| [026](026-lineage-functions/spec.md) | the functions a lineage edge goes through (ACLA 6) - sum, or an extension's own (duckdb-acl spec 262) | implemented |
