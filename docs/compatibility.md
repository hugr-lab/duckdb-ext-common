# Compatibility

Per tag, the version of every contract it carries, and the duckdb lines its headers were checked
against. Runtime compatibility between two extensions is decided by the contract stamps (charter R3),
not by the tag — two extensions built from different tags interoperate as long as every contract they
share has the same `CONTRACT_VERSION` in both.

| Tag | Contract | Magic | Version | Producer | Checked against |
| --- | --- | --- | --- | --- | --- |
| v0.1.0 | `acl_audit` (`contracts/acl_audit.hpp` + `acl_principal.hpp`) | `ACLA` | 2 | duckdb-acl | `v2.0-cyanoptera` (spec 002) |
| v0.2.0 | `acl_audit` (unchanged) | `ACLA` | 2 | duckdb-acl | `v2.0-cyanoptera` (spec 003: `oidc/` only - the browser flow, the TLS gate fixed) |
| v0.3.0 | `acl_audit` (unchanged) | `ACLA` | 2 | duckdb-acl | `v2.0-cyanoptera` (spec 004: `oidc/` only - token exchange, On-Behalf-Of) |
| v0.4.0 | `acl_audit` (unchanged) | `ACLA` | 2 | duckdb-acl | `v2.0-cyanoptera` |
| v0.4.0 | `acl_connection` (`contracts/acl_connection.hpp`, new) | `ACLC` | 1 | duckdb-acl | `v2.0-cyanoptera` (spec 005) |
| v0.5.0 | `acl_audit` (unchanged) | `ACLA` | 2 | duckdb-acl | `v2.0-cyanoptera` (spec 006: `oidc/` only - token exchange with a refresh token, when asked) |
| v0.5.0 | `acl_connection` (unchanged) | `ACLC` | 1 | duckdb-acl | `v2.0-cyanoptera` |
| v0.6.0 | `acl_audit` (unchanged) | `ACLA` | 2 | duckdb-acl | `v2.0-cyanoptera` |
| v0.6.0 | `acl_connection` | `ACLC` | 2 | duckdb-acl | `v2.0-cyanoptera` (spec 007: the publisher mark on `AclSessionHooks`) |
| v0.7.0 | `acl_audit` (unchanged) | `ACLA` | 2 | duckdb-acl | `v2.0-cyanoptera` |
| v0.7.0 | `acl_connection` (unchanged) | `ACLC` | 2 | duckdb-acl | `v2.0-cyanoptera` |
| v0.7.0 | `tresor_audit` (`contracts/tresor_audit.hpp`, new, on `hooks/ext_hooks.hpp`) | `TRSA` | 1 | tresor | `v2.0-cyanoptera` (spec 008) |
| v0.7.1 | `acl_audit` (spec 009: gauges read under their lock - behaviour, not layout) | `ACLA` | 2 | duckdb-acl | `v2.0-cyanoptera` |
| v0.8.0 | `acl_audit` (unchanged) | `ACLA` | 2 | duckdb-acl | `v2.0-cyanoptera` (spec 010: the `keychain/` module; spec 011: `oidc/` revokes and refreshes for a scope - modules, not contracts) |
| v0.8.0 | `acl_connection` (unchanged) | `ACLC` | 2 | duckdb-acl | `v2.0-cyanoptera` |
| v0.8.0 | `tresor_audit` (unchanged) | `TRSA` | 1 | tresor | `v2.0-cyanoptera` |
| v0.9.0 | `acl_audit` (unchanged) | `ACLA` | 2 | duckdb-acl | `v2.0-cyanoptera` (spec 012: `oidc/` - client assertions, managed identity, an audience parameter; a module, not a contract) |
| v0.9.0 | `acl_connection` (unchanged) | `ACLC` | 2 | duckdb-acl | `v2.0-cyanoptera` |
| v0.9.0 | `tresor_audit` (unchanged) | `TRSA` | 1 | tresor | `v2.0-cyanoptera` |
| v0.11.0 | `acl_audit` | `ACLA` | 3 | duckdb-acl | `v2.0-cyanoptera` (spec 014: the `lineage` kind - `AuditLineage`, `AuditEvent::lineage`, `AuditSink::WantsLineage`; R7 amended) |
| v0.11.0 | `acl_connection` (unchanged) | `ACLC` | 2 | duckdb-acl | `v2.0-cyanoptera` |
| v0.11.0 | `tresor_audit` (unchanged) | `TRSA` | 1 | tresor | `v2.0-cyanoptera` |
| v0.12.0 | `acl_audit` (unchanged) | `ACLA` | 3 | duckdb-acl | `v2.0-cyanoptera` |
| v0.12.0 | `acl_connection` (unchanged) | `ACLC` | 2 | duckdb-acl | `v2.0-cyanoptera` |
| v0.12.0 | `acl_lineage_sources` (`contracts/acl_lineage_sources.hpp`, new) | `ACLS` | 1 | duckdb-acl | `v2.0-cyanoptera` (spec 015: who names a source in lineage) |
| v0.12.0 | `tresor_audit` (unchanged) | `TRSA` | 1 | tresor | `v2.0-cyanoptera` |
| v0.13.0 | `acl_audit` (unchanged) | `ACLA` | 3 | duckdb-acl | `v2.0-cyanoptera` (spec 016: `oidc/` - a CA bundle for the built-in client, beside the system's roots; a module, not a contract) |
| v0.13.0 | `acl_connection` (unchanged) | `ACLC` | 2 | duckdb-acl | `v2.0-cyanoptera` |
| v0.13.0 | `acl_lineage_sources` (unchanged) | `ACLS` | 1 | duckdb-acl | `v2.0-cyanoptera` |
| v0.13.0 | `tresor_audit` (unchanged) | `TRSA` | 1 | tresor | `v2.0-cyanoptera` |
| v0.14.0 | `acl_audit` (unchanged) | `ACLA` | 3 | duckdb-acl | `v2.0.0` (spec 017: `oidc/` - PKCE on the device flow, `DevicePoll` takes the verifier; a module, not a contract) |
| v0.14.0 | `acl_connection` (unchanged) | `ACLC` | 2 | duckdb-acl | `v2.0.0` |
| v0.14.0 | `acl_lineage_sources` (unchanged) | `ACLS` | 1 | duckdb-acl | `v2.0.0` |
| v0.14.0 | `tresor_audit` (unchanged) | `TRSA` | 1 | tresor | `v2.0.0` |
| v0.15.0 | `acl_audit` (unchanged) | `ACLA` | 3 | duckdb-acl | `v2.0.0` (spec 018: `oidc/` - no built-in client under wasm; a module, not a contract, and no header change) |
| v0.15.0 | `acl_connection` (unchanged) | `ACLC` | 2 | duckdb-acl | `v2.0.0` |
| v0.15.0 | `acl_lineage_sources` (unchanged) | `ACLS` | 1 | duckdb-acl | `v2.0.0` |
| v0.15.0 | `tresor_audit` (unchanged) | `TRSA` | 1 | tresor | `v2.0.0` |
| v0.16.0 | `acl_audit` (unchanged) | `ACLA` | 3 | duckdb-acl | `v2.0.0` (spec 019: `oidc/` - `ClientAuth::assertion_type`, a JWT-SVID as jwt-spiffe; a module, not a contract, but `oidc_core.hpp` changes, so duckdb-acl takes this tag with tresor) |
| v0.16.0 | `acl_connection` (unchanged) | `ACLC` | 2 | duckdb-acl | `v2.0.0` |
| v0.16.0 | `acl_lineage_sources` (unchanged) | `ACLS` | 1 | duckdb-acl | `v2.0.0` |
| v0.16.0 | `tresor_audit` (unchanged) | `TRSA` | 1 | tresor | `v2.0.0` |
| v0.17.0 | `acl_audit` (unchanged) | `ACLA` | 3 | duckdb-acl | `v2.0.0` (spec 020: a new neutral contract; `oidc/` unchanged, so duckdb-acl need not take this tag) |
| v0.17.0 | `acl_connection` (unchanged) | `ACLC` | 2 | duckdb-acl | `v2.0.0` |
| v0.17.0 | `acl_lineage_sources` (unchanged) | `ACLS` | 1 | duckdb-acl | `v2.0.0` |
| v0.17.0 | `secret_compute` (`contracts/secret_compute.hpp`, new) | `SCMP` | 1 | this repository (neutral, R6) | `v2.0.0` (spec 020) |
| v0.17.0 | `tresor_audit` (unchanged) | `TRSA` | 1 | tresor | `v2.0.0` |
| v0.18.0 | `acl_audit` | `ACLA` | 4 | duckdb-acl | `v2.0.1` (spec 021: `AuditEvent::trace_minted`) |
| v0.18.0 | `acl_connection` | `ACLC` | 3 | duckdb-acl | `v2.0.1` (spec 021: `AclStatementTrace`, `PublishTrace` / `CurrentTrace`) |
| v0.18.0 | `acl_lineage_sources` (unchanged) | `ACLS` | 1 | duckdb-acl | `v2.0.1` |
| v0.18.0 | `secret_compute` (unchanged) | `SCMP` | 1 | this repository (neutral, R6) | `v2.0.1` |
| v0.18.0 | `tresor_audit` (unchanged) | `TRSA` | 1 | tresor | `v2.0.1` |
| v0.19.0 | `acl_audit` (unchanged) | `ACLA` | 4 | duckdb-acl | `v2.0.1` |
| v0.19.0 | `acl_connection` | `ACLC` | 4 | duckdb-acl | `v2.0.1` (spec 022: `AclSessionView::user_context`) |
| v0.19.0 | `acl_lineage_sources` (unchanged) | `ACLS` | 1 | duckdb-acl | `v2.0.1` |
| v0.19.0 | `secret_compute` (unchanged) | `SCMP` | 1 | this repository (neutral, R6) | `v2.0.1` |
| v0.19.0 | `tresor_audit` (unchanged) | `TRSA` | 1 | tresor | `v2.0.1` |
| v0.20.0 | `acl_audit` | `ACLA` | 5 | duckdb-acl | `v2.0.1` (spec 023: `Principal::actor`) |
| v0.20.0 | `acl_connection` | `ACLC` | 5 | duckdb-acl | `v2.0.1` (spec 023: `Principal::actor`, `AclSessionView::statement`) |
| v0.20.0 | `acl_lineage_sources` (unchanged) | `ACLS` | 1 | duckdb-acl | `v2.0.1` |
| v0.20.0 | `secret_compute` (unchanged) | `SCMP` | 1 | this repository (neutral, R6) | `v2.0.1` |
| v0.20.0 | `tresor_audit` | `TRSA` | 2 | tresor | `v2.0.1` (spec 023 / tresor spec 061: `actor`, `actor_session`) |
| v0.21.0 | `acl_audit` (unchanged) | `ACLA` | 5 | duckdb-acl | `v2.0.1` (spec 024: `oidc/` - `CaTrust::BUNDLE_ONLY`, a CA bundle without the system's roots; a module, not a contract, but `oidc_core.hpp` changes, so duckdb-acl, tresor and acl-otel take this tag together) |
| v0.21.0 | `acl_connection` (unchanged) | `ACLC` | 5 | duckdb-acl | `v2.0.1` |
| v0.21.0 | `acl_lineage_sources` (unchanged) | `ACLS` | 1 | duckdb-acl | `v2.0.1` |
| v0.21.0 | `secret_compute` (unchanged) | `SCMP` | 1 | this repository (neutral, R6) | `v2.0.1` |
| v0.21.0 | `tresor_audit` (unchanged) | `TRSA` | 2 | tresor | `v2.0.1` |
| v0.22.0 | `acl_audit` (unchanged) | `ACLA` | 5 | duckdb-acl | `v2.0.1` |
| v0.22.0 | `acl_connection` | `ACLC` | 6 | duckdb-acl | `v2.0.1` (spec 025: `SessionObserver::OnSessionRenewed`) |
| v0.22.0 | `acl_lineage_sources` (unchanged) | `ACLS` | 1 | duckdb-acl | `v2.0.1` |
| v0.22.0 | `secret_compute` (unchanged) | `SCMP` | 1 | this repository (neutral, R6) | `v2.0.1` |
| v0.22.0 | `tresor_audit` (unchanged) | `TRSA` | 2 | tresor | `v2.0.1` |
| v0.23.0 | `acl_audit` | `ACLA` | 6 | duckdb-acl | `v2.0.1` (spec 026: `AuditLineageEdge::functions`) |
| v0.23.0 | `acl_connection` (unchanged) | `ACLC` | 6 | duckdb-acl | `v2.0.1` |
| v0.23.0 | `acl_lineage_sources` (unchanged) | `ACLS` | 1 | duckdb-acl | `v2.0.1` |
| v0.23.0 | `secret_compute` (unchanged) | `SCMP` | 1 | this repository (neutral, R6) | `v2.0.1` |
| v0.23.0 | `tresor_audit` (unchanged) | `TRSA` | 2 | tresor | `v2.0.1` |
