# contracts/ — what separately built extensions exchange at runtime

One header per contract, named for its producer: `acl_*.hpp` (duckdb-acl), `tresor_*.hpp` (tresor),
`mirror_*.hpp` (mirror). Each carries its own magic and `CONTRACT_VERSION` (charter R3–R5) and is
owned by its producer (R6): a consumer asks the producer for a change. A neutral contract, `secret_*.hpp`,
has no producer - any extension may provide or consume it - and changes only through a spec here (R6,
spec 020). `test/` holds the contracts' own header-only tests (`scripts/test_contracts.sh`).

Contents (charter, "Initial contents"):

| Header | Producer | Consumers | Arrives with |
| --- | --- | --- | --- |
| `acl_audit.hpp` + `acl_principal.hpp` | duckdb-acl | acl-otel | **spec 002** — moved as is, magic `ACLA`, version 2, no bump; `Principal` is part of the layout |
| `tresor_audit.hpp` | tresor | acl-otel | **spec 008** - magic `TRSA`, version 1, on `hooks/ext_hooks.hpp`: `TresorAuditEvent` (logins, secret lookups, refreshes, management, an acl session's delegation grant; with the statement's trace context) and `TresorAuditHooks` |
| `acl_connection.hpp` | duckdb-acl | tresor | **spec 005** - magic `ACLC`, version 6 (spec 007: the publisher mark; spec 021: the statement's trace; spec 022: the user's context; spec 023: the actor; spec 025: a session's renewed token): `AclConnection` (the session of the running statement, per connection) and `AclSessionHooks` (session open/close observers) |
| `acl_lineage_sources.hpp` | duckdb-acl (asks) | hugr_node (answers) | **spec 015** - magic `ACLS`, version 1: `AclLineageSources`, the registry of `LineageSourceProvider`s that name a source's datasets in lineage (a real address, a federated platform's namespace) |
| `secret_compute.hpp` | neutral (any secret storage provides) | any extension (mssql-extension) | **spec 020** - magic `SCMP`, version 1: `SecretCompute`, the registry of `SecretComputeProvider`s by storage name - a storage computes a secret's param (`IsComputed(value, operation)`: the reference `mint+<operation>://...`) from the consumer's input; inline `ComputedValue`/`ComputeError`, nothing throws across the images |

Namespace: `duckdb::<producer>` (`duckdb::acl`, `duckdb::tresor`); a neutral contract's is its own (`duckdb::secret_compute`).
