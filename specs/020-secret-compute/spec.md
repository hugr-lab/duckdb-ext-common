# Spec 020: secret_compute - a secret's storage computes a parameter from the consumer's input

- **Status**: draft
- **Date**: 2026-11-28
- **Author**: hugr lab
- **Consumer side**: tresor spec 048 (the first provider: a mint at its secrets service); mssql-extension spec 087
  (the first consumer: the unwrap of a backup's content key)

## Summary

`contracts/secret_compute.hpp`, a new contract that is **storage-neutral**: a secret storage registered with DuckDB's
secret manager may compute one of a secret's parameters from bytes the consumer hands it, and a consumer asks the
storage a secret came from without knowing which extension that is. DuckDB's secret manager has no such call, and
this does not change DuckDB: the contract sits beside it, in its terms - a storage's name, a secret's name, a param,
an input. It is owned by this repository (an amendment to R6), not by a producer, since any storage may provide it
and any extension consume it.

## Problem

mssql-extension reads SQL Server backups written `WITH ENCRYPTION`. Each carries its content key wrapped by a
certificate's RSA key; the owner's rule (2026-11-28) is that the private key never leaves the secrets service, and
that mssql works only with DuckDB's secret manager - it knows nothing of tresor, and must not. A secret found through
the secret manager therefore holds no key, and mssql needs one call: "compute `unwrap` of this secret from these
bytes". Nothing in DuckDB or here offers it.

## Design

### The objects

Per DatabaseInstance, in the ObjectCache under `secret_compute` (R2), created by either side with `GetOrCreate`:

```cpp
namespace duckdb {
namespace secret_compute {

struct SecretComputeContract {
	static constexpr int32_t MAGIC = 0x53434D50; // "SCMP"
	static constexpr int32_t VERSION = 1;
};

//! The value a param holds in the secret when its storage computes it (not redacted, holds nothing).
static constexpr const char *MARKER = "computed";

//! The computed bytes, zeroed when destroyed or reassigned.
struct ComputedValue {
	string value;
	int64_t reusable_until = 0; // unix seconds; 0 = for the statement that asked only
	~ComputedValue();           // inline: wipes value
	void Clear();
};

enum class ComputeErrorKind : uint8_t { NONE, DENIED, INVALID_INPUT, NOT_COMPUTED, UNAVAILABLE };

struct ComputeError {
	ComputeErrorKind kind = ComputeErrorKind::NONE;
	string message; // for people; never the input or a computed byte
};

//! What a storage implements (in its own image; called through the vtable, R1).
class SecretComputeProvider {
public:
	virtual ~SecretComputeProvider() = default;
	//! Never throws: every failure is false with `error` set.
	virtual bool Compute(ClientContext &context, const string &storage, const string &secret, const string &param,
	                     const string &input, ComputedValue &out, ComputeError &error) noexcept = 0;
};

class SecretCompute : public ObjectCacheEntry {
public:
	int32_t contract_magic = SecretComputeContract::MAGIC;
	int32_t contract_version = SecretComputeContract::VERSION;

	static string ObjectType(); // "secret_compute"
	static shared_ptr<SecretCompute> Reach(ObjectCache &cache, string &why);

	//! A storage's extension: provide for the storage it registered under `storage` (case-insensitive, as the
	//! secret manager compares storage names). False when another provider holds the name.
	bool Provide(const string &storage, shared_ptr<SecretComputeProvider> provider);
	//! The consumer: hand the call to the provider of `storage`. False with NOT_COMPUTED when none provides.
	bool Compute(ClientContext &context, const string &storage, const string &secret, const string &param,
	             const string &input, ComputedValue &out, ComputeError &error);
};

} // namespace secret_compute
} // namespace duckdb
```

- **Routing** is by the storage the secret manager names for the secret (the entry's `storage_mode`). A consumer
  passes it as it found the secret (`LookupSecret`'s match, `GetSecretByName(name, storage)`); several storages of one
  provider (tresor's `corp` and `lab`) are separate names, each routed to its own.
- **Provide, never withdraw.** DuckDB cannot remove a secret storage, so a provision lives as long as the instance; a
  storage not serving now answers `NOT_COMPUTED` itself. `Provide` refuses a name already provided: only the
  extension that registered a storage provides for it.
- **Locking**: the registry's mutex guards the map only; `Compute` copies the provider's `shared_ptr` under it and
  calls the provider without it. Calls are concurrent, from any thread, with the statement's `ClientContext`.
- **No exception crosses** (R1, R2: the images' exception types are not each other's). The provider's `Compute` is
  `noexcept` and catches everything; the consumer turns a `ComputeError` into its own exception.
  - `DENIED`: the caller may not use the secret.
  - `INVALID_INPUT`: the input does not compute, one message for every cause (no oracle).
  - `NOT_COMPUTED`: the param is not computed, the storage provides none, or does not serve now.
  - `UNAVAILABLE`: what computes it cannot be reached now; may succeed later.
- **The value** is secret material: a provider never logs it, and `ComputedValue` wipes it. The consumer keeps it for
  the statement that asked, and beyond it no longer than `reusable_until`.
- A mismatch: `Reach` returns null with the reason (R3). A consumer then fails closed - a param marked `computed` with
  no contract, or no provider, is an error, never a fall back to anything else. A provider whose `Reach` fails keeps
  its own storage working for lookups and reports that it computes nothing.

### The charter (R6)

R6 gains: "A **neutral** contract - one no producer owns, any extension may provide or consume (`secret_*`) -
belongs to this repository and changes only through a spec here, as `hooks/`." The contracts README and CLAUDE.md
list `secret_*.hpp` beside `acl_*`, `tresor_*`, `mirror_*`. Namespace `duckdb::secret_compute`.

## Compatibility

- New contract, version 1; no other contract changes. `oidc/` is unchanged, so duckdb-acl need not take the tag for
  hugr-node's header check.
- Tag v0.17.0. tresor (provider) and mssql-extension (consumer) take it; anyone else may stay on v0.16.0.
- Checked against duckdb `v2.0.0` (d54cbbe), as the consumers build.

## Testing

- `scripts/check_headers.sh`: the header alone, `-fsyntax-only`.
- A unit test under `hooks/test` style: Reach from both sides in either order; a stamped mismatch; `Provide` twice
  under one name (case differing too); `Compute` with no provider (`NOT_COMPUTED`); concurrent `Compute` while a
  second storage is provided; `ComputedValue` zeroed on destruction and on `Clear`.
- End to end in tresor (spec 048): a test-only consumer extension that knows nothing of tresor, built and loaded
  separately, so the call crosses two images.
