# Spec 020: secret_compute - a secret's storage computes a parameter from the consumer's input

- **Status**: implemented (2026-11-28, v0.17.0)
- **Date**: 2026-11-28
- **Author**: hugr lab
- **Consumer side**: tresor spec 048 (the first provider: a mint at its secrets service); mssql-extension spec 087
  (the first consumer: the unwrap of a backup's content key)

## Summary

`contracts/secret_compute.hpp`, a new contract that is **storage-neutral**: a secret storage registered with DuckDB's
secret manager may compute one of a secret's parameters from bytes the consumer hands it, and a consumer asks the
storage a secret came from without knowing which extension that is. DuckDB's secret manager has no such call, and
this does not change DuckDB: the contract sits beside it, in its terms - a storage, a secret, a param, an input. It is
owned by this repository (an amendment to R6), not by a producer, since any storage may provide it and any extension
consume it.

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

//! Whether a param's value is the service's reference to `operation` (lower case), `mint+<operation>://...`.
inline bool IsComputed(const string &value, const string &operation);

//! What the consumer asks. Its own memory, read by the provider during the call only.
struct ComputeRequest {
	string storage; // the secret entry's storage_mode, as the secret manager names the storage
	string secret;  // the secret's name, as that storage holds it
	string param;   // the param that holds the reference ("private_key")
	string input;   // bytes
	unordered_map<string, string> context; // the operation's own keys ("thumbprint"); not secret
	string operation; // the operation the consumer expects ("unwrap"); another named: NOT_COMPUTED. Empty: the value's
};

//! The computed bytes: inline (no heap block crosses the images), non-copyable, wiped (a volatile write) when
//! destroyed or cleared.
class ComputedValue {
public:
	static constexpr idx_t CAPACITY = 512;
	ComputedValue(); // zeroed
	ComputedValue(const ComputedValue &) = delete;
	ComputedValue &operator=(const ComputedValue &) = delete;
	~ComputedValue(); // Clear()
	bool Set(const_data_ptr_t data, idx_t size); // false when size > CAPACITY (nothing kept)
	const_data_ptr_t Data() const;
	idx_t Size() const;
	void Clear();

private:
	data_t bytes[CAPACITY];
	idx_t size = 0;
};

enum class ComputeErrorKind : uint8_t { NONE, DENIED, INVALID_INPUT, NOT_COMPUTED, UNAVAILABLE, FAILED };

//! Why a call failed. The message is inline too, truncated; never the input or a computed byte.
struct ComputeError {
	static constexpr idx_t CAPACITY = 512;
	ComputeErrorKind kind = ComputeErrorKind::NONE;
	void Set(ComputeErrorKind kind, const string &message);
	void Set(ComputeErrorKind kind, const char *message) noexcept; // allocates nothing; cut on a UTF-8 boundary
	string Message() const; // built in the caller's image
private:
	char message[CAPACITY] = {};
};

//! What a storage implements (in its own image; called through the vtable, R1). Never throws.
class SecretComputeProvider {
public:
	virtual ~SecretComputeProvider() = default;
	virtual bool Compute(ClientContext &context, const ComputeRequest &request, ComputedValue &out,
	                     ComputeError &error) noexcept = 0;
};

class SecretCompute : public ObjectCacheEntry {
public:
	int32_t contract_magic = SecretComputeContract::MAGIC;
	int32_t contract_version = SecretComputeContract::VERSION;

	static string ObjectType(); // "secret_compute"
	string GetObjectType() override;
	optional_idx GetEstimatedCacheMemory() const override; // optional_idx(): never evicted
	static shared_ptr<SecretCompute> Reach(ObjectCache &cache, string &why);
	static shared_ptr<SecretCompute> Checked(shared_ptr<SecretCompute> registry, string &why); // Reach's check

	//! Virtual, as the destructor: every call runs the code of the image that created the registry, so its map is
	//! allocated and freed by one image only (a Windows build links its runtime statically).
	~SecretCompute() override;
	//! A storage's extension, before it registers the storage `name` with the secret manager: provide for it.
	//! False when the name is provided already, or the provider is null.
	virtual bool Provide(const string &name, shared_ptr<SecretComputeProvider> provider) noexcept;
	//! The consumer. False with `error` set: NOT_COMPUTED when no provider holds the storage; FAILED when the
	//! provider says it computed but left the value empty.
	virtual bool Compute(ClientContext &context, const ComputeRequest &request, ComputedValue &out,
	                     ComputeError &error) noexcept;
};

} // namespace secret_compute
} // namespace duckdb
```

- **Never evicted.** `GetEstimatedCacheMemory()` returns `optional_idx()`, so the ObjectCache's LRU never drops the
  registry (and its provisions with it), as acl_connection's `AclSessionHooks`.
- **Routing**: by `request.storage` (the name, compared case-insensitively as the secret manager does). Several
  storages of one provider (tresor's `corp` and `lab`) are separate names, each routed to its own.
- **A name has one provider, and its storage exists only with it.** `Provide` is first-come and refuses a name
  already provided; an extension provides for a storage before it registers it with the secret manager and does not
  register it when refused (tresor: the ATTACH fails). So a storage of that extension exists under a name only if its
  provision does, and no other provider can hold that name. (The secret manager's storages by name are private API on
  2.0, so the registry cannot compare the storage itself; and an extension is native code in the process, trusted as
  such - the rule guards against mistakes, not against an extension that means harm.) A provision whose storage then
  fails to register (a name the secret manager already holds) answers `NOT_COMPUTED`: its provider serves no such
  storage.
- **Provide, never withdraw.** DuckDB cannot remove a secret storage, so a provision lives as long as the instance; a
  storage not serving now answers `NOT_COMPUTED` itself.
- **Locking**: the registry's mutex guards the map only; `Compute` copies the provider's `shared_ptr` under it and
  calls the provider without it. Calls are concurrent, from any thread.
- **The running statement's context.** A consumer calls `Compute` while its statement runs (a scan's bind or init, on
  DuckDB's worker threads), with that statement's `ClientContext`; a provider refuses (`DENIED`) a call on a context
  with no query running, since whom it computes for is the statement's caller. On 2.0:
  `context.transaction.HasActiveTransaction() && context.transaction.GetActiveQuery() != MAXIMUM_QUERY_ID` (an
  active transaction alone stays between the statements of a `BEGIN`).
- **No exception crosses** (R1, R2: the images' exception types are not each other's). The provider is `noexcept`
  and catches everything; the consumer turns a `ComputeError` into its own exception:
  - `DENIED`: the caller may not use the secret (or no statement runs);
  - `INVALID_INPUT`: the input or context does not compute - one message for every cause (no oracle);
  - `NOT_COMPUTED`: the param is not computed, the storage provides none, or does not serve now;
  - `UNAVAILABLE`: what computes it cannot be reached now; may succeed later;
  - `FAILED`: it will not work until an operator acts (the service refuses lastingly, or fails).
- **No heap block crosses the images.** The request is the consumer's memory, read during the call; the value and the
  error message are inline buffers in objects the consumer owns; the registry's own map is touched only by the code
  of the image that created it (its methods and destructor are virtual), and the provider's `shared_ptr` control
  block is the provider's image's (it deletes through its own deleter). (A Windows build links its runtime
  statically: a block allocated by one image must not be freed by another.)
- **The value** is secret material: a provider never logs it. A consumer reuses it only within a scope it checks for
  each caller: without a check, for the statement that asked (reuse across statements is the provider's, which tells
  callers apart); with one - in every statement, in its context, the caller still sees the secret through the secret
  manager - within the scope it checks (mssql: an opened backup).
- A mismatch: `Reach` returns null with the reason (R3). A consumer then fails closed - a param marked `computed` with
  no contract, or no provider, is an error, never a fall back to anything else. A provider whose `Reach` fails keeps
  its storage working for lookups and reports that it computes nothing (it holds no provision then: the one case where
  its storage exists without one).

### The charter (R6)

R6 gains: "A **neutral** contract - one no producer owns, any extension may provide or consume (`secret_*`) -
belongs to this repository and changes only through a spec here, as `hooks/`." The contracts README and CLAUDE.md
list `secret_*.hpp` beside `acl_*`, `tresor_*`, `mirror_*`. Namespace `duckdb::secret_compute`.

## Amended before any release (2026-11-28)

The separate marker `MARKER = "computed"` is gone. A param its storage computes keeps the service's own reference as
its value: the reference to the operation that computes it, `mint+<operation>://...` - a backup key's
`private_key = 'mint+unwrap://...'` (tresor specs/050) - and `IsComputed(value, "unwrap")` tells a consumer so. The
consumer asks for the operation it expects, so a generated param's reference (`mint+login://...`, resolved by the
service) never reads as it.
- A secret read back and written again keeps the reference, so the marker can no longer replace it.
- There is nothing for a service or a client to refuse by value.

No extension had released against v0.17.0, so the tag moved to this commit instead of a new version. The contract's
stamp (`SCMP`, version 1) is unchanged.

## Compatibility

- New contract, version 1; no other contract changes. `oidc/` is unchanged, so duckdb-acl need not take the tag for
  hugr-node's header check.
- Tag v0.17.0, with its `docs/compatibility.md` rows (`secret_compute`, `SCMP`, 1, this repository; the others
  unchanged). tresor (provider) and mssql-extension (consumer) take it; anyone else may stay on v0.16.0.
- Checked against duckdb `v2.0.0` (d54cbbe), as the consumers build: `ObjectCacheEntry`'s `GetObjectType` and
  `GetEstimatedCacheMemory` (both pure virtual there).

## Testing

- `scripts/check_headers.sh`: the header alone, `-fsyntax-only`.
- `contracts/test/test_secret_compute.cpp` (`scripts/test_contracts.sh`; CI plain, under TSan and under
  ASan+UBSan): Reach from both sides in either order, another object under the key; a stamped mismatch
  (`Checked`); `Provide` twice under one name (case differing too), a null provider; routing; `Compute` with no
  provider (`NOT_COMPUTED`, the value cleared), a provider's refusal passed as is, a provider failing without a
  kind (`FAILED`); concurrent `Compute` while other storages are provided; `ComputedValue` at and over capacity,
  zeroed on destruction and on `Clear`; `ComputeError`'s message truncated within its buffer. Header-only, as the
  hooks test: no duckdb library is linked - a never-evicted entry never touches the cache's buffer pool, and the
  registry hands the context to the provider untouched, so both are references to storage nothing reads (the few
  out-of-line pieces the templates name are defined in the test, aborting).
- End to end in tresor (spec 048): a test-only consumer extension that knows nothing of tresor, built and loaded
  separately, so the call crosses two images.
