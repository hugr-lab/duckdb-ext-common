//===----------------------------------------------------------------------===//
// secret_compute.hpp — a secret's storage computes a parameter from the consumer's input (spec 020)
//
// A secret storage registered with DuckDB's secret manager may hold a parameter it never hands out
// but computes on request - a backup key's `unwrap` of a wrapped content key, the private key staying
// with the secrets service. That param holds, instead of its value, the service's reference to the
// operation that computes it: `private_key = 'mint+unwrap://...'` (IsComputed). A consumer that finds
// such a secret through the secret manager asks the storage the secret came from, by the storage's name,
// without knowing which extension that is:
//
//   string why;
//   auto registry = SecretCompute::Reach(db.GetObjectCache(), why);       // either side, any order
//   // a storage's extension, before it registers the storage `name` (and not at all when refused):
//   if (!registry || !registry->Provide(name, provider)) { ... do not register ... }
//   // a consumer, while its statement runs, with that statement's context:
//   ComputeRequest request {entry.storage_mode, secret_name, "private_key", input, {{"thumbprint", tp}}, "unwrap"};
//   ComputedValue value;   // inline, wiped when destroyed
//   ComputeError error;
//   if (!registry || !registry->Compute(context, request, value, error)) { ... error.kind, error.Message() ... }
//
// Neutral (charter R6): owned by this repository, not by a producer - any storage may provide it, any
// extension consume it. Header-only, reached by name, stamped (R1-R3): the registry carries
// SecretComputeContract::MAGIC ("SCMP") and ::VERSION, and only Reach() hands it out. Bump the version on
// any change to what this header lays out.
//
// Nothing throws across the images and no heap block crosses them (a Windows build links its runtime
// statically): the provider is noexcept; the request is the consumer's memory, read during the call; the
// value and the error message are inline buffers the consumer owns; the registry's map is touched only by
// the code of the image that created it (its methods and destructor are virtual).
//
// The value is secret material: never logged. A consumer reuses it only within a scope it checks for each
// caller - without a check, the statement that asked.
//===----------------------------------------------------------------------===//

#pragma once

#include "duckdb/common/optional_idx.hpp"
#include "duckdb/common/shared_ptr.hpp"
#include "duckdb/common/string.hpp"
#include "duckdb/common/unordered_map.hpp"
#include "duckdb/main/client_context.hpp"
#include "duckdb/storage/object_cache.hpp"

#include <cstdint>
#include <cstring>
#include <mutex>

namespace duckdb {
namespace secret_compute {

//! The magic and version the registry is stamped with (R3).
struct SecretComputeContract {
	static constexpr int32_t MAGIC = 0x53434D50; // "SCMP"
	static constexpr int32_t VERSION = 1;        // 1: spec 020
};

//! Whether a param's value is the service's reference to `operation` (lower case: "unwrap"), which its storage
//! computes: `mint+unwrap://...`. A consumer asks for the operation it expects, so another reference (a generated
//! param's `mint+login://...`, which the service resolves itself) never reads as that one.
inline bool IsComputed(const string &value, const string &operation) {
	auto prefix = "mint+" + operation + "://";
	return !operation.empty() && value.compare(0, prefix.size(), prefix) == 0;
}

//! What the consumer asks. Its own memory, read by the provider during the call only.
struct ComputeRequest {
	//! The secret entry's storage_mode: the storage's name as the secret manager knows it.
	string storage;
	//! The secret's name, as that storage holds it.
	string secret;
	//! The param that holds the reference ("private_key").
	string param;
	//! Bytes.
	string input;
	//! The operation's own keys ("thumbprint"); not secret.
	unordered_map<string, string> context;
	//! The operation the consumer expects ("unwrap"): a storage whose param now names another computes nothing
	//! (NOT_COMPUTED). Empty: the one the param's value names.
	string operation;
};

//! Wipes memory the compiler may not elide.
inline void Wipe(void *data, idx_t size) {
	volatile data_t *bytes = static_cast<volatile data_t *>(data);
	for (idx_t i = 0; i < size; i++) {
		bytes[i] = 0;
	}
}

//! The computed bytes: inline, non-copyable, wiped when destroyed or cleared.
class ComputedValue {
public:
	static constexpr idx_t CAPACITY = 512;

	ComputedValue() {
		std::memset(bytes, 0, CAPACITY);
	}
	ComputedValue(const ComputedValue &) = delete;
	ComputedValue &operator=(const ComputedValue &) = delete;
	~ComputedValue() {
		Clear();
	}

	//! False when `data_size` exceeds CAPACITY: nothing is kept (the value is cleared).
	bool Set(const_data_ptr_t data, idx_t data_size) {
		Clear();
		if (data_size > CAPACITY) {
			return false;
		}
		if (data_size > 0) {
			std::memcpy(bytes, data, data_size);
		}
		size = data_size;
		return true;
	}
	const_data_ptr_t Data() const {
		return bytes;
	}
	idx_t Size() const {
		return size;
	}
	void Clear() {
		Wipe(bytes, CAPACITY);
		size = 0;
	}

private:
	data_t bytes[CAPACITY];
	idx_t size = 0;
};

//! Why a call failed; the consumer turns it into its own exception.
enum class ComputeErrorKind : uint8_t {
	NONE = 0,
	//! The caller may not use the secret, or no statement runs.
	DENIED = 1,
	//! The input or context does not compute - one message for every cause.
	INVALID_INPUT = 2,
	//! The param is not computed, the storage provides none, or does not serve now.
	NOT_COMPUTED = 3,
	//! What computes it cannot be reached now; may succeed later.
	UNAVAILABLE = 4,
	//! It will not work until an operator acts.
	FAILED = 5
};

//! The error of a call: a kind and a message, inline and truncated - never the input or a computed byte.
struct ComputeError {
	static constexpr idx_t CAPACITY = 512;

	ComputeErrorKind kind = ComputeErrorKind::NONE;

	void Set(ComputeErrorKind error_kind, const string &text) {
		Set(error_kind, text.data(), text.size());
	}
	//! Allocates nothing: what a failure under memory pressure reports with.
	void Set(ComputeErrorKind error_kind, const char *text) noexcept {
		Set(error_kind, text, std::strlen(text));
	}
	void Set(ComputeErrorKind error_kind, const char *text, idx_t text_size) noexcept {
		kind = error_kind;
		auto length = text_size < CAPACITY ? text_size : CAPACITY - 1;
		// truncated on a character's boundary: the consumer puts the message into its own (UTF-8) exception
		if (length < text_size) {
			while (length > 0 && (static_cast<unsigned char>(text[length]) & 0xC0) == 0x80) {
				length--;
			}
		}
		std::memcpy(message, text, length);
		message[length] = '\0';
	}
	//! Built in the caller's image.
	string Message() const {
		return string(message, ::strnlen(message, CAPACITY));
	}

private:
	char message[CAPACITY] = {};
};

//! What a storage implements, in its own image; called through the vtable (R1). Never throws: it catches
//! everything and reports it in `error`. It refuses (DENIED) a call on a context with no query running.
class SecretComputeProvider {
public:
	virtual ~SecretComputeProvider() = default;
	virtual bool Compute(ClientContext &context, const ComputeRequest &request, ComputedValue &out,
	                     ComputeError &error) noexcept = 0;
};

//! Per DatabaseInstance (ObjectCache, key ObjectType()): which provider computes for which storage.
class SecretCompute : public ObjectCacheEntry {
public:
	int32_t contract_magic = SecretComputeContract::MAGIC;
	int32_t contract_version = SecretComputeContract::VERSION;

	//! Short enough for every standard library's inline string (15 bytes): the cache's inline code, in the caller's
	//! image, frees the string the creator's GetObjectType built - with no heap block, nothing crosses.
	static constexpr const char *OBJECT_TYPE = "secret_compute";
	static string ObjectType() {
		static_assert(sizeof("secret_compute") - 1 <= 15, "the object type must fit an inline string");
		return OBJECT_TYPE;
	}
	string GetObjectType() override {
		return ObjectType();
	}
	//! Never evicted: the provisions live as long as the instance.
	optional_idx GetEstimatedCacheMemory() const override {
		return optional_idx();
	}

	//! The registry of an instance, created when absent (either side, any load order) and checked: null
	//! with `why` when another object holds the key, or the registry is stamped with another contract.
	static shared_ptr<SecretCompute> Reach(ObjectCache &cache, string &why) {
		return Checked(cache.GetOrCreate<SecretCompute>(ObjectType()), why);
	}
	//! Reach's check of the stamps.
	static shared_ptr<SecretCompute> Checked(shared_ptr<SecretCompute> registry, string &why) {
		if (!registry) {
			why = "the object cache holds something else under '" + ObjectType() + "'";
			return nullptr;
		}
		if (registry->contract_magic != SecretComputeContract::MAGIC ||
		    registry->contract_version != SecretComputeContract::VERSION) {
			why = "the secret_compute registry is stamped with another contract (" +
			      std::to_string(registry->contract_version) + "); this build speaks " +
			      std::to_string(SecretComputeContract::VERSION);
			return nullptr;
		}
		why.clear();
		return registry;
	}

	~SecretCompute() override {
	}

	//! A storage's extension, before it registers the storage `name` with the secret manager: provide for
	//! it. False when the name (compared case-insensitively) is provided already, or the provider is null.
	virtual bool Provide(const string &name, shared_ptr<SecretComputeProvider> provider) noexcept {
		try {
			if (!provider) {
				return false;
			}
			auto key = Key(name);
			std::lock_guard<std::mutex> guard(lock);
			if (providers.find(key) != providers.end()) {
				return false;
			}
			providers.emplace(std::move(key), std::move(provider));
			return true;
		} catch (...) {
			return false;
		}
	}

	//! The consumer's call, while its statement runs, with that statement's context. False with `error`
	//! set: NOT_COMPUTED when no provider holds the storage; FAILED when the provider computed nothing.
	virtual bool Compute(ClientContext &context, const ComputeRequest &request, ComputedValue &out,
	                     ComputeError &error) noexcept {
		out.Clear();
		error = ComputeError();
		try {
			shared_ptr<SecretComputeProvider> provider;
			{
				auto key = Key(request.storage);
				std::lock_guard<std::mutex> guard(lock);
				auto it = providers.find(key);
				if (it != providers.end()) {
					provider = it->second;
				}
			}
			if (!provider) {
				error.Set(ComputeErrorKind::NOT_COMPUTED,
				          "no secret storage named '" + request.storage + "' computes a parameter");
				return false;
			}
			if (provider->Compute(context, request, out, error)) {
				if (out.Size() == 0) {
					error.Set(ComputeErrorKind::FAILED,
					          "the secret storage '" + request.storage + "' computed an empty value");
					return false;
				}
				error = ComputeError();
				return true;
			}
			out.Clear();
			if (error.kind == ComputeErrorKind::NONE) {
				error.Set(ComputeErrorKind::FAILED, "the secret storage '" + request.storage + "' failed to compute");
			}
			return false;
		} catch (...) {
			out.Clear();
			error.Set(ComputeErrorKind::FAILED, "the secret_compute registry failed");
			return false;
		}
	}

private:
	//! The secret manager compares storage names case-insensitively; ASCII is all a name holds.
	static string Key(const string &name) {
		string key = name;
		for (auto &c : key) {
			if (c >= 'A' && c <= 'Z') {
				c = static_cast<char>(c - 'A' + 'a');
			}
		}
		return key;
	}

private:
	std::mutex lock;
	unordered_map<string, shared_ptr<SecretComputeProvider>> providers;
};

} // namespace secret_compute
} // namespace duckdb
