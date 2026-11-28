// secret_compute.hpp (spec 020): the registry reached from both sides, its stamps, first-come provisions,
// routing by name, concurrent calls, the inline value and error. Header-only pieces only - no duckdb library
// to link: the object cache never touches its buffer pool for a never-evicted entry, and the registry hands
// the context to the provider untouched, so both are references to storage nothing reads.
#include "secret_compute.hpp"

#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <thread>

// the out-of-line pieces of duckdb this test reaches, defined here: it links no duckdb
namespace duckdb {
void ThrowVectorIndexOutOfBounds(idx_t index, idx_t size) {
	std::abort();
}
void ThrowNullSharedPtrDereference() {
	std::abort();
}
void ThrowNullUniquePtrDereference() {
	std::abort();
}
void optional_idx::ThrowNotSet() {
	std::abort();
}
// an evictable entry's reservation: never made here (the registry and the test's entries are never evicted)
BufferPoolReservation::BufferPoolReservation(MemoryTag, BufferPool &p) : tag(MemoryTag::OBJECT_CACHE), pool(p) {
	std::abort();
}
BufferPoolReservation::~BufferPoolReservation() {
}
void BufferPoolReservation::Resize(idx_t) {
	std::abort();
}
} // namespace duckdb

using namespace duckdb;
using namespace duckdb::secret_compute;

static int failures = 0;
static void Check(bool ok, const char *what) {
	std::printf("  %s: %s\n", ok ? "ok" : "FAIL", what);
	failures += ok ? 0 : 1;
}

//! Answers with the request's input reversed, or fails as told.
struct Reverser : SecretComputeProvider {
	std::atomic<int> calls {0};
	ComputeErrorKind fail = ComputeErrorKind::NONE;
	bool Compute(ClientContext &, const ComputeRequest &request, ComputedValue &out,
	             ComputeError &error) noexcept override {
		calls++;
		if (fail != ComputeErrorKind::NONE) {
			error.Set(fail, "refused");
			return false;
		}
		string reversed(request.input.rbegin(), request.input.rend());
		auto it = request.context.find("suffix");
		if (it != request.context.end()) {
			reversed += it->second;
		}
		return out.Set(const_data_ptr_cast(reversed.data()), reversed.size());
	}
};

//! Fails without saying why.
struct Silent : SecretComputeProvider {
	bool Compute(ClientContext &, const ComputeRequest &, ComputedValue &, ComputeError &) noexcept override {
		return false;
	}
};

//! Says it computed, and computed nothing.
struct Empty : SecretComputeProvider {
	bool Compute(ClientContext &, const ComputeRequest &, ComputedValue &, ComputeError &) noexcept override {
		return true;
	}
};

struct Other : ObjectCacheEntry {
	static string ObjectType() {
		return "secret_compute";
	}
	string GetObjectType() override {
		return "something_else";
	}
	optional_idx GetEstimatedCacheMemory() const override {
		return optional_idx();
	}
};

static string Bytes(const ComputedValue &value) {
	return string(const_char_ptr_cast(value.Data()), value.Size());
}

int main() {
	alignas(std::max_align_t) static char pool_storage[256];
	alignas(ClientContext) static char context_storage[sizeof(ClientContext)];
	auto &pool = *reinterpret_cast<BufferPool *>(pool_storage);
	auto &context = *reinterpret_cast<ClientContext *>(context_storage);

	// a computed param holds its service's reference
	Check(IsComputed("mint+unwrap://key/backup_keys", "unwrap") && IsComputed("mint+unwrap://azkv/v/k", "unwrap"),
	      "the reference to the expected operation is computed");
	Check(!IsComputed("mint+login://idp", "unwrap") && !IsComputed("mint+unwrap:/x", "unwrap") &&
	          !IsComputed("mint+", "unwrap") && !IsComputed("computed", "unwrap") && !IsComputed("", "unwrap") &&
	          !IsComputed("mint+://x", "") && !IsComputed("MINT+UNWRAP://x", "unwrap") &&
	          !IsComputed(" mint+unwrap://x", "unwrap") && !IsComputed("ref+azkv://v/s", "unwrap") &&
	          !IsComputed("-----BEGIN PRIVATE KEY-----", "unwrap"),
	      "another operation's reference, a key, or anything else is a value");

	ObjectCache cache(pool);
	string why;
	auto consumer_side = SecretCompute::Reach(cache, why);
	auto provider_side = SecretCompute::Reach(cache, why);
	Check(consumer_side && provider_side && consumer_side == provider_side && why.empty(),
	      "Reach from either side, in either order, is one registry");

	{
		ObjectCache other_cache(pool);
		other_cache.Put("secret_compute", make_shared_ptr<Other>());
		string other_why;
		Check(!SecretCompute::Reach(other_cache, other_why) && !other_why.empty(),
		      "another object under the key: null, with the reason");
	}
	{
		auto stamped = make_shared_ptr<SecretCompute>();
		stamped->contract_version = SecretComputeContract::VERSION + 1;
		string stamped_why;
		Check(!SecretCompute::Checked(stamped, stamped_why) && stamped_why.find("another contract") != string::npos,
		      "a registry of another version: null, with the reason");
		stamped->contract_version = SecretComputeContract::VERSION;
		stamped->contract_magic = 0;
		Check(!SecretCompute::Checked(stamped, stamped_why), "a registry of another magic: null");
	}

	auto corp = make_shared_ptr<Reverser>();
	auto rival = make_shared_ptr<Reverser>();
	Check(provider_side->Provide("corp", corp), "a storage provided");
	Check(!provider_side->Provide("corp", rival), "the same name again: refused");
	Check(!provider_side->Provide("CoRp", rival), "the same name in another case: refused");
	Check(!provider_side->Provide("lab", nullptr), "a null provider: refused");

	{
		ComputeRequest request {"CORP", "backup_key", "private_key", "abc", {{"suffix", "!"}}};
		ComputedValue value;
		ComputeError error;
		bool ok = consumer_side->Compute(context, request, value, error);
		Check(ok && Bytes(value) == "cba!" && error.kind == ComputeErrorKind::NONE && rival->calls == 0,
		      "routed by name, case-insensitively, to the first provider");
	}
	{
		ComputeRequest request {"lab", "backup_key", "private_key", "abc", {}};
		ComputedValue value;
		value.Set(const_data_ptr_cast("stale"), 5);
		ComputeError error;
		bool ok = consumer_side->Compute(context, request, value, error);
		Check(!ok && error.kind == ComputeErrorKind::NOT_COMPUTED && value.Size() == 0 &&
		          error.Message().find("lab") != string::npos,
		      "no provider for the storage: NOT_COMPUTED, the value cleared");
	}
	{
		corp->fail = ComputeErrorKind::DENIED;
		ComputeRequest request {"corp", "backup_key", "unwrap", "abc", {}};
		ComputedValue value;
		ComputeError error;
		bool ok = consumer_side->Compute(context, request, value, error);
		Check(!ok && error.kind == ComputeErrorKind::DENIED && error.Message() == "refused",
		      "the provider's refusal reaches the consumer as is");
		corp->fail = ComputeErrorKind::NONE;
	}
	{
		Check(provider_side->Provide("empty", make_shared_ptr<Empty>()), "a storage computing nothing provided");
		ComputeRequest request {"empty", "s", "unwrap", "abc", {}};
		ComputedValue value;
		ComputeError error;
		bool ok = consumer_side->Compute(context, request, value, error);
		Check(!ok && error.kind == ComputeErrorKind::FAILED, "success with an empty value: FAILED");
	}
	{
		Check(provider_side->Provide("quiet", make_shared_ptr<Silent>()), "a second storage provided");
		ComputeRequest request {"quiet", "s", "unwrap", "abc", {}};
		ComputedValue value;
		ComputeError error;
		bool ok = consumer_side->Compute(context, request, value, error);
		Check(!ok && error.kind == ComputeErrorKind::FAILED, "a provider failing without a kind: FAILED");
	}
	{
		std::atomic<int> wrong {0};
		vector<std::thread> threads;
		for (int t = 0; t < 8; t++) {
			threads.emplace_back([&, t]() {
				for (int i = 0; i < 500; i++) {
					ComputeRequest request {"corp", "s", "unwrap", std::to_string(t * 1000 + i), {}};
					ComputedValue value;
					ComputeError error;
					string expected(request.input.rbegin(), request.input.rend());
					if (!consumer_side->Compute(context, request, value, error) || Bytes(value) != expected) {
						wrong++;
					}
				}
			});
		}
		for (int i = 0; i < 200; i++) {
			provider_side->Provide("storage_" + std::to_string(i), make_shared_ptr<Reverser>());
		}
		for (auto &thread : threads) {
			thread.join();
		}
		Check(wrong == 0, "concurrent calls while other storages are provided");
	}

	{
		ComputedValue value;
		string full(ComputedValue::CAPACITY, 'k');
		Check(value.Set(const_data_ptr_cast(full.data()), full.size()) && value.Size() == ComputedValue::CAPACITY,
		      "a value of the full capacity kept");
		string over(ComputedValue::CAPACITY + 1, 'k');
		Check(!value.Set(const_data_ptr_cast(over.data()), over.size()) && value.Size() == 0,
		      "a value over the capacity refused, nothing kept");
		value.Set(const_data_ptr_cast("secret"), 6);
		value.Clear();
		bool zero = value.Size() == 0;
		for (idx_t i = 0; i < 6; i++) {
			zero = zero && value.Data()[i] == 0;
		}
		Check(zero, "Clear zeroes the bytes");
	}
	{
		alignas(ComputedValue) static char storage[sizeof(ComputedValue)];
		auto value = new (storage) ComputedValue();
		value->Set(const_data_ptr_cast("secret"), 6);
		auto bytes = value->Data();
		value->~ComputedValue();
		bool zero = true;
		for (idx_t i = 0; i < 6; i++) {
			zero = zero && reinterpret_cast<volatile const data_t *>(bytes)[i] == 0;
		}
		Check(zero, "destruction zeroes the bytes");
	}
	{
		ComputeError error;
		string longer(ComputeError::CAPACITY * 2, 'm');
		error.Set(ComputeErrorKind::FAILED, longer);
		Check(error.Message().size() == ComputeError::CAPACITY - 1, "a long message truncated within its buffer");
		string accented(ComputeError::CAPACITY - 2, 'm');
		accented += "\xc3\xa9\xc3\xa9"; // é é across the cut
		error.Set(ComputeErrorKind::FAILED, accented);
		Check(error.Message().size() == ComputeError::CAPACITY - 2, "truncated on a character's boundary");
		error.Set(ComputeErrorKind::DENIED, "short");
		Check(error.Message() == "short" && error.kind == ComputeErrorKind::DENIED, "a message replaced");
	}

	std::printf("%s\n", failures == 0 ? "all ok" : "FAILURES");
	return failures == 0 ? 0 : 1;
}
