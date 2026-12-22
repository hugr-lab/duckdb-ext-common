// acl_connection.hpp (spec 025): a renewal reaches an observer that overrides it and is a no-op for one that does
// not; a registry stamped with another version is refused. Header-only: no duckdb library to link (see
// test_secret_compute.cpp).
#include "acl_connection.hpp"

#include <cstddef>
#include <cstdio>
#include <cstdlib>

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
using namespace duckdb::acl;

static int failures = 0;
static void Check(bool ok, const char *what) {
	std::printf("  %s: %s\n", ok ? "ok" : "FAIL", what);
	failures += ok ? 0 : 1;
}

//! Written for the open and the close alone.
struct OpenAndClose : SessionObserver {
	int opened = 0;
	int closed = 0;
	void OnSessionOpen(const SessionOpenInfo &, const string &) override {
		opened++;
	}
	void OnSessionClose(const string &, const string &) override {
		closed++;
	}
};

struct Renewing : OpenAndClose {
	string session;
	string token;
	int64_t expires_at = 0;
	void OnSessionRenewed(const SessionOpenInfo &info, const string &access_token) override {
		session = info.session_id;
		token = access_token;
		expires_at = info.expires_at;
	}
};

int main() {
	alignas(std::max_align_t) static char pool_storage[256]; // a reference nothing reads
	ObjectCache cache(*reinterpret_cast<BufferPool *>(pool_storage));
	string why;
	auto hooks = AclSessionHooks::Reach(cache, why);
	Check(hooks && why.empty(), "the registry is reached");
	auto plain = make_shared_ptr<OpenAndClose>();
	auto renewing = make_shared_ptr<Renewing>();
	hooks->AddObserver(plain);
	hooks->AddObserver(renewing);

	SessionOpenInfo info;
	info.session_id = "s1";
	info.expires_at = 100;
	for (auto &observer : hooks->Observers()) {
		observer->OnSessionOpen(info, "first");
	}
	info.expires_at = 200;
	for (auto &observer : hooks->Observers()) {
		observer->OnSessionRenewed(info, "second");
	}
	Check(plain->opened == 1 && plain->closed == 0, "an observer without it hears a renewal as nothing");
	Check(renewing->session == "s1" && renewing->token == "second" && renewing->expires_at == 200,
	      "an observer with it gets the session and the renewed token");

	hooks->contract_version = 5;
	Check(!AclSessionHooks::Reach(cache, why) && !why.empty(), "a registry of version 5 is refused");
	return failures ? 1 : 0;
}
