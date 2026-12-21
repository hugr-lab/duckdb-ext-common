//===----------------------------------------------------------------------===//
// oidc_core.cpp - the OIDC client core (duckdb-ext-common spec 002). See oidc_core.hpp.
//
// The one TU that compiles duckdb's bundled httplib for this module. With
// DUCKDB_EXT_COMMON_OIDC_TLS (a consumer's build that carries OpenSSL) it is compiled with
// CPPHTTPLIB_OPENSSL_SUPPORT - the header then lives in the duckdb_httplib_openssl namespace, so
// there is no ODR overlap with a plain compilation elsewhere in the image (the single-TU
// discipline mssql-extension uses). The namespace is the consumer's (oidc_core.hpp).
//
// A build without sockets has no built-in client and no loopback receiver (spec 018): httplib is not compiled at
// all, and every request goes through the consumer's transport. Emscripten builds are such (a browser has no
// sockets and a page no threads); DUCKDB_EXT_COMMON_OIDC_NO_BUILTIN asks for it elsewhere (the module's test).
//===----------------------------------------------------------------------===//

#if defined(__EMSCRIPTEN__) && !defined(DUCKDB_EXT_COMMON_OIDC_NO_BUILTIN)
#define DUCKDB_EXT_COMMON_OIDC_NO_BUILTIN 1
#endif
#if defined(DUCKDB_EXT_COMMON_OIDC_NO_BUILTIN) && defined(DUCKDB_EXT_COMMON_OIDC_TLS)
#error "DUCKDB_EXT_COMMON_OIDC_TLS is the built-in client's TLS: a build without the built-in client has none"
#endif

#ifndef DUCKDB_EXT_COMMON_OIDC_NO_BUILTIN
#ifdef DUCKDB_EXT_COMMON_OIDC_TLS
#define CPPHTTPLIB_OPENSSL_SUPPORT
#endif
#include "httplib.hpp"
#endif

#include "oidc_core.hpp"

#include <algorithm>
#include <cctype>
#include "yyjson.hpp"

#include <condition_variable>
#include <cstdio>
#include <cstdlib>
#include <sys/stat.h>
#ifdef _WIN32
#include <windows.h>
#endif
#include <random>
#include <thread>

#ifdef DUCKDB_EXT_COMMON_OIDC_TLS
#include <openssl/bio.h>
#include <openssl/bn.h>
#include <openssl/ecdsa.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#endif

#ifdef DUCKDB_EXT_COMMON_OIDC_TLS
namespace hl = duckdb_httplib_openssl;
#elif !defined(DUCKDB_EXT_COMMON_OIDC_NO_BUILTIN)
namespace hl = duckdb_httplib;
#endif

namespace duckdb {
namespace DUCKDB_EXT_COMMON_OIDC_NAMESPACE {
namespace oidc {

namespace {

int64_t NowSeconds() {
	return std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch())
	    .count();
}

struct UrlParts {
	bool https = false;
	std::string host;
	int port = 0;
	std::string path;
	std::string error;
};

//! scheme://host[:port]/path — anything else is an error, never a guess.
UrlParts ParseUrl(const std::string &url) {
	UrlParts out;
	std::string rest;
	if (url.rfind("https://", 0) == 0) {
		out.https = true;
		rest = url.substr(8);
	} else if (url.rfind("http://", 0) == 0) {
		rest = url.substr(7);
	} else {
		out.error = "unsupported URL (http:// or https:// expected): " + url;
		return out;
	}
	auto slash = rest.find('/');
	auto authority = slash == std::string::npos ? rest : rest.substr(0, slash);
	out.path = slash == std::string::npos ? "/" : rest.substr(slash);
	auto default_port = out.https ? 443 : 80;
	std::string port_text;
	if (!authority.empty() && authority.front() == '[') { // [v6]:port - the colon comes after ']'
		auto bracket = authority.find(']');
		if (bracket == std::string::npos) {
			out.error = "malformed URL authority: " + url;
			return out;
		}
		out.host = authority.substr(1, bracket - 1);
		if (bracket + 1 < authority.size()) {
			if (authority[bracket + 1] != ':') {
				out.error = "malformed URL authority: " + url;
				return out;
			}
			port_text = authority.substr(bracket + 2);
		}
	} else {
		auto colon = authority.rfind(':');
		if (colon != std::string::npos) {
			out.host = authority.substr(0, colon);
			port_text = authority.substr(colon + 1);
		} else {
			out.host = authority;
		}
	}
	if (port_text.empty()) {
		out.port = default_port;
	} else {
		// digits only, and a port-sized value - "80xyz" must refuse, not silently become 80
		for (char c : port_text) {
			if (!isdigit(static_cast<unsigned char>(c))) {
				out.error = "malformed port in URL: " + url;
				return out;
			}
		}
		auto value = port_text.size() <= 5 ? std::atoi(port_text.c_str()) : 0;
		if (value <= 0 || value > 65535) {
			out.error = "malformed port in URL: " + url;
			return out;
		}
		out.port = value;
	}
	if (out.host.empty()) {
		out.error = "malformed URL authority: " + url;
	}
	return out;
}

std::string UrlEncode(const std::string &value) {
	static const char *hex = "0123456789ABCDEF";
	std::string out;
	out.reserve(value.size());
	for (unsigned char c : value) {
		if (isalnum(c) || c == '-' || c == '_' || c == '.' || c == '~') {
			out.push_back(char(c));
		} else {
			out.push_back('%');
			out.push_back(hex[c >> 4]);
			out.push_back(hex[c & 15]);
		}
	}
	return out;
}

std::string FormEncode(const std::map<std::string, std::string> &params) {
	std::string body;
	for (auto &entry : params) {
		if (!body.empty()) {
			body.push_back('&');
		}
		body += UrlEncode(entry.first) + "=" + UrlEncode(entry.second);
	}
	return body;
}

// the CA bundle in force (spec 016): the calling thread's scope, else the process's default; empty = none
std::mutex default_ca_bundle_lock;
std::string default_ca_bundle;
thread_local std::shared_ptr<const std::string> scoped_ca_bundle;
thread_local CaTrust scoped_ca_trust = CaTrust::BESIDE_SYSTEM; // the scope's; a default bundle is beside the system's

#ifdef DUCKDB_EXT_COMMON_OIDC_TLS
std::string CurrentCaBundle() {
	if (scoped_ca_bundle) {
		return *scoped_ca_bundle;
	}
	std::lock_guard<std::mutex> guard(default_ca_bundle_lock);
	return default_ca_bundle;
}

//! A regular file's bytes, at most `limit` of them; false when it is not one, is larger or cannot be read. A FIFO
//! or a device is refused before it is opened (opening one could block). The path is UTF-8, as DuckDB's settings.
bool ReadRegularFile(const std::string &path, size_t limit, std::string &content) {
#ifdef _WIN32
	auto wide_size = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, path.c_str(), -1, nullptr, 0);
	if (wide_size <= 0) {
		return false;
	}
	std::wstring wide(size_t(wide_size), L'\0');
	MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, path.c_str(), -1, &wide[0], wide_size);
	struct _stat64 info;
	if (_wstat64(wide.c_str(), &info) != 0 || (info.st_mode & _S_IFMT) != _S_IFREG) {
		return false;
	}
	std::unique_ptr<FILE, decltype(&fclose)> file(_wfopen(wide.c_str(), L"rb"), fclose);
#else
	struct stat info;
	if (stat(path.c_str(), &info) != 0 || !S_ISREG(info.st_mode)) {
		return false;
	}
	std::unique_ptr<FILE, decltype(&fclose)> file(fopen(path.c_str(), "rb"), fclose);
#endif
	if (!file || info.st_size < 0 || uint64_t(info.st_size) > limit) {
		return false;
	}
	content.assign(size_t(info.st_size), '\0');
	size_t read = content.empty() ? 0 : fread(&content[0], 1, content.size(), file.get());
	return read == content.size() && fgetc(file.get()) == EOF; // all of it: a file that grew meanwhile is refused
}

//! The bundle as PEM certificates, each one OpenSSL parsed - re-encoded, so that a TRUSTED CERTIFICATE block counts
//! as OpenSSL's own file loader counts it (its trust settings are not kept: an anchor is an anchor). Other blocks (a
//! CRL, a key) are ignored; a block that does not parse, or no certificate at all, is an error. Empty with `error`
//! set then; the error names the file, never its content.
std::string ReadCaBundle(const std::string &path, std::string &error) {
	static constexpr size_t MAX_BUNDLE = 16 * 1024 * 1024;
	std::string raw;
	if (!ReadRegularFile(path, MAX_BUNDLE, raw)) {
		error = "the CA bundle " + path + " cannot be read (a regular file of at most 16 MiB)";
		return "";
	}
	ERR_clear_error();
	std::unique_ptr<BIO, decltype(&BIO_free)> in(BIO_new_mem_buf(raw.data(), int(raw.size())), BIO_free);
	std::unique_ptr<BIO, decltype(&BIO_free)> out(BIO_new(BIO_s_mem()), BIO_free);
	// never a passphrase prompt for an encrypted key someone left in the file
	auto no_passphrase = [](char *, int, int, void *) {
		return 0;
	};
	STACK_OF(X509_INFO) *infos = in ? PEM_X509_INFO_read_bio(in.get(), nullptr, no_passphrase, nullptr) : nullptr;
	size_t certificates = 0;
	bool written = true;
	if (infos) {
		for (int i = 0; i < sk_X509_INFO_num(infos); i++) {
			auto info = sk_X509_INFO_value(infos, i);
			if (info && info->x509) {
				written = written && out && PEM_write_bio_X509(out.get(), info->x509) == 1;
				certificates++;
			}
		}
		sk_X509_INFO_pop_free(infos, X509_INFO_free);
	}
	ERR_clear_error();
	std::fill(raw.begin(), raw.end(), '\0'); // a key someone left in the file need not linger
	if (!infos || certificates == 0 || !written) {
		error = "the CA bundle " + path + " holds no PEM certificate, or one that does not parse";
		return "";
	}
	char *data = nullptr;
	auto size = BIO_get_mem_data(out.get(), &data);
	return std::string(data, size_t(size));
}
#endif

#ifndef DUCKDB_EXT_COMMON_OIDC_NO_BUILTIN
template <class REQUEST>
HttpResult Run(const UrlParts &url, int timeout_seconds, REQUEST &&request) {
	HttpResult out;
	if (!url.error.empty()) {
		out.error = url.error;
		return out;
	}
	if (url.https) {
#ifdef DUCKDB_EXT_COMMON_OIDC_TLS
		hl::SSLClient client(url.host, url.port);
		client.set_connection_timeout(timeout_seconds);
		client.set_read_timeout(timeout_seconds);
		client.enable_server_certificate_verification(true);
		auto bundle = CurrentCaBundle();
		bool bundle_only = scoped_ca_bundle && scoped_ca_trust == CaTrust::BUNDLE_ONLY;
		if (bundle.empty() && bundle_only) {
			out.error = "no CA bundle is named, and the system's roots are not to be trusted here";
			return out;
		}
		if (!bundle.empty()) {
			auto pem = ReadCaBundle(bundle, out.error);
			if (pem.empty()) {
				return out;
			}
			// added to this client's own store (its SSL_CTX, freed with it), and the system's roots loaded
			// beside it: httplib's custom-CA default would otherwise leave them out. A certificate the store
			// would not take is one anchor fewer - never more trust. BUNDLE_ONLY (spec 024): left out, said
			// outright rather than by httplib's default.
			client.load_ca_cert_store(pem.data(), pem.size());
			client.enable_system_ca(!bundle_only);
		}
		auto res = request(client);
		if (!res) {
			out.error = "https request failed: " + hl::to_string(res.error());
			return out;
		}
		out.status = res->status;
		out.body = res->body;
		return out;
#else
		out.error = "https needs a TLS-enabled build (DUCKDB_EXT_COMMON_OIDC_TLS) - this build can reach "
		            "http:// issuers only";
		return out;
#endif
	}
	hl::Client client(url.host, url.port);
	client.set_connection_timeout(timeout_seconds);
	client.set_read_timeout(timeout_seconds);
	auto res = request(client);
	if (!res) {
		out.error = "http request failed: " + hl::to_string(res.error());
		return out;
	}
	out.status = res->status;
	out.body = res->body;
	return out;
}
#endif

//! yyjson helpers over one response body
struct Json {
	duckdb_yyjson::yyjson_doc *doc = nullptr;

	explicit Json(const std::string &body) {
		doc = duckdb_yyjson::yyjson_read(body.data(), body.size(), 0);
	}
	~Json() {
		if (doc) {
			duckdb_yyjson::yyjson_doc_free(doc);
		}
	}
	std::string Str(const char *key) const {
		if (!doc) {
			return "";
		}
		auto value = duckdb_yyjson::yyjson_obj_get(duckdb_yyjson::yyjson_doc_get_root(doc), key);
		if (!value || !duckdb_yyjson::yyjson_is_str(value)) {
			return "";
		}
		return duckdb_yyjson::yyjson_get_str(value);
	}
	int64_t Int(const char *key) const {
		if (!doc) {
			return 0;
		}
		auto value = duckdb_yyjson::yyjson_obj_get(duckdb_yyjson::yyjson_doc_get_root(doc), key);
		if (!value || !duckdb_yyjson::yyjson_is_num(value)) {
			return 0;
		}
		return duckdb_yyjson::yyjson_get_sint(value);
	}
	//! Whether the array at `key` holds the string `wanted` (a missing key or another type: false).
	bool ArrayHas(const char *key, const char *wanted) const {
		if (!doc) {
			return false;
		}
		auto value = duckdb_yyjson::yyjson_obj_get(duckdb_yyjson::yyjson_doc_get_root(doc), key);
		if (!value || !duckdb_yyjson::yyjson_is_arr(value)) {
			return false;
		}
		using namespace duckdb_yyjson; // NOLINT: the iteration macro names yyjson's functions unqualified
		size_t idx, max;
		yyjson_val *item;
		yyjson_arr_foreach(value, idx, max, item) {
			if (duckdb_yyjson::yyjson_is_str(item) && std::string(duckdb_yyjson::yyjson_get_str(item)) == wanted) {
				return true;
			}
		}
		return false;
	}
};

//! SHA-256 (FIPS 180-4), for the PKCE challenge only: the module builds without a crypto library.
std::string Sha256(const std::string &message) {
	static const uint32_t k[64] = {
	    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
	    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
	    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
	    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
	    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
	    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
	    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
	    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};
	uint32_t h[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
	auto rotr = [](uint32_t x, int n) {
		return (x >> n) | (x << (32 - n));
	};
	std::string data = message;
	uint64_t bit_length = uint64_t(message.size()) * 8;
	data.push_back(char(0x80));
	while (data.size() % 64 != 56) {
		data.push_back(char(0));
	}
	for (int i = 7; i >= 0; i--) {
		data.push_back(char((bit_length >> (i * 8)) & 0xff));
	}
	for (size_t chunk = 0; chunk < data.size(); chunk += 64) {
		uint32_t w[64];
		for (int i = 0; i < 16; i++) {
			auto p = reinterpret_cast<const unsigned char *>(data.data() + chunk + i * 4);
			w[i] = (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) | (uint32_t(p[2]) << 8) | uint32_t(p[3]);
		}
		for (int i = 16; i < 64; i++) {
			auto s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
			auto s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
			w[i] = w[i - 16] + s0 + w[i - 7] + s1;
		}
		uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
		for (int i = 0; i < 64; i++) {
			auto t1 = hh + (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) + ((e & f) ^ (~e & g)) + k[i] + w[i];
			auto t2 = (rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
			hh = g;
			g = f;
			f = e;
			e = d + t1;
			d = c;
			c = b;
			b = a;
			a = t1 + t2;
		}
		h[0] += a;
		h[1] += b;
		h[2] += c;
		h[3] += d;
		h[4] += e;
		h[5] += f;
		h[6] += g;
		h[7] += hh;
	}
	std::string digest;
	for (auto word : h) {
		for (int i = 3; i >= 0; i--) {
			digest.push_back(char((word >> (i * 8)) & 0xff));
		}
	}
	return digest;
}

//! RFC 4648 §5, without padding (RFC 7636 appendix A).
std::string Base64Url(const std::string &bytes) {
	static const char *alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
	std::string out;
	size_t i = 0;
	for (; i + 2 < bytes.size(); i += 3) {
		uint32_t v =
		    (uint32_t(uint8_t(bytes[i])) << 16) | (uint32_t(uint8_t(bytes[i + 1])) << 8) | uint8_t(bytes[i + 2]);
		out.push_back(alphabet[(v >> 18) & 63]);
		out.push_back(alphabet[(v >> 12) & 63]);
		out.push_back(alphabet[(v >> 6) & 63]);
		out.push_back(alphabet[v & 63]);
	}
	if (i + 1 == bytes.size()) {
		uint32_t v = uint32_t(uint8_t(bytes[i])) << 16;
		out.push_back(alphabet[(v >> 18) & 63]);
		out.push_back(alphabet[(v >> 12) & 63]);
	} else if (i + 2 == bytes.size()) {
		uint32_t v = (uint32_t(uint8_t(bytes[i])) << 16) | (uint32_t(uint8_t(bytes[i + 1])) << 8);
		out.push_back(alphabet[(v >> 18) & 63]);
		out.push_back(alphabet[(v >> 12) & 63]);
		out.push_back(alphabet[(v >> 6) & 63]);
	}
	return out;
}

//! What the IdP's redirect says goes into an error message a consumer may print to a terminal:
//! control characters out, and bounded.
std::string Printable(const std::string &text) {
	std::string out;
	for (unsigned char c : text.substr(0, 512)) {
		out.push_back(c < 0x20 || c == 0x7f ? '?' : char(c));
	}
	return out;
}

#ifndef DUCKDB_EXT_COMMON_OIDC_NO_BUILTIN
//! The page the browser lands on: fixed text, nothing from the request reflected into it.
std::string CallbackPage(bool ok) {
	return std::string("<!doctype html><html><head><meta charset=\"utf-8\"><title>Login</title></head><body>"
	                   "<p>") +
	       (ok ? "Login complete." : "Login failed.") + " You can close this window.</p></body></html>";
}
#endif

//! What the caller presented, cut out of an answer's raw body before anything reads it: an IdP that quotes a
//! credential back never gets it into an error, even one the description's length limit would cut in two.
//! Values under 8 characters are no credentials, and replacing them would cut ordinary words apart.
void HideIn(std::string &body, const std::vector<std::string> &hide) {
	for (auto &secret : hide) {
		if (secret.size() < 8) {
			continue;
		}
		for (auto at = body.find(secret); at != std::string::npos; at = body.find(secret, at)) {
			body.replace(at, secret.size(), "<redacted>");
		}
	}
}

//! base64url (no padding) to bytes; stops at the first character that is not one.
std::string Base64UrlDecode(const std::string &in) {
	std::string out;
	int buffer = 0;
	int bits = 0;
	for (char c : in) {
		int value;
		if (c >= 'A' && c <= 'Z') {
			value = c - 'A';
		} else if (c >= 'a' && c <= 'z') {
			value = c - 'a' + 26;
		} else if (c >= '0' && c <= '9') {
			value = c - '0' + 52;
		} else if (c == '-') {
			value = 62;
		} else if (c == '_') {
			value = 63;
		} else {
			break;
		}
		buffer = ((buffer << 6) | value) & 0xffffff;
		bits += 6;
		if (bits >= 8) {
			bits -= 8;
			out.push_back(char((buffer >> bits) & 0xff));
		}
	}
	return out;
}

TokenSet PostGrant(const Endpoints &ep, const std::map<std::string, std::string> &params,
                   const std::vector<std::string> &hide = {}) {
	if (!ep.Ok()) {
		TokenSet out;
		out.error = ep.error.empty() ? "no token endpoint" : ep.error;
		return out;
	}
	auto response = HttpPostForm(ep.token_endpoint, params);
	if (!response.Ok()) {
		HideIn(response.body, hide);
	}
	return ParseTokenResponse(response);
}

} // namespace

//! Every token endpoint answer goes through here: 2xx with an access_token is a
//! grant; anything else is the protocol's error/error_description, or the raw
//! transport failure. Nothing is inferred.
TokenSet ParseTokenResponse(const HttpResult &response) {
	TokenSet out;
	if (!response.error.empty()) {
		out.error = response.error;
		return out;
	}
	Json json(response.body);
	if (response.Ok()) {
		out.access_token = json.Str("access_token");
		out.refresh_token = json.Str("refresh_token");
		out.issued_token_type = json.Str("issued_token_type");
		out.token_type = json.Str("token_type");
		auto expires_in = json.Int("expires_in");
		static constexpr int64_t A_YEAR = int64_t(366) * 86400;
		if (expires_in > A_YEAR) { // a year: past that the value is nonsense, and unclamped it
			expires_in = A_YEAR;   // could overflow the epoch arithmetic (the review's finding)
		}
		out.expires_at = expires_in > 0 ? NowSeconds() + expires_in : 0;
		if (out.access_token.empty()) {
			out.error = "the token endpoint answered 2xx without an access_token";
		}
		return out;
	}
	out.error_code = Printable(json.Str("error").substr(0, 64));
	auto description = Printable(json.Str("error_description"));
	out.error = out.error_code.empty() ? ("HTTP " + std::to_string(response.status) + " from the token endpoint")
	                                   : (out.error_code + (description.empty() ? "" : (": " + description)));
	return out;
}

namespace {

// the transport in force (spec 013): the calling thread's scope, else the process's default, else none
std::mutex default_transport_lock;
std::shared_ptr<Transport> default_transport;
thread_local std::shared_ptr<Transport> scoped_transport;

thread_local bool in_transport = false; // a transport calling back into the module reaches the built-in client

void Redact(std::string &error, const std::string &presented); // below, with the exchanges

//! A consumer's error text may echo the request: never what it carried - the Authorization header's value
//! (and its token), the form's values, or a body.
void HideRequest(std::string &error, const std::map<std::string, std::string> &headers, const std::string &body,
                 const std::string &content_type) {
	for (auto &header : headers) {
		std::string name = header.first;
		std::transform(name.begin(), name.end(), name.begin(), [](unsigned char c) { return std::tolower(c); });
		if (name == "authorization") {
			Redact(error, header.second);
			auto space = header.second.find(' ');
			if (space != std::string::npos) {
				Redact(error, header.second.substr(space + 1));
			}
		}
	}
	if (content_type == "application/x-www-form-urlencoded") {
		size_t start = 0;
		while (start <= body.size()) {
			auto end = body.find('&', start);
			auto pair = body.substr(start, end == std::string::npos ? std::string::npos : end - start);
			auto equals = pair.find('=');
			if (equals != std::string::npos) {
				auto encoded = pair.substr(equals + 1);
				Redact(error, encoded);
				std::string decoded; // a transport may quote what it sent, or what it meant
				for (size_t i = 0; i < encoded.size(); i++) {
					if (encoded[i] == '%' && i + 2 < encoded.size() && std::isxdigit((unsigned char)encoded[i + 1]) &&
					    std::isxdigit((unsigned char)encoded[i + 2])) {
						decoded += char(std::stoi(encoded.substr(i + 1, 2), nullptr, 16));
						i += 2;
					} else {
						decoded += encoded[i] == '+' ? ' ' : encoded[i];
					}
				}
				Redact(error, decoded);
			}
			if (end == std::string::npos) {
				break;
			}
			start = end + 1;
		}
	} else {
		Redact(error, body);
	}
}

std::shared_ptr<Transport> CurrentTransport() {
	if (scoped_transport) {
		return scoped_transport;
	}
	std::lock_guard<std::mutex> guard(default_transport_lock);
	return default_transport;
}

//! The built-in client: httplib, TLS where the build has it.
HttpResult BuiltInSend(const std::string &method, const std::string &url,
                       const std::map<std::string, std::string> &headers, const std::string &body,
                       const std::string &content_type, int timeout_seconds) {
#ifdef DUCKDB_EXT_COMMON_OIDC_NO_BUILTIN
	(void)method, (void)url, (void)headers, (void)body, (void)content_type, (void)timeout_seconds;
	HttpResult out;
	out.error = "this build has no built-in HTTP client (no sockets) - set a transport (SetDefaultTransport)";
	return out;
#else
	auto parts = ParseUrl(url);
	hl::Headers request_headers;
	for (auto &header : headers) {
		request_headers.emplace(header.first, header.second);
	}
	return Run(parts, timeout_seconds, [&](auto &client) {
		hl::Request request;
		request.method = method;
		request.path = parts.path;
		request.headers = request_headers;
		if (!body.empty() || !content_type.empty()) {
			request.body = body;
			request.set_header("Content-Type", content_type.empty() ? "application/octet-stream" : content_type);
		}
		return client.send(request);
	});
#endif
}

} // namespace

void SetDefaultTransport(Transport transport) {
	std::lock_guard<std::mutex> guard(default_transport_lock);
	default_transport = transport ? std::make_shared<Transport>(std::move(transport)) : nullptr;
}

TransportScope::TransportScope(Transport transport) : previous(scoped_transport) {
	// an empty one is kept as such: the built-in client for this scope, whatever the default
	scoped_transport = std::make_shared<Transport>(std::move(transport));
}

TransportScope::~TransportScope() {
	scoped_transport = std::move(previous);
}

void SetDefaultCaBundle(std::string path) {
	std::lock_guard<std::mutex> guard(default_ca_bundle_lock);
	default_ca_bundle = std::move(path);
}

CaBundleScope::CaBundleScope(std::string path, CaTrust trust)
    : previous(scoped_ca_bundle), previous_trust(scoped_ca_trust) {
	// an empty one is kept as such: the system roots alone for this scope, whatever the default
	scoped_ca_bundle = std::make_shared<const std::string>(std::move(path));
	scoped_ca_trust = trust;
}

CaBundleScope::~CaBundleScope() {
	scoped_ca_bundle = std::move(previous);
	scoped_ca_trust = previous_trust;
}

HttpResult HttpSend(const std::string &method, const std::string &url,
                    const std::map<std::string, std::string> &headers, const std::string &body,
                    const std::string &content_type, int timeout_seconds) {
	auto transport = in_transport ? nullptr : CurrentTransport();
	if (!transport || !*transport) {
		return BuiltInSend(method, url, headers, body, content_type, timeout_seconds);
	}
	// the same URL rules whoever carries the request: http(s) only, a well-formed authority
	auto parts = ParseUrl(url);
	if (!parts.error.empty()) {
		HttpResult refused;
		refused.error = parts.error;
		return refused;
	}
	struct Entered {
		Entered() {
			in_transport = true;
		}
		~Entered() {
			in_transport = false;
		}
	} entered;
	auto out = (*transport)(method, url, headers, body, content_type, timeout_seconds);
	HideRequest(out.error, headers, body, content_type);
	return out;
}

HttpResult HttpGet(const std::string &url, int timeout_seconds) {
	return HttpSend("GET", url, {}, "", "", timeout_seconds);
}

HttpResult HttpPostForm(const std::string &url, const std::map<std::string, std::string> &params, int timeout_seconds) {
	return HttpSend("POST", url, {}, FormEncode(params), "application/x-www-form-urlencoded", timeout_seconds);
}

Endpoints Discover(const std::string &issuer_url, int timeout_seconds) {
	Endpoints out;
	auto issuer = issuer_url;
	while (!issuer.empty() && issuer.back() == '/') {
		issuer.pop_back();
	}
	out.issuer = issuer;
	return ParseDiscoveryDocument(issuer, HttpGet(issuer + "/.well-known/openid-configuration", timeout_seconds));
}

Endpoints ParseDiscoveryDocument(const std::string &issuer, const HttpResult &response) {
	Endpoints out;
	out.issuer = issuer;
	if (!response.Ok()) {
		out.error =
		    response.error.empty() ? ("discovery answered HTTP " + std::to_string(response.status)) : response.error;
		return out;
	}
	Json json(response.body);
	auto advertised = json.Str("issuer");
	// normalised exactly like the asked-for issuer: some IdPs canonically end in '/' (Azure AD v1)
	while (!advertised.empty() && advertised.back() == '/') {
		advertised.pop_back();
	}
	// RFC 8414: the document must speak for the issuer it was asked about — adopting a different one
	// would let a compromised document redirect every flow
	if (advertised != issuer) {
		out.error = "discovery issuer mismatch: asked \"" + issuer + "\", document says \"" + advertised + "\"";
		return out;
	}
	out.token_endpoint = json.Str("token_endpoint");
	out.device_authorization_endpoint = json.Str("device_authorization_endpoint");
	out.authorization_endpoint = json.Str("authorization_endpoint");
	out.revocation_endpoint = json.Str("revocation_endpoint");
	out.pkce_s256 = json.ArrayHas("code_challenge_methods_supported", "S256");
	if (out.token_endpoint.empty()) {
		out.error = "discovery document carries no token_endpoint";
		return out;
	}
	// an https issuer whose document names a cleartext endpoint is a downgrade: the credentials the
	// flows POST must not travel weaker than the discovery did (the review's finding)
	if (issuer.rfind("https://", 0) == 0) {
		for (const auto *endpoint : {&out.token_endpoint, &out.device_authorization_endpoint,
		                             &out.authorization_endpoint, &out.revocation_endpoint}) {
			if (!endpoint->empty() && endpoint->rfind("https://", 0) != 0) {
				out.error = "discovery names a cleartext endpoint for an https issuer - refused: " + *endpoint;
				return out;
			}
		}
	}
	return out;
}

TokenSet ClientCredentials(const Endpoints &ep, const std::string &client_id, const std::string &client_secret,
                           const std::string &scope) {
	std::map<std::string, std::string> params {
	    {"grant_type", "client_credentials"}, {"client_id", client_id}, {"client_secret", client_secret}};
	if (!scope.empty()) {
		params["scope"] = scope;
	}
	return PostGrant(ep, params);
}

namespace {

void Redact(std::string &error, const std::string &presented); // below, with the exchanges

#ifdef DUCKDB_EXT_COMMON_OIDC_TLS
//! A string as JSON text.
std::string JsonQuote(const std::string &text) {
	std::string out = "\"";
	for (unsigned char c : text) {
		switch (c) {
		case '"':
			out += "\\\"";
			break;
		case '\\':
			out += "\\\\";
			break;
		default:
			if (c < 0x20) {
				char buffer[8];
				snprintf(buffer, sizeof(buffer), "\\u%04x", c);
				out += buffer;
			} else {
				out += char(c);
			}
		}
	}
	return out + "\"";
}
#endif

//! A parameter's value, or "" - never inserting one (an empty client_assertion would change the request).
std::string Param(const std::map<std::string, std::string> &params, const char *key) {
	auto found = params.find(key);
	return found == params.end() ? std::string() : found->second;
}

//! Overwrite a parameter's value where there is one.
void WipeParam(std::map<std::string, std::string> &params, const char *key) {
	auto found = params.find(key);
	if (found != params.end()) {
		volatile char *bytes = found->second.empty() ? nullptr : &found->second[0];
		for (size_t i = 0; i < found->second.size(); i++) {
			bytes[i] = 0;
		}
		found->second.clear();
	}
}

void WipeString(std::string &text) {
	volatile char *bytes = text.empty() ? nullptr : &text[0];
	for (size_t i = 0; i < text.size(); i++) {
		bytes[i] = 0;
	}
	text.clear();
}

constexpr const char *JWT_BEARER_ASSERTION = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

//! The client's proof in a grant's form: an assertion (signed here, for this endpoint, or a federated one as
//! is, of its `assertion_type`), or the secret. False with `error` when a key cannot sign.
bool AddClientAuth(std::map<std::string, std::string> &params, const Endpoints &ep, const ClientAuth &auth,
                   std::string &error) {
	if (!ep.Ok()) {
		error = ep.error.empty() ? "no token endpoint" : ep.error;
		return false;
	}
	params["client_id"] = auth.client_id;
	std::string assertion = auth.assertion;
	auto assertion_type = auth.assertion_type.empty() ? std::string(JWT_BEARER_ASSERTION) : auth.assertion_type;
	if (!auth.private_key_pem.empty()) {
		// RFC 7523 §2.2: an assertion this client signs is jwt-bearer; another type is the platform's own token
		if (assertion_type != JWT_BEARER_ASSERTION) {
			error = "a client assertion signed with a private key is jwt-bearer, not " + assertion_type;
			return false;
		}
		// the token endpoint, as RFC 7523 and Entra, Okta, Keycloak have it; Auth0 wants its issuer URL
		auto audience = auth.assertion_audience.empty() ? ep.token_endpoint : auth.assertion_audience;
		auto signed_assertion =
		    SignClientAssertion(auth.client_id, audience, auth.private_key_pem, auth.key_id, auth.certificate_pem);
		if (!signed_assertion.error.empty()) {
			error = signed_assertion.error;
			return false;
		}
		assertion = std::move(signed_assertion.jwt);
	}
	if (assertion.empty() && !auth.assertion_type.empty()) {
		// a type names an assertion: without one it would go unused and the client's proof be another than asked
		error = "an assertion type (" + auth.assertion_type + ") without an assertion";
		return false;
	}
	if (!assertion.empty()) {
		params["client_assertion_type"] = assertion_type;
		params["client_assertion"] = std::move(assertion);
	} else if (!auth.client_secret.empty()) {
		params["client_secret"] = auth.client_secret;
	}
	return true;
}

//! A dotted-quad IPv4 literal, strictly: four decimal octets, nothing else (a DNS name never passes).
bool Ipv4Literal(const std::string &host, int octets[4]) {
	int count = 0;
	size_t at = 0;
	while (count < 4) {
		size_t digits = 0;
		int value = 0;
		while (at < host.size() && std::isdigit(static_cast<unsigned char>(host[at])) && digits < 3) {
			value = value * 10 + (host[at] - '0');
			at++;
			digits++;
		}
		if (digits == 0 || value > 255) {
			return false;
		}
		octets[count++] = value;
		if (count < 4) {
			if (at >= host.size() || host[at] != '.') {
				return false;
			}
			at++;
		}
	}
	return at == host.size();
}

//! A platform endpoint: loopback (127.0.0.0/8, ::1, localhost) or link-local (169.254.0.0/16), by literal address
//! only - an environment variable must not redirect a request that carries an identity header, and a name that
//! merely starts like one resolves wherever its owner wants.
bool LocalEndpoint(const std::string &url) {
	auto scheme = url.find("://");
	if (scheme == std::string::npos) {
		return false;
	}
	auto authority_end = url.find('/', scheme + 3);
	auto authority =
	    url.substr(scheme + 3, authority_end == std::string::npos ? std::string::npos : authority_end - scheme - 3);
	if (authority.find('@') != std::string::npos) {
		return false; // userinfo: a host that is not what it reads as
	}
	auto parts = ParseUrl(url);
	if (!parts.error.empty()) {
		return false;
	}
	if (parts.host == "localhost" || parts.host == "::1") {
		return true;
	}
	int octets[4];
	return Ipv4Literal(parts.host, octets) && (octets[0] == 127 || (octets[0] == 169 && octets[1] == 254));
}

//! A platform's token answer: access_token, and expires_in / expires_on as a number or a string (Azure sends
//! strings).
TokenSet ParsePlatformToken(HttpResult response, const std::string &source, const std::vector<std::string> &hide) {
	TokenSet out;
	HideIn(response.body, hide);
	if (!response.error.empty()) {
		out.error = source + ": " + response.error;
		out.error_code = "unreachable";
		return out;
	}
	Json json(response.body);
	if (!response.Ok()) {
		auto code = Printable(json.Str("error").substr(0, 64));
		auto description = Printable(json.Str("error_description"));
		out.error_code = code;
		out.error = source + " answered HTTP " + std::to_string(response.status) + (code.empty() ? "" : ": " + code) +
		            (description.empty() ? "" : " - " + description);
		return out;
	}
	out.access_token = json.Str("access_token");
	if (out.access_token.empty()) {
		out.access_token = json.Str("value"); // GitHub's id-token answer
	}
	auto number = [&](const char *key) -> int64_t {
		auto as_int = json.Int(key);
		if (as_int > 0) {
			return as_int;
		}
		auto as_text = json.Str(key);
		return as_text.empty() ? 0 : std::strtoll(as_text.c_str(), nullptr, 10);
	};
	static constexpr int64_t A_YEAR = int64_t(366) * 86400;
	auto now = NowSeconds();
	auto expires_in = number("expires_in");
	auto expires_on = number("expires_on");
	if (expires_in > 0) {
		out.expires_at = now + std::min(expires_in, A_YEAR);
	} else if (expires_on > now) {
		out.expires_at = std::min(expires_on, now + A_YEAR);
	} else if (!out.access_token.empty()) {
		// no expiry in the answer (GitHub's): the JWT's own `exp`, read for the expiry only - a cache must not
		// serve it forever
		auto first = out.access_token.find('.');
		auto second = first == std::string::npos ? std::string::npos : out.access_token.find('.', first + 1);
		if (second != std::string::npos) {
			Json claims(Base64UrlDecode(out.access_token.substr(first + 1, second - first - 1)));
			auto exp = claims.Int("exp");
			if (exp > now) {
				out.expires_at = std::min(exp, now + A_YEAR);
			}
		}
	}
	if (out.access_token.empty()) {
		out.error = source + " answered without a token";
	}
	return out;
}

} // namespace

SignedAssertion SignClientAssertion(const std::string &client_id, const std::string &audience,
                                    const std::string &private_key_pem, const std::string &key_id,
                                    const std::string &certificate_pem) {
	SignedAssertion out;
#ifndef DUCKDB_EXT_COMMON_OIDC_TLS
	(void)client_id;
	(void)audience;
	(void)private_key_pem;
	(void)key_id;
	(void)certificate_pem;
	out.error = "a signed client assertion needs a TLS-enabled build (DUCKDB_EXT_COMMON_OIDC_TLS)";
	return out;
#else
	// ES256 is P-256 exactly: another 256-bit curve (secp256k1, brainpool) would sign what the header does not say
	auto IsP256 = [](EVP_PKEY *pkey) {
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
		char group[64] = {0};
		size_t length = 0;
		return EVP_PKEY_get_group_name(pkey, group, sizeof(group), &length) == 1 &&
		       std::string(group, length) == "prime256v1";
#else
		auto ec = EVP_PKEY_get0_EC_KEY(pkey);
		return ec && EC_GROUP_get_curve_name(EC_KEY_get0_group(ec)) == NID_X9_62_prime256v1;
#endif
	};
	if (client_id.empty() || audience.empty()) {
		out.error = "a client assertion needs a client id and an audience";
		return out;
	}
	// no passphrase: an encrypted key is refused (a prompt on the terminal is never the answer here)
	auto no_passphrase = [](char *, int, int, void *) -> int {
		return 0;
	};
	std::unique_ptr<BIO, decltype(&BIO_free)> key_bio(
	    BIO_new_mem_buf(private_key_pem.data(), int(private_key_pem.size())), BIO_free);
	std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> key(
	    key_bio ? PEM_read_bio_PrivateKey(key_bio.get(), nullptr, no_passphrase, nullptr) : nullptr, EVP_PKEY_free);
	if (!key) {
		out.error = "the private key is not an unencrypted PEM key";
		return out;
	}
	std::string alg;
	auto type = EVP_PKEY_base_id(key.get());
	if (type == EVP_PKEY_RSA) {
		if (EVP_PKEY_bits(key.get()) < 2048) {
			out.error = "the RSA key is shorter than 2048 bits";
			return out;
		}
		alg = "RS256";
	} else if (type == EVP_PKEY_EC && IsP256(key.get())) {
		alg = "ES256";
	} else {
		out.error = "the private key is neither RSA nor EC P-256";
		return out;
	}
	std::string header = "{\"alg\":\"" + alg + "\",\"typ\":\"JWT\"";
	if (!key_id.empty()) {
		header += ",\"kid\":" + JsonQuote(key_id);
	}
	if (!certificate_pem.empty()) {
		std::unique_ptr<BIO, decltype(&BIO_free)> cert_bio(
		    BIO_new_mem_buf(certificate_pem.data(), int(certificate_pem.size())), BIO_free);
		std::unique_ptr<X509, decltype(&X509_free)> cert(
		    cert_bio ? PEM_read_bio_X509(cert_bio.get(), nullptr, nullptr, nullptr) : nullptr, X509_free);
		if (!cert) {
			out.error = "the certificate is not a PEM certificate";
			return out;
		}
		unsigned char *der = nullptr;
		auto der_size = i2d_X509(cert.get(), &der);
		if (der_size <= 0) {
			out.error = "the certificate could not be encoded";
			return out;
		}
		unsigned char sha1[EVP_MAX_MD_SIZE];
		unsigned int sha1_size = 0;
		unsigned char sha256[EVP_MAX_MD_SIZE];
		unsigned int sha256_size = 0;
		EVP_Digest(der, size_t(der_size), sha1, &sha1_size, EVP_sha1(), nullptr);
		EVP_Digest(der, size_t(der_size), sha256, &sha256_size, EVP_sha256(), nullptr);
		OPENSSL_free(der);
		// x5t: SHA-1 of the DER, which Entra matches certificates by; x5t#S256 for everyone else
		header += ",\"x5t\":\"" + Base64Url(std::string(reinterpret_cast<char *>(sha1), sha1_size)) + "\"";
		header += ",\"x5t#S256\":\"" + Base64Url(std::string(reinterpret_cast<char *>(sha256), sha256_size)) + "\"";
	}
	header += "}";
	auto now = NowSeconds();
	std::string payload = "{\"iss\":" + JsonQuote(client_id) + ",\"sub\":" + JsonQuote(client_id) +
	                      ",\"aud\":" + JsonQuote(audience) + ",\"jti\":\"" + RandomUrlSafe(18) +
	                      "\",\"iat\":" + std::to_string(now) + ",\"exp\":" + std::to_string(now + 300) + "}";
	auto input = Base64Url(header) + "." + Base64Url(payload);
	std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
	size_t signature_size = 0;
	if (!ctx || EVP_DigestSignInit(ctx.get(), nullptr, EVP_sha256(), nullptr, key.get()) != 1 ||
	    EVP_DigestSign(ctx.get(), nullptr, &signature_size, reinterpret_cast<const unsigned char *>(input.data()),
	                   input.size()) != 1) {
		out.error = "signing the client assertion failed";
		return out;
	}
	std::string signature(signature_size, '\0');
	if (EVP_DigestSign(ctx.get(), reinterpret_cast<unsigned char *>(&signature[0]), &signature_size,
	                   reinterpret_cast<const unsigned char *>(input.data()), input.size()) != 1) {
		out.error = "signing the client assertion failed";
		return out;
	}
	signature.resize(signature_size);
	if (alg == "ES256") {
		// JWS wants r || s, 32 bytes each; OpenSSL gives a DER ECDSA-Sig-Value
		auto der = reinterpret_cast<const unsigned char *>(signature.data());
		std::unique_ptr<ECDSA_SIG, decltype(&ECDSA_SIG_free)> sig(d2i_ECDSA_SIG(nullptr, &der, long(signature.size())),
		                                                          ECDSA_SIG_free);
		if (!sig) {
			out.error = "signing the client assertion failed";
			return out;
		}
		const BIGNUM *r = nullptr;
		const BIGNUM *s = nullptr;
		ECDSA_SIG_get0(sig.get(), &r, &s);
		std::string raw(64, '\0');
		BN_bn2binpad(r, reinterpret_cast<unsigned char *>(&raw[0]), 32);
		BN_bn2binpad(s, reinterpret_cast<unsigned char *>(&raw[32]), 32);
		signature = raw;
	}
	out.jwt = input + "." + Base64Url(signature);
	return out;
#endif
}

TokenSet ClientCredentials(const Endpoints &ep, const ClientAuth &auth, const std::string &scope,
                           const std::map<std::string, std::string> &extra) {
	std::map<std::string, std::string> params {{"grant_type", "client_credentials"}};
	std::string error;
	if (!AddClientAuth(params, ep, auth, error)) {
		TokenSet refused;
		refused.error = error;
		refused.error_code = "invalid_client";
		return refused;
	}
	if (!scope.empty()) {
		params["scope"] = scope;
	}
	for (auto &param : extra) {
		params.emplace(param.first, param.second);
	}
	auto out = PostGrant(ep, params, {Param(params, "client_assertion"), auth.client_secret});
	if (!out.Ok()) {
		Redact(out.error, Param(params, "client_assertion"));
		Redact(out.error, auth.client_secret);
		Redact(out.error_code, Param(params, "client_assertion"));
	}
	WipeParam(params, "client_assertion");
	WipeParam(params, "client_secret");
	return out;
}

TokenSet ManagedIdentityToken(const ManagedIdentity &identity, int timeout_seconds) {
	TokenSet out;
	if (identity.resource.empty()) {
		out.error = "managed identity: no resource to ask a token for";
		return out;
	}
	auto endpoint = std::getenv("IDENTITY_ENDPOINT");
	auto secret = std::getenv("IDENTITY_HEADER");
	if (endpoint && *endpoint && secret && *secret) {
		// App Service, Functions, Container Apps: the platform's local endpoint, and its header
		if (!LocalEndpoint(endpoint)) {
			out.error = "managed identity: IDENTITY_ENDPOINT is not a loopback or link-local address - refused";
			return out;
		}
		std::map<std::string, std::string> query {{"api-version", "2019-08-01"}, {"resource", identity.resource}};
		if (!identity.client_id.empty()) {
			query["client_id"] = identity.client_id;
		}
		auto url = std::string(endpoint) + (std::string(endpoint).find('?') == std::string::npos ? "?" : "&") +
		           FormEncode(query);
		auto from_platform =
		    ParsePlatformToken(HttpSend("GET", url, {{"X-IDENTITY-HEADER", secret}}, "", "", timeout_seconds),
		                       "the managed identity endpoint", {secret});
		Redact(from_platform.error, secret);
		Redact(from_platform.error_code, secret);
		return from_platform;
	}
	if (!LocalEndpoint(identity.imds)) {
		out.error = "managed identity: the instance metadata endpoint must be loopback or link-local";
		return out;
	}
	std::map<std::string, std::string> query {{"api-version", "2018-02-01"}, {"resource", identity.resource}};
	if (!identity.client_id.empty()) {
		query["client_id"] = identity.client_id;
	}
	return ParsePlatformToken(HttpSend("GET", identity.imds + "/metadata/identity/oauth2/token?" + FormEncode(query),
	                                   {{"Metadata", "true"}}, "", "", timeout_seconds),
	                          "the Azure instance metadata service", {});
}

TokenSet GithubActionsToken(const std::string &audience, int timeout_seconds) {
	TokenSet out;
	auto url = std::getenv("ACTIONS_ID_TOKEN_REQUEST_URL");
	auto bearer = std::getenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN");
	if (!url || !*url || !bearer || !*bearer) {
		out.error = "GitHub Actions: no id token here (the job needs `permissions: id-token: write`)";
		return out;
	}
	std::string request_url = url;
	if (request_url.rfind("https://", 0) != 0 && !LocalEndpoint(request_url)) {
		out.error = "GitHub Actions: ACTIONS_ID_TOKEN_REQUEST_URL is neither https nor loopback - refused";
		return out;
	}
	if (!audience.empty()) {
		request_url += (request_url.find('?') == std::string::npos ? "?" : "&") + FormEncode({{"audience", audience}});
	}
	out = ParsePlatformToken(
	    HttpSend("GET", request_url, {{"Authorization", std::string("bearer ") + bearer}}, "", "", timeout_seconds),
	    "GitHub Actions' token service", {bearer});
	Redact(out.error, bearer);
	Redact(out.error_code, bearer);
	return out;
}

TokenSet PasswordGrant(const Endpoints &ep, const std::string &client_id, const std::string &client_secret,
                       const std::string &username, const std::string &password, const std::string &scope) {
	std::map<std::string, std::string> params {
	    {"grant_type", "password"}, {"client_id", client_id}, {"username", username}, {"password", password}};
	if (!client_secret.empty()) {
		params["client_secret"] = client_secret;
	}
	if (!scope.empty()) {
		params["scope"] = scope;
	}
	return PostGrant(ep, params);
}

namespace {
constexpr const char *ACCESS_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:access_token";
constexpr const char *REFRESH_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:refresh_token";

//! A credential the caller presented never reaches an error, even when the IdP quotes it back.
void Redact(std::string &error, const std::string &presented) {
	if (presented.size() < 8) {
		return; // no credential is this short; replacing it would cut ordinary words apart
	}
	for (auto at = error.find(presented); at != std::string::npos; at = error.find(presented, at)) {
		error.replace(at, presented.size(), "<redacted>");
	}
}

TokenSet Refused(const std::string &code, const std::string &message) {
	TokenSet refused;
	refused.error_code = code;
	refused.error = message;
	return refused;
}

//! The end of every exchange (spec 004):
//! - an answer that is not an access token (a refresh or ID token in its place) is refused, not used as one -
//!   unless a refresh token was asked for (spec 006): then that type too, with an access token beside it;
//! - a refresh token is dropped unless asked for: an exchanged token belongs to one session, and must not
//!   outlive it - a caller that asks keeps it for that session only;
//! - the presented token never reaches an error, even when the IdP quotes it back.
TokenSet FinishExchange(TokenSet out, const std::string &presented, bool with_refresh) {
	auto type_ok = out.issued_token_type.empty() || out.issued_token_type == ACCESS_TOKEN_TYPE ||
	               (with_refresh && out.issued_token_type == REFRESH_TOKEN_TYPE);
	// RFC 8693's own marker for "what access_token holds is not an access token"
	auto not_access = out.token_type.size() == 3 && std::tolower(out.token_type[0]) == 'n' &&
	                  out.token_type[1] == '_' && std::tolower(out.token_type[2]) == 'a';
	if (out.Ok() && (!type_ok || not_access)) {
		return Refused("invalid_token_type", "the exchange answered with something other than an access token");
	}
	// a refresh-typed answer only in Keycloak's shape: an access token with a distinct refresh token beside it -
	// never RFC 8693's strict shape, the refresh token itself in access_token
	if (out.Ok() && out.issued_token_type == REFRESH_TOKEN_TYPE &&
	    (out.refresh_token.empty() || out.refresh_token == out.access_token)) {
		return Refused("invalid_token_type",
		               "the exchange answered with a refresh token and no access token beside it");
	}
	if (!with_refresh || !out.Ok()) {
		out.refresh_token.clear();
	}
	if (!out.Ok()) {
		out.access_token.clear();
		out.issued_token_type.clear();
		Redact(out.error, presented);
	}
	return out;
}
} // namespace

TokenSet TokenExchange(const Endpoints &ep, const std::string &client_id, const std::string &client_secret,
                       const std::string &subject_token, const std::string &audience, const std::string &scope,
                       const std::string &resource, bool with_refresh) {
	ClientAuth auth;
	auth.client_id = client_id;
	auth.client_secret = client_secret;
	return TokenExchange(ep, auth, subject_token, audience, scope, resource, with_refresh);
}

TokenSet TokenExchange(const Endpoints &ep, const ClientAuth &auth, const std::string &subject_token,
                       const std::string &audience, const std::string &scope, const std::string &resource,
                       bool with_refresh) {
	if (subject_token.empty()) {
		return Refused("invalid_request", "token exchange: no subject token");
	}
	if (audience.empty() && scope.empty() && resource.empty()) {
		// the IdP would answer with a token for every audience the client may reach
		return Refused("invalid_request", "token exchange: no audience, resource or scope to exchange for");
	}
	std::map<std::string, std::string> params {
	    {"grant_type", "urn:ietf:params:oauth:grant-type:token-exchange"},
	    {"subject_token", subject_token},
	    {"subject_token_type", ACCESS_TOKEN_TYPE},
	    {"requested_token_type", with_refresh ? REFRESH_TOKEN_TYPE : ACCESS_TOKEN_TYPE}};
	std::string error;
	if (!AddClientAuth(params, ep, auth, error)) {
		return Refused("invalid_client", error);
	}
	if (!audience.empty()) {
		params["audience"] = audience;
	}
	if (!scope.empty()) {
		params["scope"] = scope;
	}
	if (!resource.empty()) {
		params["resource"] = resource;
	}
	auto out =
	    FinishExchange(PostGrant(ep, params, {subject_token, Param(params, "client_assertion"), auth.client_secret}),
	                   subject_token, with_refresh);
	Redact(out.error, Param(params, "client_assertion"));
	Redact(out.error, auth.client_secret);
	WipeParam(params, "client_assertion");
	WipeParam(params, "client_secret");
	return out;
}

TokenSet OnBehalfOf(const Endpoints &ep, const std::string &client_id, const std::string &client_secret,
                    const std::string &assertion, const std::string &scope, bool with_refresh) {
	ClientAuth auth;
	auth.client_id = client_id;
	auth.client_secret = client_secret;
	return OnBehalfOf(ep, auth, assertion, scope, with_refresh);
}

TokenSet OnBehalfOf(const Endpoints &ep, const ClientAuth &auth, const std::string &assertion, const std::string &scope,
                    bool with_refresh) {
	if (assertion.empty() || scope.empty()) {
		return Refused("invalid_request", "on-behalf-of: an assertion and a scope are required");
	}
	std::map<std::string, std::string> params {{"grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer"},
	                                           {"assertion", assertion},
	                                           {"requested_token_use", "on_behalf_of"},
	                                           {"scope", scope}};
	std::string error;
	if (!AddClientAuth(params, ep, auth, error)) {
		return Refused("invalid_client", error);
	}
	auto out = FinishExchange(PostGrant(ep, params, {assertion, Param(params, "client_assertion"), auth.client_secret}),
	                          assertion, with_refresh);
	Redact(out.error, Param(params, "client_assertion"));
	Redact(out.error, auth.client_secret);
	WipeParam(params, "client_assertion");
	WipeParam(params, "client_secret");
	return out;
}

TokenSet RefreshGrant(const Endpoints &ep, const std::string &client_id, const std::string &client_secret,
                      const std::string &refresh_token, const std::string &scope) {
	std::map<std::string, std::string> params {
	    {"grant_type", "refresh_token"}, {"client_id", client_id}, {"refresh_token", refresh_token}};
	if (!client_secret.empty()) {
		params["client_secret"] = client_secret;
	}
	if (!scope.empty()) {
		params["scope"] = scope;
	}
	auto out = PostGrant(ep, params, {refresh_token});
	if (!out.Ok()) {
		Redact(out.error, refresh_token); // a refresh token lives long: never in an error either
	}
	return out;
}

RevokeResult Revoke(const Endpoints &ep, const std::string &client_id, const std::string &client_secret,
                    const std::string &token, const std::string &token_type_hint) {
	RevokeResult out;
	if (ep.revocation_endpoint.empty()) {
		out.error = "the issuer advertises no revocation_endpoint (RFC 7009 not offered)";
		return out;
	}
	std::map<std::string, std::string> params {{"token", token}, {"client_id", client_id}};
	if (!token_type_hint.empty()) {
		params["token_type_hint"] = token_type_hint;
	}
	if (!client_secret.empty()) {
		params["client_secret"] = client_secret;
	}
	auto response = HttpPostForm(ep.revocation_endpoint, params);
	HideIn(response.body, {token, client_secret});
	if (response.Ok()) {
		out.ok = true;
		return out;
	}
	if (!response.error.empty()) {
		out.error = response.error;
	} else {
		Json json(response.body);
		out.error_code = Printable(json.Str("error").substr(0, 64));
		auto description = Printable(json.Str("error_description"));
		out.error = out.error_code.empty()
		                ? ("HTTP " + std::to_string(response.status) + " from the revocation endpoint")
		                : (out.error_code + (description.empty() ? "" : (": " + description)));
	}
	Redact(out.error, token);
	return out;
}

DeviceAuthorization DeviceBegin(const Endpoints &ep, const std::string &client_id, const std::string &scope,
                                const std::map<std::string, std::string> &extra) {
	DeviceAuthorization out;
	if (!ep.Ok()) {
		out.error = ep.error.empty() ? "no endpoints" : ep.error;
		return out;
	}
	if (ep.device_authorization_endpoint.empty()) {
		out.error = "the issuer advertises no device_authorization_endpoint (RFC 8628 not offered)";
		return out;
	}
	std::map<std::string, std::string> params {{"client_id", client_id}};
	if (!scope.empty()) {
		params["scope"] = scope;
	}
	// PKCE on the device flow (spec 017): an issuer that advertises S256 may require it here too (Keycloak does
	// for a client with PKCE enforced); one that advertises nothing (Entra) is sent none
	std::string verifier;
	if (ep.pkce_s256) {
		verifier = RandomUrlSafe(32);
		params["code_challenge"] = PkceChallenge(verifier);
		params["code_challenge_method"] = "S256";
	}
	for (auto &param : extra) {
		params.emplace(param.first, param.second);
	}
	auto begun = ParseDeviceAuthorization(HttpPostForm(ep.device_authorization_endpoint, params));
	if (begun.Ok()) {
		begun.code_verifier = std::move(verifier);
	}
	return begun;
}

DeviceAuthorization ParseDeviceAuthorization(const HttpResult &response) {
	DeviceAuthorization out;
	if (!response.Ok()) {
		Json json(response.body);
		auto code = json.Str("error");
		out.error = !response.error.empty() ? response.error
		            : code.empty()          ? ("HTTP " + std::to_string(response.status))
		                           : (Printable(code.substr(0, 64)) + ": " + Printable(json.Str("error_description")));
		return out;
	}
	Json json(response.body);
	out.device_code = json.Str("device_code");
	out.user_code = json.Str("user_code");
	out.verification_uri = json.Str("verification_uri");
	out.verification_uri_complete = json.Str("verification_uri_complete");
	auto interval = json.Int("interval");
	if (interval > 0) {
		out.interval = interval > 900 ? 900 : interval; // a malicious interval must not become a sleep
	}
	auto expires_in = json.Int("expires_in");
	if (expires_in > 0) {
		out.expires_in = expires_in > 86400 ? 86400 : expires_in;
	}
	if (out.device_code.empty()) {
		out.error = "device authorization answered without a device_code";
	}
	return out;
}

TokenSet DevicePoll(const Endpoints &ep, const std::string &client_id, const std::string &device_code,
                    const std::string &code_verifier, int64_t interval_seconds, int64_t deadline_epoch_seconds,
                    const std::function<bool()> &cancelled) {
	auto interval = interval_seconds < 0 ? 0 : interval_seconds;
	auto is_cancelled = [&] {
		return cancelled && cancelled();
	};
	while (true) {
		if (is_cancelled()) {
			TokenSet out;
			out.error = "device flow cancelled";
			out.error_code = "cancelled";
			return out;
		}
		std::map<std::string, std::string> grant {{"grant_type", "urn:ietf:params:oauth:grant-type:device_code"},
		                                          {"client_id", client_id},
		                                          {"device_code", device_code}};
		if (!code_verifier.empty()) {
			grant["code_verifier"] = code_verifier; // the device request sent its challenge (spec 017)
		}
		auto result = PostGrant(ep, grant, {device_code, code_verifier}); // never echoed into an error
		if (result.Ok()) {
			return result;
		}
		if (result.error_code == "slow_down") {
			interval = interval + 5 > 3600 ? 3600 : interval + 5; // RFC 8628 §3.5, bounded
		} else if (result.error_code != "authorization_pending") {
			return result; // denied, expired, transport - the caller's to report
		}
		// subtraction, not addition: a hostile interval must not overflow the guard into an
		// unbounded sleep (the review's finding) - the promise is that the poll never outlives
		// the deadline, whatever the server answers
		if (interval >= deadline_epoch_seconds - NowSeconds()) {
			result.error = "device flow timed out before the user approved";
			result.error_code = "expired_token";
			return result;
		}
		for (int64_t slept = 0; slept < interval; slept++) {
			if (is_cancelled()) {
				TokenSet out;
				out.error = "device flow cancelled";
				out.error_code = "cancelled";
				return out;
			}
			std::this_thread::sleep_for(std::chrono::seconds(1));
		}
	}
}

std::string PkceChallenge(const std::string &verifier) {
	return Base64Url(Sha256(verifier));
}

std::string RandomUrlSafe(size_t bytes) {
	// the OS CSPRNG on every platform the consumers ship (spec 003); it throws when the OS has no
	// entropy source to give, and a login without randomness must fail rather than go on predictable
	std::random_device device;
	std::string raw;
	raw.reserve(bytes);
	while (raw.size() < bytes) {
		auto value = device();
		for (size_t i = 0; i < sizeof(value) && raw.size() < bytes; i++) {
			raw.push_back(char((value >> (i * 8)) & 0xff));
		}
	}
	return Base64Url(raw);
}

AuthorizationRequest BuildAuthorizationRequest(const Endpoints &ep, const std::string &client_id,
                                               const std::string &redirect_uri, const std::string &scope,
                                               const std::map<std::string, std::string> &extra) {
	AuthorizationRequest out;
	if (!ep.Ok()) {
		out.error = ep.error.empty() ? "no endpoints" : ep.error;
		return out;
	}
	if (ep.authorization_endpoint.empty()) {
		out.error = "the issuer advertises no authorization_endpoint (no browser login offered)";
		return out;
	}
	out.state = RandomUrlSafe(32);
	out.verifier = RandomUrlSafe(32);
	out.redirect_uri = redirect_uri;
	std::map<std::string, std::string> params {{"response_type", "code"},
	                                           {"client_id", client_id},
	                                           {"redirect_uri", redirect_uri},
	                                           {"state", out.state},
	                                           {"code_challenge", PkceChallenge(out.verifier)},
	                                           {"code_challenge_method", "S256"}};
	if (!scope.empty()) {
		params["scope"] = scope;
	}
	for (auto &param : extra) {
		// never over the flow's own parameters, and never one that would replace the request (JAR/PAR) or move its
		// answer away from the loopback redirect
		if (param.first == "request" || param.first == "request_uri" || param.first == "response_mode") {
			continue;
		}
		params.emplace(param.first, param.second);
	}
	auto separator = ep.authorization_endpoint.find('?') == std::string::npos ? "?" : "&";
	out.url = ep.authorization_endpoint + separator + FormEncode(params);
	return out;
}

TokenSet ExchangeAuthorizationCode(const Endpoints &ep, const std::string &client_id, const std::string &code,
                                   const std::string &verifier, const std::string &redirect_uri) {
	return PostGrant(ep, {{"grant_type", "authorization_code"},
	                      {"client_id", client_id},
	                      {"code", code},
	                      {"code_verifier", verifier},
	                      {"redirect_uri", redirect_uri}});
}

struct LoopbackRedirect::Impl {
#ifndef DUCKDB_EXT_COMMON_OIDC_NO_BUILTIN
	hl::Server server;
	std::thread thread;
#endif
	int port = 0;
	bool started = false;
	std::mutex mutex;
	std::condition_variable arrived;
	std::string expected_state;
	bool done = false;
	Result result;

	void Stop() {
#ifndef DUCKDB_EXT_COMMON_OIDC_NO_BUILTIN
		server.stop();
		if (thread.joinable()) {
			thread.join();
		}
#endif
	}
};

LoopbackRedirect::LoopbackRedirect() : impl(new Impl()) {
}

LoopbackRedirect::~LoopbackRedirect() {
	impl->Stop();
}

bool LoopbackRedirect::Start(std::string &error) {
	auto &state = *impl;
	if (state.started) {
		error = "the login redirect receiver was already started";
		return false;
	}
	state.started = true;
#ifdef DUCKDB_EXT_COMMON_OIDC_NO_BUILTIN
	error = "this build has no loopback receiver for the login redirect (no sockets)";
	return false;
#else
	state.server.Get("/callback", [&state](const hl::Request &req, hl::Response &res) {
		res.set_header("Cache-Control", "no-store");
		res.set_header("Connection", "close");
		std::lock_guard<std::mutex> guard(state.mutex);
		// only the request carrying the state this login sent completes it; anything else - a stray
		// tab, a forged request from another local process - is refused and the wait goes on
		if (state.done || state.expected_state.empty() || req.get_param_value("state") != state.expected_state) {
			res.status = 400;
			res.set_content(CallbackPage(false), "text/html; charset=utf-8");
			return;
		}
		auto code = req.get_param_value("code");
		auto idp_error = req.get_param_value("error");
		if (!idp_error.empty() || code.empty()) {
			state.result.error_code = idp_error.empty() ? "invalid_request" : Printable(idp_error);
			auto description = Printable(req.get_param_value("error_description"));
			state.result.error = idp_error.empty()
			                         ? "the redirect carried neither a code nor an error"
			                         : (state.result.error_code + (description.empty() ? "" : ": " + description));
		} else {
			state.result.code = code;
		}
		state.done = true;
		res.set_content(CallbackPage(state.result.Ok()), "text/html; charset=utf-8");
		state.arrived.notify_all();
	});
	// the port is this receiver's alone: httplib's default options set SO_REUSEPORT (SO_REUSEADDR on
	// Windows), which would let another local socket bind the same port and take the callback (the
	// review's finding). No sharing option at all; on Windows an exclusive bind besides.
	state.server.set_socket_options([](socket_t sock) {
#ifdef _WIN32
		BOOL exclusive = TRUE;
		setsockopt(sock, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, reinterpret_cast<const char *>(&exclusive),
		           sizeof(exclusive));
#else
		(void)sock;
#endif
	});
	// a local process holding connections open must not hold the login (or its shutdown) for long
	state.server.set_read_timeout(2, 0);
	state.server.set_write_timeout(2, 0);
	state.server.set_keep_alive_max_count(1);
	// 127.0.0.1 exactly (RFC 8252 §7.3): never every interface, never a name that may resolve off-box
	state.port = state.server.bind_to_any_port("127.0.0.1");
	if (state.port <= 0) {
		error = "could not bind a loopback port for the login redirect";
		return false;
	}
	state.thread = std::thread([&state] { state.server.listen_after_bind(); });
	state.server.wait_until_ready();
	return true;
#endif
}

std::string LoopbackRedirect::RedirectUri() const {
	return "http://127.0.0.1:" + std::to_string(impl->port) + "/callback";
}

void LoopbackRedirect::Expect(const std::string &state) {
	std::lock_guard<std::mutex> guard(impl->mutex);
	impl->expected_state = state;
}

LoopbackRedirect::Result LoopbackRedirect::Wait(int64_t deadline_epoch_seconds,
                                                const std::function<bool()> &cancelled) {
	Result out;
	if (!impl->started || impl->port <= 0) {
		out.error = "the login redirect receiver is not running";
		out.error_code = "invalid_request";
		return out;
	}
	while (true) {
		{
			std::unique_lock<std::mutex> lock(impl->mutex);
			if (impl->done) {
				out = impl->result;
				if (!out.Ok() && out.error.empty()) {
					out.error = "the login redirect receiver was already used";
					out.error_code = "invalid_request";
				}
				break;
			}
			if (NowSeconds() >= deadline_epoch_seconds) {
				out.error = "the login timed out before the browser returned";
				out.error_code = "expired_token";
				impl->done = true;  // late callbacks are refused from here on
				impl->result = out; // and a second Wait reports this end
				break;
			}
			impl->arrived.wait_for(lock, std::chrono::milliseconds(200));
			if (impl->done) {
				continue;
			}
		}
		// the caller's check runs outside the lock the callback handler takes
		if (cancelled && cancelled()) {
			std::lock_guard<std::mutex> guard(impl->mutex);
			if (!impl->done) {
				out.error = "login cancelled";
				out.error_code = "cancelled";
				impl->done = true;
				impl->result = out;
				break;
			}
		}
	}
	impl->Stop();
	return out;
}

TokenSet AuthorizationCodeLogin(const Endpoints &ep, const std::string &client_id, const std::string &scope,
                                const std::function<void(const std::string &url)> &present,
                                int64_t deadline_epoch_seconds, const std::function<bool()> &cancelled,
                                const std::map<std::string, std::string> &extra) {
	TokenSet out;
	// the endpoints first: no port is bound for an issuer that has no browser flow
	auto checked = BuildAuthorizationRequest(ep, client_id, "http://127.0.0.1/callback", scope, extra);
	if (!checked.Ok()) {
		out.error = checked.error;
		return out;
	}
	LoopbackRedirect receiver;
	std::string error;
	if (!receiver.Start(error)) {
		out.error = error;
		return out;
	}
	auto request = BuildAuthorizationRequest(ep, client_id, receiver.RedirectUri(), scope, extra);
	if (!request.Ok()) {
		out.error = request.error;
		return out;
	}
	receiver.Expect(request.state); // before the browser: the IdP may redirect back at once (SSO)
	if (present) {
		present(request.url);
	}
	auto redirect = receiver.Wait(deadline_epoch_seconds, cancelled);
	if (!redirect.Ok()) {
		out.error = redirect.error;
		out.error_code = redirect.error_code;
		return out;
	}
	return ExchangeAuthorizationCode(ep, client_id, redirect.code, request.verifier, request.redirect_uri);
}

TokenCache &TokenCache::Instance() {
	static TokenCache instance;
	return instance;
}

TokenSet TokenCache::Get(const void *owner, const std::string &key, int64_t margin_seconds) {
	std::lock_guard<std::mutex> guard(mutex);
	auto entry = cache.find({owner, key});
	if (entry == cache.end()) {
		return TokenSet();
	}
	// 0 = the response carried no expiry: cached until invalidated, the caller opted into that
	if (entry->second.expires_at != 0 && entry->second.expires_at - margin_seconds <= NowSeconds()) {
		cache.erase(entry); // stale rows must not pile up for the process lifetime
		return TokenSet();
	}
	return entry->second;
}

void TokenCache::Set(const void *owner, const std::string &key, TokenSet set) {
	std::lock_guard<std::mutex> guard(mutex);
	cache[{owner, key}] = std::move(set);
}

void TokenCache::Invalidate(const void *owner, const std::string &key) {
	std::lock_guard<std::mutex> guard(mutex);
	cache.erase({owner, key});
}

void TokenCache::Clear() {
	std::lock_guard<std::mutex> guard(mutex);
	cache.clear();
}

} // namespace oidc
} // namespace DUCKDB_EXT_COMMON_OIDC_NAMESPACE
} // namespace duckdb
