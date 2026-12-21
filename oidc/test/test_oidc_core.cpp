// The OIDC client core (duckdb-ext-common spec 002, from duckdb-acl spec 060) against a fake IdP
// served in-process by the bundled httplib:
// discovery (with the RFC 8414 issuer check), client_credentials, password, refresh, the device
// flow's pending->granted poll, the browser flow (authorization code + PKCE, loopback redirect -
// spec 003) and the cache's refresh margin. Built with OIDC_TLS=1 it also proves the TLS branch is
// compiled in. No network, no sleeps beyond the
// poll's own zero-interval path. Build + run via `scripts/test_oidc.sh <duckdb tree>`.

#include "oidc_core.hpp"

// the TLS build serves https too (spec 016: a server behind a private CA): the bundled httplib with OpenSSL lives
// in its own namespace, aliased to the one the rest of the test names
#ifdef DUCKDB_EXT_COMMON_OIDC_TLS
#define CPPHTTPLIB_OPENSSL_SUPPORT
#endif
#include "httplib.hpp"
#ifdef DUCKDB_EXT_COMMON_OIDC_TLS
namespace duckdb_httplib = duckdb_httplib_openssl;
#endif

#include <atomic>
#include <chrono>
#include <functional>
#include <iostream>
#include <map>
#include <mutex>
#include <vector>

#ifndef _WIN32
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>
#endif
#include <cstdlib>
#include <set>
#include <string>
#include <thread>

#ifdef DUCKDB_EXT_COMMON_OIDC_TLS
#include <openssl/bio.h>
#include <openssl/bn.h>
#include <openssl/ecdsa.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#endif

using namespace duckdb::DUCKDB_EXT_COMMON_OIDC_NAMESPACE::oidc;

namespace {

int64_t Now() {
	return std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch())
	    .count();
}

std::string B64UrlDecode(const std::string &in) {
	std::string out;
	int buffer = 0;
	int bits = 0;
	for (char c : in) {
		int v;
		if (c >= 'A' && c <= 'Z') {
			v = c - 'A';
		} else if (c >= 'a' && c <= 'z') {
			v = c - 'a' + 26;
		} else if (c >= '0' && c <= '9') {
			v = c - '0' + 52;
		} else if (c == '-') {
			v = 62;
		} else if (c == '_') {
			v = 63;
		} else {
			break;
		}
		buffer = (buffer << 6) | v;
		bits += 6;
		if (bits >= 8) {
			bits -= 8;
			out.push_back(char((buffer >> bits) & 0xff));
		}
	}
	return out;
}

std::string Encode64Url(const std::string &raw) {
	static const char *alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
	std::string out;
	int buffer = 0, bits = 0;
	for (unsigned char c : raw) {
		buffer = ((buffer << 8) | c) & 0xffff;
		bits += 8;
		while (bits >= 6) {
			bits -= 6;
			out.push_back(alphabet[(buffer >> bits) & 0x3f]);
		}
	}
	if (bits > 0) {
		out.push_back(alphabet[(buffer << (6 - bits)) & 0x3f]);
	}
	return out;
}

//! "key":"value" or "key":number out of flat JSON - enough for a test's own assertions.
std::string JsonField(const std::string &json, const std::string &key) {
	auto at = json.find("\"" + key + "\":");
	if (at == std::string::npos) {
		return "";
	}
	at += key.size() + 3;
	if (json[at] == '"') {
		auto end = json.find('"', at + 1);
		return json.substr(at + 1, end - at - 1);
	}
	auto end = json.find_first_of(",}", at);
	return json.substr(at, end - at);
}

#ifdef DUCKDB_EXT_COMMON_OIDC_TLS
std::string Pem(EVP_PKEY *key, bool with_private, const char *passphrase = nullptr) {
	std::unique_ptr<BIO, decltype(&BIO_free)> bio(BIO_new(BIO_s_mem()), BIO_free);
	if (with_private) {
		PEM_write_bio_PrivateKey(bio.get(), key, passphrase ? EVP_aes_256_cbc() : nullptr,
		                         reinterpret_cast<unsigned char *>(const_cast<char *>(passphrase)),
		                         passphrase ? int(strlen(passphrase)) : 0, nullptr, nullptr);
	} else {
		PEM_write_bio_PUBKEY(bio.get(), key);
	}
	char *data = nullptr;
	auto size = BIO_get_mem_data(bio.get(), &data);
	return std::string(data, size_t(size));
}

//! A self-signed certificate for `key`, and the base64url SHA-256 of its DER (what x5t#S256 must say).
std::string SelfSigned(EVP_PKEY *key, std::string &thumbprint, std::string *sha1_thumbprint = nullptr) {
	std::unique_ptr<X509, decltype(&X509_free)> cert(X509_new(), X509_free);
	ASN1_INTEGER_set(X509_get_serialNumber(cert.get()), 1);
	X509_gmtime_adj(X509_getm_notBefore(cert.get()), 0);
	X509_gmtime_adj(X509_getm_notAfter(cert.get()), 3600);
	X509_set_pubkey(cert.get(), key);
	auto name = X509_get_subject_name(cert.get());
	X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, reinterpret_cast<const unsigned char *>("node"), -1, -1, 0);
	X509_set_issuer_name(cert.get(), name);
	X509_sign(cert.get(), key, EVP_sha256());
	unsigned char *der = nullptr;
	auto size = i2d_X509(cert.get(), &der);
	unsigned char digest[EVP_MAX_MD_SIZE];
	unsigned int digest_size = 0;
	EVP_Digest(der, size_t(size), digest, &digest_size, EVP_sha256(), nullptr);
	if (sha1_thumbprint) {
		unsigned char sha1[EVP_MAX_MD_SIZE];
		unsigned int sha1_size = 0;
		EVP_Digest(der, size_t(size), sha1, &sha1_size, EVP_sha1(), nullptr);
		*sha1_thumbprint = Encode64Url(std::string(reinterpret_cast<char *>(sha1), sha1_size));
	}
	OPENSSL_free(der);
	std::string raw(reinterpret_cast<char *>(digest), digest_size);
	// the core's own base64url, through a PKCE challenge of nothing would not do: encode here
	static const char *alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
	thumbprint.clear();
	int buffer = 0, bits = 0;
	for (unsigned char c : raw) {
		buffer = (buffer << 8) | c;
		bits += 8;
		while (bits >= 6) {
			bits -= 6;
			thumbprint.push_back(alphabet[(buffer >> bits) & 0x3f]);
		}
	}
	if (bits > 0) {
		thumbprint.push_back(alphabet[(buffer << (6 - bits)) & 0x3f]);
	}
	std::unique_ptr<BIO, decltype(&BIO_free)> bio(BIO_new(BIO_s_mem()), BIO_free);
	PEM_write_bio_X509(bio.get(), cert.get());
	char *data = nullptr;
	auto pem_size = BIO_get_mem_data(bio.get(), &data);
	return std::string(data, size_t(pem_size));
}

//! A JWS checked against a public key: RS256 or ES256 (r||s). The header and payload JSON when it verifies.
bool VerifyJwt(const std::string &jwt, const std::string &public_pem, std::string &header, std::string &payload) {
	auto first = jwt.find('.');
	auto second = jwt.find('.', first + 1);
	if (first == std::string::npos || second == std::string::npos) {
		return false;
	}
	header = B64UrlDecode(jwt.substr(0, first));
	payload = B64UrlDecode(jwt.substr(first + 1, second - first - 1));
	auto signature = B64UrlDecode(jwt.substr(second + 1));
	std::unique_ptr<BIO, decltype(&BIO_free)> bio(BIO_new_mem_buf(public_pem.data(), int(public_pem.size())), BIO_free);
	std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> key(PEM_read_bio_PUBKEY(bio.get(), nullptr, nullptr, nullptr),
	                                                        EVP_PKEY_free);
	if (!key) {
		return false;
	}
	if (JsonField(header, "alg") == "ES256") {
		if (signature.size() != 64) {
			return false;
		}
		std::unique_ptr<ECDSA_SIG, decltype(&ECDSA_SIG_free)> sig(ECDSA_SIG_new(), ECDSA_SIG_free);
		ECDSA_SIG_set0(sig.get(), BN_bin2bn(reinterpret_cast<const unsigned char *>(signature.data()), 32, nullptr),
		               BN_bin2bn(reinterpret_cast<const unsigned char *>(signature.data()) + 32, 32, nullptr));
		unsigned char *der = nullptr;
		auto size = i2d_ECDSA_SIG(sig.get(), &der);
		signature.assign(reinterpret_cast<char *>(der), size_t(size));
		OPENSSL_free(der);
	}
	auto input = jwt.substr(0, second);
	std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
	return EVP_DigestVerifyInit(ctx.get(), nullptr, EVP_sha256(), nullptr, key.get()) == 1 &&
	       EVP_DigestVerify(ctx.get(), reinterpret_cast<const unsigned char *>(signature.data()), signature.size(),
	                        reinterpret_cast<const unsigned char *>(input.data()), input.size()) == 1;
}

//===--- spec 016: a private CA, and an https server whose certificate it signed ---===//

using KeyPtr = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
using CertPtr = std::unique_ptr<X509, decltype(&X509_free)>;

void AddExtension(X509 *cert, X509 *issuer, int nid, const char *value) {
	X509V3_CTX ctx;
	X509V3_set_ctx_nodb(&ctx);
	X509V3_set_ctx(&ctx, issuer, cert, nullptr, nullptr, 0);
	auto ext = X509V3_EXT_conf_nid(nullptr, &ctx, nid, value);
	X509_add_ext(cert, ext, -1);
	X509_EXTENSION_free(ext);
}

//! A CA certificate (issuer null: self-signed, names null) or a server's, signed by `issuer_key`, for `names`.
CertPtr Issue(EVP_PKEY *key, const char *cn, X509 *issuer, EVP_PKEY *issuer_key, const char *names) {
	static long serial = 100;
	CertPtr cert(X509_new(), X509_free);
	X509_set_version(cert.get(), 2);
	ASN1_INTEGER_set(X509_get_serialNumber(cert.get()), serial++);
	X509_gmtime_adj(X509_getm_notBefore(cert.get()), -60);
	X509_gmtime_adj(X509_getm_notAfter(cert.get()), 3600);
	X509_set_pubkey(cert.get(), key);
	auto name = X509_get_subject_name(cert.get());
	X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, reinterpret_cast<const unsigned char *>(cn), -1, -1, 0);
	X509_set_issuer_name(cert.get(), issuer ? X509_get_subject_name(issuer) : name);
	auto signer = issuer ? issuer : cert.get();
	if (!names) {
		AddExtension(cert.get(), signer, NID_basic_constraints, "critical,CA:TRUE");
		AddExtension(cert.get(), signer, NID_key_usage, "critical,keyCertSign,cRLSign");
		AddExtension(cert.get(), signer, NID_subject_key_identifier, "hash");
	} else {
		AddExtension(cert.get(), signer, NID_basic_constraints, "CA:FALSE");
		AddExtension(cert.get(), signer, NID_ext_key_usage, "serverAuth");
		AddExtension(cert.get(), signer, NID_subject_alt_name, names);
	}
	X509_sign(cert.get(), issuer_key ? issuer_key : key, EVP_sha256());
	return cert;
}

std::string CertPem(X509 *cert) {
	std::unique_ptr<BIO, decltype(&BIO_free)> bio(BIO_new(BIO_s_mem()), BIO_free);
	PEM_write_bio_X509(bio.get(), cert);
	char *data = nullptr;
	auto size = BIO_get_mem_data(bio.get(), &data);
	return std::string(data, size_t(size));
}

void WriteFile(const std::string &path, const std::string &content) {
	auto file = fopen(path.c_str(), "wb");
	fwrite(content.data(), 1, content.size(), file);
	fclose(file);
}

//! A private CA: its key, its certificate, its PEM file in `dir`.
struct PrivateCa {
	KeyPtr key {EVP_EC_gen("P-256"), EVP_PKEY_free};
	CertPtr cert {nullptr, X509_free};
	std::string pem_path;

	PrivateCa(const std::string &dir, const char *cn) {
		cert = Issue(key.get(), cn, nullptr, nullptr, nullptr);
		pem_path = dir + "/" + cn + ".pem";
		WriteFile(pem_path, CertPem(cert.get()));
	}
};

//! An https server on loopback whose certificate `ca` signed for `names`; GET /hello answers "hello".
struct TlsServer {
	std::string cert_path, key_path;
	std::unique_ptr<duckdb_httplib::SSLServer> server;
	std::thread thread;
	int port = 0;
	std::atomic<int> hits {0};

	TlsServer(const std::string &dir, const char *cn, PrivateCa &ca, const char *names) {
		KeyPtr key(EVP_EC_gen("P-256"), EVP_PKEY_free);
		auto cert = Issue(key.get(), cn, ca.cert.get(), ca.key.get(), names);
		cert_path = dir + "/" + cn + ".crt";
		key_path = dir + "/" + cn + ".key";
		WriteFile(cert_path, CertPem(cert.get()));
		WriteFile(key_path, Pem(key.get(), true));
		server.reset(new duckdb_httplib::SSLServer(cert_path.c_str(), key_path.c_str()));
		server->Get("/hello", [this](const duckdb_httplib::Request &, duckdb_httplib::Response &res) {
			hits++;
			res.set_content("hello", "text/plain");
		});
		port = server->bind_to_any_port("127.0.0.1");
		thread = std::thread([this] { server->listen_after_bind(); });
		server->wait_until_ready();
	}
	~TlsServer() {
		server->stop();
		if (thread.joinable()) {
			thread.join();
		}
	}
	std::string Url() const {
		return "https://127.0.0.1:" + std::to_string(port) + "/hello";
	}
};
#endif

int failures = 0;

bool Check(bool ok, const std::string &what) {
	std::cout << (ok ? "  ok:   " : "  FAIL: ") << what << std::endl;
	if (!ok) {
		failures++;
	}
	return ok;
}

void Scenario(const std::string &name, const std::function<void()> &body) {
	std::cout << name << std::endl;
	try {
		body();
	} catch (std::exception &ex) {
		Check(false, name + " aborted: " + std::string(ex.what()));
	}
}

//! The fake IdP: enough of an issuer for every flow the core speaks. Runs on a loopback port the
//! OS picks; `pending_polls` device polls answer authorization_pending before the grant.
struct FakeIdp {
	duckdb_httplib::Server server;
	std::thread thread;
	int port = 0;
	std::atomic<int> pending_polls {0};
	std::atomic<int> device_polls_seen {0};
	std::atomic<bool> advertise_pkce {false}; // spec 017: discovery lists S256, and the device flow then requires it
	std::string device_challenge;             // the code_challenge of the last /device (under exchange_mutex)
	std::mutex auth_mutex;
	std::string auth_challenge;    // the code_challenge of the last /authorize
	std::string auth_redirect_uri; // and its redirect_uri
	std::atomic<int> codes_exchanged {0};
	std::mutex exchange_mutex;
	std::map<std::string, std::string> last_exchange; // the params of the last token exchange
	std::string last_refresh_scope;                   // the scope of the last refresh grant
	// spec 012: client assertions - the public key per client, the jti seen, the last header; what the platform
	// endpoints and the audience parameter received
	std::map<std::string, std::string> client_keys;
	std::string client_thumbprint;      // cert-client's x5t#S256
	std::string client_sha1_thumbprint; // and its x5t
	std::set<std::string> seen_jti;
	std::string last_assertion_header;
	std::string last_cc_audience;
	std::string last_device_audience;
	std::string last_mi;
	std::string last_github;
	std::string last_revoked; // the token of the last revocation

	std::string Issuer() const {
		return "http://127.0.0.1:" + std::to_string(port);
	}

	void Start() {
		server.Get("/.well-known/openid-configuration", [this](const duckdb_httplib::Request &,
		                                                       duckdb_httplib::Response &res) {
			res.set_content("{\"issuer\":\"" + Issuer() + "\",\"token_endpoint\":\"" + Issuer() +
			                    "/token\",\"device_authorization_endpoint\":\"" + Issuer() +
			                    "/device\",\"authorization_endpoint\":\"" + Issuer() +
			                    "/authorize\",\"revocation_endpoint\":\"" + Issuer() + "/revoke\"" +
			                    (advertise_pkce ? ",\"code_challenge_methods_supported\":[\"plain\",\"S256\"]" : "") +
			                    "}",
			                "application/json");
		});
		// a LYING document: served at /realms/other, speaking for the root issuer - discovery asked
		// about /realms/other must refuse it on the issuer check, not on a 404
		server.Get("/realms/other/.well-known/openid-configuration", [this](const duckdb_httplib::Request &,
		                                                                    duckdb_httplib::Response &res) {
			res.set_content("{\"issuer\":\"" + Issuer() + "\",\"token_endpoint\":\"" + Issuer() + "/token\"}",
			                "application/json");
		});
		// a canonical trailing slash: the advertised issuer ends in '/', the asked-for one does not
		server.Get("/slashy/.well-known/openid-configuration", [this](const duckdb_httplib::Request &,
		                                                              duckdb_httplib::Response &res) {
			res.set_content("{\"issuer\":\"" + Issuer() + "/slashy/\",\"token_endpoint\":\"" + Issuer() + "/token\"}",
			                "application/json");
		});
		// an https issuer whose document names a cleartext authorization endpoint - a downgrade
		server.Get("/downgrade/.well-known/openid-configuration", [this](const duckdb_httplib::Request &,
		                                                                 duckdb_httplib::Response &res) {
			res.set_content("{\"issuer\":\"https://idp.test/downgrade\",\"token_endpoint\":\"https://idp.test/"
			                "token\",\"authorization_endpoint\":\"" +
			                    Issuer() + "/authorize\"}",
			                "application/json");
		});
		// the browser's side of the flow: client `cli` is sent back with a code, client `denied` with
		// the IdP's refusal - both to the redirect_uri, carrying the state
		server.Get("/authorize", [this](const duckdb_httplib::Request &req, duckdb_httplib::Response &res) {
			auto redirect_uri = req.get_param_value("redirect_uri");
			if (req.get_param_value("response_type") != "code" ||
			    req.get_param_value("code_challenge_method") != "S256" || redirect_uri.empty()) {
				res.status = 400;
				return;
			}
			{
				std::lock_guard<std::mutex> guard(auth_mutex);
				auth_challenge = req.get_param_value("code_challenge");
				auth_redirect_uri = redirect_uri;
			}
			auto state = req.get_param_value("state");
			if (req.get_param_value("client_id") == "denied") {
				res.set_redirect(redirect_uri + "?error=access_denied&state=" + state);
			} else {
				res.set_redirect(redirect_uri + "?code=ac-1&state=" + state);
			}
		});
		// an echo for HttpSend: method, the Authorization header and the body come back
		server.Put("/echo", [](const duckdb_httplib::Request &req, duckdb_httplib::Response &res) {
			res.status = 201;
			res.set_content(req.method + "|" + req.get_header_value("Authorization") + "|" +
			                    req.get_header_value("Content-Type") + "|" + req.body,
			                "text/plain");
		});
		server.Delete("/echo",
		              [](const duckdb_httplib::Request &req, duckdb_httplib::Response &res) { res.status = 204; });
		// RFC 7009: 200 for any token; a public client `cli` or node's credentials; `quote-me` is refused and
		// quoted back
		server.Post("/revoke", [this](const duckdb_httplib::Request &req, duckdb_httplib::Response &res) {
			if (req.get_param_value("token") == "rt-quote-me") {
				res.status = 400;
				res.set_content("{\"error\":\"unsupported_token_type\",\"error_description\":\"cannot revoke "
				                "rt-quote-me\"}",
				                "application/json");
				return;
			}
			std::lock_guard<std::mutex> guard(exchange_mutex);
			last_revoked = req.get_param_value("token") + "|" + req.get_param_value("token_type_hint") + "|" +
			               req.get_param_value("client_id");
		});
		// spec 012: Azure's platform endpoints and GitHub's token service
		server.Get("/metadata/identity/oauth2/token", [this](const duckdb_httplib::Request &req,
		                                                     duckdb_httplib::Response &res) {
			if (req.get_header_value("Metadata") != "true" || req.get_param_value("api-version") != "2018-02-01") {
				res.status = 400;
				res.set_content("{\"error\":\"invalid_request\",\"error_description\":\"no Metadata header\"}",
				                "application/json");
				return;
			}
			{
				std::lock_guard<std::mutex> guard(exchange_mutex);
				last_mi = req.get_param_value("resource") + "|" + req.get_param_value("client_id");
			}
			res.set_content("{\"access_token\":\"mi-token\",\"expires_in\":\"3599\",\"token_type\":\"Bearer\"}",
			                "application/json");
		});
		server.Get("/msi/token", [this](const duckdb_httplib::Request &req, duckdb_httplib::Response &res) {
			auto header = req.get_header_value("X-IDENTITY-HEADER");
			if (header == "far-future-header") {
				res.set_content("{\"access_token\":\"far-token\",\"expires_on\":\"99999999999999999999\"}",
				                "application/json");
				return;
			}
			if (header != "hdr" || req.get_param_value("api-version") != "2019-08-01") {
				res.status = 401;
				res.set_content("{\"error\":\"unauthorized\",\"error_description\":\"header " + header + " refused\"}",
				                "application/json");
				return;
			}
			res.set_content("{\"access_token\":\"app-token\",\"expires_on\":\"" + std::to_string(Now() + 3600) + "\"}",
			                "application/json");
		});
		server.Get("/gh", [this](const duckdb_httplib::Request &req, duckdb_httplib::Response &res) {
			if (req.get_header_value("Authorization") != "bearer ghtok") {
				res.status = 401;
				return;
			}
			{
				std::lock_guard<std::mutex> guard(exchange_mutex);
				last_github = req.get_param_value("audience");
			}
			// a JWT-shaped token with an exp and no expiry beside it: the caller reads the expiry from the token
			auto payload = Encode64Url("{\"aud\":\"x\",\"exp\":" + std::to_string(Now() + 600) + "}");
			res.set_content("{\"count\":1,\"value\":\"eyJhbGciOiJub25lIn0." + payload + ".sig\"}", "application/json");
		});
		server.Post("/device", [this](const duckdb_httplib::Request &req, duckdb_httplib::Response &res) {
			{
				std::lock_guard<std::mutex> guard(exchange_mutex);
				last_device_audience = req.get_param_value("audience");
				device_challenge = req.get_param_value("code_challenge");
				// as Keycloak with PKCE enforced: a challenge is required, S256 only
				if (advertise_pkce &&
				    (device_challenge.empty() || req.get_param_value("code_challenge_method") != "S256")) {
					res.status = 400;
					res.set_content("{\"error\":\"invalid_request\",\"error_description\":\"Missing parameter: "
					                "code_challenge_method\"}",
					                "application/json");
					return;
				}
			}
			res.set_content("{\"device_code\":\"dc-1\",\"user_code\":\"WDJB-MJHT\",\"verification_uri\":\"" + Issuer() +
			                    "/activate\",\"interval\":0,\"expires_in\":60}",
			                "application/json");
		});
		server.Post("/token", [this](const duckdb_httplib::Request &req, duckdb_httplib::Response &res) {
			auto grant = req.get_param_value("grant_type");
			auto deny = [&](const std::string &code, const std::string &description) {
				res.status = 400;
				res.set_content("{\"error\":\"" + code + "\",\"error_description\":\"" + description + "\"}",
				                "application/json");
			};
			if (grant == "client_credentials" && req.has_param("client_assertion")) {
				std::lock_guard<std::mutex> guard(exchange_mutex);
				auto client = req.get_param_value("client_id");
				auto assertion = req.get_param_value("client_assertion");
				// as Keycloak's SPIFFE authentication (spec 019): a JWT-SVID only as jwt-spiffe, others jwt-bearer
				auto spiffe = client == "spiffe-client";
				if (req.get_param_value("client_assertion_type") !=
				    (spiffe ? "urn:ietf:params:oauth:client-assertion-type:jwt-spiffe"
				            : "urn:ietf:params:oauth:client-assertion-type:jwt-bearer")) {
					deny("invalid_client", spiffe ? "not a jwt-spiffe assertion" : "not a jwt-bearer assertion");
				} else if (spiffe) {
					assertion == "svid-jwt"
					    ? res.set_content("{\"access_token\":\"spiffe-token\",\"expires_in\":60}", "application/json")
					    : deny("invalid_client", "an SVID the trust domain did not issue");
				} else if (client == "quote-client") {
					// an IdP that quotes the assertion back: it must never reach the caller's error
					deny("invalid_client", "assertion " + assertion + " is not trusted");
				} else if (client == "fed-client") {
					// a federated assertion: the platform's token, checked by the IdP's federation (here: its value)
					assertion == "platform-jwt"
					    ? res.set_content("{\"access_token\":\"fed-token\",\"expires_in\":60}", "application/json")
					    : deny("invalid_client", "an assertion the federation does not trust");
				} else {
#ifdef DUCKDB_EXT_COMMON_OIDC_TLS
					std::string header, payload;
					auto key = client_keys.find(client);
					bool ok = key != client_keys.end() && VerifyJwt(assertion, key->second, header, payload);
					int64_t exp = std::atoll(JsonField(payload, "exp").c_str());
					auto jti = JsonField(payload, "jti");
					ok = ok && JsonField(payload, "iss") == client && JsonField(payload, "sub") == client &&
					     JsonField(payload, "aud") == Issuer() + "/token" && exp > Now() && exp <= Now() + 330 &&
					     !jti.empty() && seen_jti.insert(jti).second;
					if (client == "cert-client") {
						ok = ok && JsonField(header, "x5t#S256") == client_thumbprint &&
						     JsonField(header, "x5t") == client_sha1_thumbprint;
					}
					last_assertion_header = header;
					ok ? res.set_content("{\"access_token\":\"jwt-token\",\"expires_in\":60}", "application/json")
					   : deny("invalid_client", "the client assertion does not verify");
#else
					deny("invalid_client", "no verification in a plain build");
#endif
				}
				return;
			}
			if (grant == "client_credentials") {
				{
					std::lock_guard<std::mutex> guard(exchange_mutex);
					last_cc_audience = req.get_param_value("audience");
				}
				if (req.get_param_value("client_id") == "svc" && req.get_param_value("client_secret") == "s3cr3t") {
					res.set_content("{\"access_token\":\"cc-token\",\"expires_in\":120}", "application/json");
				} else {
					deny("invalid_client", "bad client secret");
				}
				return;
			}
			if (grant == "password") {
				if (req.get_param_value("username") == "analyst" && req.get_param_value("password") == "pw") {
					res.set_content("{\"access_token\":\"pw-token\",\"refresh_token\":\"rt-1\",\"expires_in\":60}",
					                "application/json");
				} else {
					deny("invalid_grant", "wrong credentials");
				}
				return;
			}
			if (grant == "refresh_token") {
				{
					std::lock_guard<std::mutex> guard(exchange_mutex);
					last_refresh_scope = req.get_param_value("scope");
				}
				if (req.get_param_value("refresh_token") == "rt-1") {
					res.set_content("{\"access_token\":\"pw-token-2\",\"expires_in\":60}", "application/json");
				} else if (req.get_param_value("refresh_token") == "rt-quote-me") {
					deny("invalid_grant", "refresh token rt-quote-me is not active");
				} else {
					deny("invalid_grant", "unknown refresh token");
				}
				return;
			}
			if (grant == "urn:ietf:params:oauth:grant-type:token-exchange") {
				{
					std::lock_guard<std::mutex> guard(exchange_mutex);
					last_exchange.clear();
					for (auto &param : req.params) {
						last_exchange[param.first] = param.second;
					}
				}
				const std::string at = "urn:ietf:params:oauth:token-type:access_token";
				auto client = req.get_param_value("client_id");
				if (client == "public-node" && !req.has_param("client_secret")) {
					res.set_content("{\"access_token\":\"public-exchanged\",\"issued_token_type\":\"" + at + "\"}",
					                "application/json");
				} else if (req.has_param("client_assertion")) {
#ifdef DUCKDB_EXT_COMMON_OIDC_TLS
					// a client that proves itself with its key (spec 012): the signature and the audience
					std::string header, payload;
					std::lock_guard<std::mutex> guard(exchange_mutex);
					auto key = client_keys.find(client);
					bool ok = key != client_keys.end() &&
					          VerifyJwt(req.get_param_value("client_assertion"), key->second, header, payload) &&
					          JsonField(payload, "aud") == Issuer() + "/token";
					ok ? res.set_content("{\"access_token\":\"keyed-exchanged\",\"issued_token_type\":\"" + at + "\"}",
					                     "application/json")
					   : deny("invalid_client", "the client assertion does not verify");
#else
					deny("invalid_client", "no verification in a plain build");
#endif
				} else if (client == "unregistered") {
					deny("unauthorized_client", "the client may not exchange tokens");
				} else if (client != "node" || req.get_param_value("client_secret") != "node-secret") {
					deny("invalid_client", "bad client");
				} else if (req.get_param_value("subject_token") == "quote-me-back") {
					deny("invalid_grant", "invalid subject_token quote-me-back (twice: quote-me-back)");
				} else if (req.get_param_value("subject_token") == "user-token-for-node" &&
				           req.get_param_value("requested_token_type") ==
				               "urn:ietf:params:oauth:token-type:refresh_token") {
					// Keycloak's standard exchange: a refresh token only when asked for, the answer typed so
					auto rt = std::string("urn:ietf:params:oauth:token-type:refresh_token");
					if (req.get_param_value("audience") == "no-refresh-here") {
						deny("invalid_request", "requested_token_type unsupported");
					} else if (req.get_param_value("audience") == "strict-rfc") {
						// RFC 8693's strict shape: the refresh token itself in access_token
						res.set_content("{\"access_token\":\"rt-only\",\"issued_token_type\":\"" + rt +
						                    "\",\"token_type\":\"N_A\"}",
						                "application/json");
					} else if (req.get_param_value("audience") == "same-twice") {
						res.set_content("{\"access_token\":\"rt-twice\",\"refresh_token\":\"rt-twice\","
						                "\"issued_token_type\":\"" +
						                    rt + "\"}",
						                "application/json");
					} else {
						res.set_content("{\"access_token\":\"exchanged-with-refresh\",\"refresh_token\":\"rt-x\","
						                "\"expires_in\":300,\"issued_token_type\":"
						                "\"urn:ietf:params:oauth:token-type:refresh_token\"}",
						                "application/json");
					}
				} else if (req.get_param_value("subject_token") != "user-token-for-node" ||
				           req.get_param_value("subject_token_type") != at ||
				           req.get_param_value("requested_token_type") != at) {
					deny("invalid_grant", "unknown subject token");
				} else if (req.get_param_value("audience") == "forbidden") {
					deny("invalid_target", "the client may not reach that audience");
				} else if (req.get_param_value("audience") == "hand-me-an-id-token") {
					res.set_content("{\"access_token\":\"id-in-disguise\",\"issued_token_type\":"
					                "\"urn:ietf:params:oauth:token-type:id_token\"}",
					                "application/json");
				} else if (req.get_param_value("audience") == "with-refresh") {
					res.set_content("{\"access_token\":\"exchanged\",\"refresh_token\":\"long-lived\"}",
					                "application/json");
				} else if (req.get_param_value("audience") == "hand-me-a-refresh-token") {
					res.set_content(
					    "{\"access_token\":\"rt-in-disguise\",\"refresh_token\":\"rt2\",\"issued_token_type\":"
					    "\"urn:ietf:params:oauth:token-type:refresh_token\"}",
					    "application/json");
				} else {
					res.set_content("{\"access_token\":\"exchanged-for-" + req.get_param_value("audience") +
					                    "\",\"issued_token_type\":\"" + at + "\",\"expires_in\":300}",
					                "application/json");
				}
				return;
			}
			if (grant == "urn:ietf:params:oauth:grant-type:jwt-bearer") {
				{
					std::lock_guard<std::mutex> guard(exchange_mutex);
					last_exchange.clear();
					for (auto &param : req.params) {
						last_exchange[param.first] = param.second;
					}
				}
				if (req.get_param_value("client_id") != "node" ||
				    req.get_param_value("requested_token_use") != "on_behalf_of" ||
				    req.get_param_value("assertion") != "user-token-for-node" ||
				    req.get_param_value("client_secret") != "node-secret") {
					deny("invalid_grant", "AADSTS50013: the assertion is not valid");
				} else {
					auto offline = req.get_param_value("scope").find("offline_access") != std::string::npos;
					res.set_content("{\"access_token\":\"obo-for-" + req.get_param_value("scope") + "\"," +
					                    (offline ? "\"refresh_token\":\"rt-obo\"," : "") + "\"expires_in\":300}",
					                "application/json");
				}
				return;
			}
			if (grant == "authorization_code") {
				std::lock_guard<std::mutex> guard(auth_mutex);
				if (req.get_param_value("code") != "ac-1" || req.get_param_value("redirect_uri") != auth_redirect_uri) {
					deny("invalid_grant", "unknown code or redirect_uri");
				} else if (PkceChallenge(req.get_param_value("code_verifier")) != auth_challenge) {
					deny("invalid_grant", "PKCE verification failed");
				} else {
					codes_exchanged++;
					res.set_content("{\"access_token\":\"browser-token\",\"refresh_token\":\"rt-b\",\"expires_in\":60}",
					                "application/json");
				}
				return;
			}
			if (grant == "urn:ietf:params:oauth:grant-type:device_code") {
				device_polls_seen++;
				std::string challenge;
				{
					std::lock_guard<std::mutex> guard(exchange_mutex);
					challenge = device_challenge;
				}
				if (req.get_param_value("device_code") != "dc-1") {
					deny("access_denied", "unknown device code");
				} else if (!challenge.empty() && PkceChallenge(req.get_param_value("code_verifier")) != challenge) {
					deny("invalid_grant", "PKCE verification failed");
				} else if (pending_polls.fetch_sub(1) > 0) {
					deny("authorization_pending", "the user has not approved yet");
				} else {
					res.set_content("{\"access_token\":\"device-token\",\"expires_in\":90}", "application/json");
				}
				return;
			}
			deny("unsupported_grant_type", grant);
		});
		port = server.bind_to_any_port("127.0.0.1");
		thread = std::thread([this] { server.listen_after_bind(); });
		server.wait_until_ready();
	}

	void Stop() {
		server.stop();
		if (thread.joinable()) {
			thread.join();
		}
	}
};

//! The test's "browser": GET the authorization URL, follow the one redirect to the loopback
//! receiver. Returns the receiver's status.
int Browse(const std::string &url) {
	auto rest = url.substr(std::string("http://").size());
	auto slash = rest.find('/');
	duckdb_httplib::Client idp("http://" + rest.substr(0, slash));
	auto first = idp.Get(rest.substr(slash));
	if (!first || first->status != 302) {
		return first ? first->status : -1;
	}
	auto location = first->get_header_value("Location");
	auto back = location.substr(std::string("http://").size());
	auto back_slash = back.find('/');
	duckdb_httplib::Client receiver("http://" + back.substr(0, back_slash));
	auto second = receiver.Get(back.substr(back_slash));
	return second ? second->status : -1;
}

int64_t Now();

//! Wait() on a receiver that was never started must refuse, not spin to the deadline.
bool Wait0Receiver() {
	LoopbackRedirect receiver;
	auto result = receiver.Wait(Now() + 30);
	return !result.Ok() && result.error_code == "invalid_request";
}

#ifndef _WIN32
//! What a local attacker would try: bind the receiver's port with SO_REUSEPORT / SO_REUSEADDR.
bool BindShared(int port) {
	int sock = socket(AF_INET, SOCK_STREAM, 0);
	int one = 1;
	setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
#ifdef SO_REUSEPORT
	setsockopt(sock, SOL_SOCKET, SO_REUSEPORT, &one, sizeof(one));
#endif
	sockaddr_in addr {};
	addr.sin_family = AF_INET;
	addr.sin_port = htons(uint16_t(port));
	addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	auto bound = bind(sock, reinterpret_cast<sockaddr *>(&addr), sizeof(addr)) == 0;
	close(sock);
	return bound;
}
#endif

} // namespace

int main() {
	std::cout << "=== the OIDC client core against a fake IdP (spec 060) ===" << std::endl;
	FakeIdp idp;
	idp.Start();

	Endpoints ep;
	Scenario("discovery finds the endpoints and checks the issuer", [&] {
		ep = Discover(idp.Issuer());
		Check(ep.Ok(), "discovery succeeds: " + ep.error);
		Check(ep.token_endpoint == idp.Issuer() + "/token", "token endpoint discovered");
		Check(!ep.device_authorization_endpoint.empty(), "device endpoint discovered");
		auto mismatch = Discover(idp.Issuer() + "/realms/other");
		Check(!mismatch.Ok() && mismatch.error.find("issuer mismatch") != std::string::npos,
		      "a document speaking for another issuer is refused ON THE ISSUER CHECK: " + mismatch.error);
		auto slashy = Discover(idp.Issuer() + "/slashy");
		Check(slashy.Ok(),
		      "a canonical trailing slash in the advertised issuer is normalised, not refused: " + slashy.error);
	});

	Scenario("a consumer's transport carries every request (spec 013)", [&] {
		std::vector<std::string> seen;
		auto recorder = [&](const std::string &method, const std::string &url,
		                    const std::map<std::string, std::string> &, const std::string &body,
		                    const std::string &content_type, int) {
			seen.push_back(method + " " + url + " " + content_type + " " + body);
			HttpResult out;
			out.status = 418;
			out.body = "{}";
			return out;
		};
		{
			TransportScope scope(recorder);
			auto got = HttpGet(idp.Issuer() + "/x");
			Check(got.status == 418 && seen.size() == 1 && seen[0].rfind("GET ", 0) == 0,
			      "a GET goes through the scope's transport, never the network");
			HttpPostForm(idp.Issuer() + "/token", {{"a", "b c"}});
			Check(seen.size() == 2 && seen[1].find("application/x-www-form-urlencoded a=b%20c") != std::string::npos,
			      "a form POST arrives encoded, with its content type: " + seen[1]);
			// the module's own requests too: discovery inside a call
			auto ep2 = Discover(idp.Issuer());
			Check(!ep2.Ok() && seen.size() == 3 &&
			          seen[2].find("/.well-known/openid-configuration") != std::string::npos,
			      "discovery goes through it as well");
			{
				TransportScope inner(nullptr);
				Check(HttpGet(idp.Issuer() + "/.well-known/openid-configuration").status == 200 && seen.size() == 3,
				      "an empty inner scope is the built-in client again");
			}
			HttpGet(idp.Issuer() + "/y");
			Check(seen.size() == 4, "the outer scope is restored after the inner one");
			std::thread other([&] {
				Check(HttpGet(idp.Issuer() + "/.well-known/openid-configuration").status == 200,
				      "another thread does not see this thread's scope");
			});
			other.join();
		}
		Check(Discover(idp.Issuer()).Ok() && seen.size() == 4, "after the scope: the built-in client");
		SetDefaultTransport(recorder);
		HttpGet(idp.Issuer() + "/z");
		Check(seen.size() == 5, "the process's default transport, where no scope is set");
		{
			TransportScope over(recorder);
			HttpGet(idp.Issuer() + "/w");
			Check(seen.size() == 6, "a scope over a default: the scope's transport");
			TransportScope empty(nullptr);
			Check(HttpGet(idp.Issuer() + "/.well-known/openid-configuration").status == 200 && seen.size() == 6,
			      "an empty scope is the built-in client, whatever the default");
		}
		SetDefaultTransport(nullptr);
		Check(Discover(idp.Issuer()).Ok() && seen.size() == 6, "an empty default is the built-in client");

		// what it is handed: headers and the timeout as given
		std::map<std::string, std::string> got_headers;
		int got_timeout = 0;
		{
			TransportScope scope([&](const std::string &, const std::string &,
			                         const std::map<std::string, std::string> &h, const std::string &,
			                         const std::string &, int timeout) {
				got_headers = h;
				got_timeout = timeout;
				return HttpResult {};
			});
			HttpSend("GET", idp.Issuer() + "/h", {{"Authorization", "Bearer abc"}}, "", "", 7);
		}
		Check(got_headers.size() == 1 && got_headers["Authorization"] == "Bearer abc" && got_timeout == 7,
		      "the headers and the timeout reach the transport as given");

		// a transport's error that echoes the request: the module redacts what it sent
		{
			TransportScope scope([](const std::string &, const std::string &url,
			                        const std::map<std::string, std::string> &headers, const std::string &body,
			                        const std::string &, int) {
				HttpResult out;
				out.error = "failed " + url + " with " + body;
				for (auto &h : headers) {
					out.error += " " + h.first + ": " + h.second;
				}
				return out;
			});
			auto refreshed = RefreshGrant(ep, "cli", "the-client-secret", "rt-echoed-by/the transport", "");
			Check(!refreshed.Ok() && refreshed.error.find("rt-echoed") == std::string::npos &&
			          refreshed.error.find("the-client-secret") == std::string::npos &&
			          refreshed.error.find("<redacted>") != std::string::npos,
			      "neither the refresh token (encoded or not) nor the secret in the error: " + refreshed.error);
			auto echoed =
			    HttpSend("GET", idp.Issuer() + "/h", {{"authorization", "Bearer a-long-bearer-token"}}, "", "", 5);
			Check(echoed.error.find("a-long-bearer-token") == std::string::npos,
			      "nor the Authorization header's token: " + echoed.error);
			auto plain =
			    HttpSend("POST", idp.Issuer() + "/j", {}, "{\"secret\":\"json-body-value\"}", "application/json", 5);
			Check(plain.error.find("json-body-value") == std::string::npos, "nor a body: " + plain.error);
		}

		// the module's rules hold whoever carries the request
		{
			int calls = 0;
			TransportScope scope([&](const std::string &, const std::string &,
			                         const std::map<std::string, std::string> &, const std::string &,
			                         const std::string &, int) {
				calls++;
				HttpResult out;
				out.status = 200;
				out.body =
				    "{\"issuer\":\"https://elsewhere.example\",\"token_endpoint\":\"https://elsewhere.example/t\"}";
				return out;
			});
			Check(!HttpGet("ftp://host/x").error.empty() && calls == 0, "a URL that is not http(s): refused, not sent");
			auto mismatch = Discover(idp.Issuer());
			Check(!mismatch.Ok() && calls == 1,
			      "a transport's discovery answer is checked: the issuer must match: " + mismatch.error);
		}

		// a transport that calls back into the module reaches the built-in client, not itself
		{
			int depth = 0;
			TransportScope scope([&](const std::string &, const std::string &url,
			                         const std::map<std::string, std::string> &, const std::string &,
			                         const std::string &, int) {
				depth++;
				return HttpGet(url);
			});
			auto inner = HttpGet(idp.Issuer() + "/.well-known/openid-configuration");
			Check(inner.status == 200 && depth == 1, "re-entry: one call through the transport, then the network");
		}
	});

	Scenario("revocation (RFC 7009, spec 011)", [&] {
		Check(ep.revocation_endpoint == idp.Issuer() + "/revoke", "the revocation endpoint is discovered");
		auto revoked = Revoke(ep, "cli", "", "rt-gone");
		{
			std::lock_guard<std::mutex> guard(idp.exchange_mutex);
			Check(revoked.ok && idp.last_revoked == "rt-gone|refresh_token|cli",
			      "a refresh token revoked as the public client, hinted: " + revoked.error);
		}
		auto quoted = Revoke(ep, "cli", "", "rt-quote-me");
		Check(!quoted.ok && quoted.error_code == "unsupported_token_type" &&
		          quoted.error.find("rt-quote-me") == std::string::npos,
		      "a refusal carries the code, never the token: " + quoted.error);
		Endpoints none = ep;
		none.revocation_endpoint.clear();
		auto unsupported = Revoke(none, "cli", "", "rt-x");
		Check(!unsupported.ok && unsupported.error.find("no revocation_endpoint") != std::string::npos,
		      "no endpoint: said so, nothing sent");
	});

	Scenario("private_key_jwt - a client that signs its own assertion (spec 012)", [&] {
#ifdef DUCKDB_EXT_COMMON_OIDC_TLS
		std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> rsa(EVP_RSA_gen(2048), EVP_PKEY_free);
		std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> ec(EVP_EC_gen("P-256"), EVP_PKEY_free);
		std::string thumbprint;
		std::string sha1_thumbprint;
		auto cert = SelfSigned(rsa.get(), thumbprint, &sha1_thumbprint);
		{
			std::lock_guard<std::mutex> guard(idp.exchange_mutex);
			idp.client_keys["rsa-client"] = Pem(rsa.get(), false);
			idp.client_keys["ec-client"] = Pem(ec.get(), false);
			idp.client_keys["kid-client"] = Pem(rsa.get(), false);
			idp.client_keys["cert-client"] = Pem(rsa.get(), false);
			idp.client_thumbprint = thumbprint;
			idp.client_sha1_thumbprint = sha1_thumbprint;
		}
		auto login = [&](const std::string &client, EVP_PKEY *key, const std::string &kid = "",
		                 const std::string &certificate = "") {
			ClientAuth auth;
			auth.client_id = client;
			auth.private_key_pem = Pem(key, true);
			auth.key_id = kid;
			auth.certificate_pem = certificate;
			return ClientCredentials(ep, auth);
		};
		auto rs = login("rsa-client", rsa.get());
		Check(rs.Ok() && rs.access_token == "jwt-token", "RS256: the IdP verifies the assertion: " + rs.error);
		auto es = login("ec-client", ec.get());
		Check(es.Ok(), "ES256 (r||s): the IdP verifies the assertion: " + es.error);
		auto kid = login("kid-client", rsa.get(), "k1");
		{
			std::lock_guard<std::mutex> guard(idp.exchange_mutex);
			Check(kid.Ok() && JsonField(idp.last_assertion_header, "kid") == "k1", "the kid is in the header");
		}
		auto certified = login("cert-client", rsa.get(), "", cert);
		Check(certified.Ok(), "x5t and x5t#S256 of the certificate are in the header: " + certified.error);
		auto wrong = login("ec-client", rsa.get());
		Check(!wrong.Ok() && wrong.error_code == "invalid_client", "another key's signature is refused");
		// an assertion is good once: signed for the endpoint, presented twice, refused the second time
		auto once = SignClientAssertion("rsa-client", idp.Issuer() + "/token", Pem(rsa.get(), true));
		ClientAuth replay;
		replay.client_id = "rsa-client";
		replay.assertion = once.jwt;
		auto first = ClientCredentials(ep, replay);
		auto second = ClientCredentials(ep, replay);
		Check(first.Ok() && !second.Ok(), "a replayed assertion (the same jti) is refused");
		Check(second.error.find(once.jwt) == std::string::npos, "the refused assertion is not in the error");
		auto garbage =
		    SignClientAssertion("c", "a", "-----BEGIN PRIVATE KEY-----\nnot-a-key\n-----END PRIVATE KEY-----\n");
		Check(!garbage.error.empty() && garbage.error.find("not-a-key") == std::string::npos,
		      "a key that is not one: refused, and not quoted: " + garbage.error);
		auto encrypted = SignClientAssertion("c", "a", Pem(rsa.get(), true, "pass-phrase"));
		Check(!encrypted.error.empty(), "an encrypted key is refused (no prompt): " + encrypted.error);
		std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> small(EVP_RSA_gen(1024), EVP_PKEY_free);
		auto weak = SignClientAssertion("c", "a", Pem(small.get(), true));
		Check(!weak.error.empty(), "an RSA key under 2048 bits is refused: " + weak.error);
		std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> k1(EVP_EC_gen("secp256k1"), EVP_PKEY_free);
		auto other_curve = SignClientAssertion("c", "a", Pem(k1.get(), true));
		Check(!other_curve.error.empty(), "a 256-bit curve that is not P-256 is refused: " + other_curve.error);
		// token exchange as a client with a key (a node acting for sessions without a secret)
		ClientAuth keyed;
		keyed.client_id = "rsa-client";
		keyed.private_key_pem = Pem(rsa.get(), true);
		auto exchanged = TokenExchange(ep, keyed, "user-token-for-node", "api");
		Check(exchanged.Ok() && exchanged.access_token == "keyed-exchanged",
		      "token exchange with a signed assertion: " + exchanged.error);
#else
		auto plain = SignClientAssertion("c", "a", "key");
		Check(!plain.error.empty() && plain.error.find("TLS") != std::string::npos,
		      "a plain build cannot sign, and says so: " + plain.error);
#endif
	});

	Scenario("federated client assertion - the platform's token, as is (spec 012)", [&] {
		ClientAuth federated;
		federated.client_id = "fed-client";
		federated.assertion = "platform-jwt";
		auto granted = ClientCredentials(ep, federated);
		Check(granted.Ok() && granted.access_token == "fed-token", "the platform's token is the client's proof");
		ClientAuth quoting;
		quoting.client_id = "quote-client";
		quoting.assertion = "quoted-platform-assertion-xyz";
		auto quoted = ClientCredentials(ep, quoting);
		Check(!quoted.Ok() && quoted.error.find("quoted-platform-assertion-xyz") == std::string::npos,
		      "an IdP quoting the assertion back: it is cut out: " + quoted.error);
		federated.assertion = "untrusted-platform-jwt";
		auto refused = ClientCredentials(ep, federated);
		Check(!refused.Ok() && refused.error.find("untrusted-platform-jwt") == std::string::npos,
		      "an untrusted one is refused, and not quoted: " + refused.error);
	});

	Scenario("the assertion's type - a JWT-SVID as jwt-spiffe (spec 019)", [&] {
		ClientAuth svid;
		svid.client_id = "spiffe-client";
		svid.assertion = "svid-jwt";
		auto as_bearer = ClientCredentials(ep, svid);
		Check(!as_bearer.Ok() && as_bearer.error_code == "invalid_client" &&
		          as_bearer.error.find("not a jwt-spiffe assertion") != std::string::npos,
		      "no type given is jwt-bearer, as before - which a SPIFFE client refuses: " + as_bearer.error);
		svid.assertion_type = "urn:ietf:params:oauth:client-assertion-type:jwt-spiffe";
		auto granted = ClientCredentials(ep, svid);
		Check(granted.Ok() && granted.access_token == "spiffe-token", "sent as jwt-spiffe: " + granted.error);
		ClientAuth federated;
		federated.client_id = "fed-client";
		federated.assertion = "platform-jwt";
		federated.assertion_type = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
		Check(ClientCredentials(ep, federated).Ok(), "jwt-bearer named explicitly is jwt-bearer");
		ClientAuth keyed;
		keyed.client_id = "keyed-client";
		keyed.private_key_pem = "a key";
		keyed.assertion_type = "urn:ietf:params:oauth:client-assertion-type:jwt-spiffe";
		auto refused = ClientCredentials(ep, keyed);
		Check(!refused.Ok() && refused.error.find("jwt-bearer") != std::string::npos,
		      "an assertion signed here is jwt-bearer, never another type: " + refused.error);
		// a type without an assertion (the client-secret path) is refused, not ignored
		ClientAuth secret;
		secret.client_id = "node";
		secret.client_secret = "node-secret";
		secret.assertion_type = "urn:ietf:params:oauth:client-assertion-type:jwt-spiffe";
		auto unused = ClientCredentials(ep, secret);
		Check(!unused.Ok() && unused.error.find("without an assertion") != std::string::npos,
		      "a type with no assertion is refused before anything is sent: " + unused.error);
		// every grant that authenticates the client takes the type: token exchange and On-Behalf-Of too
		auto sent_as_type = [&]() {
			std::lock_guard<std::mutex> guard(idp.exchange_mutex);
			return idp.last_exchange["client_assertion_type"] ==
			           "urn:ietf:params:oauth:client-assertion-type:jwt-spiffe" &&
			       idp.last_exchange["client_assertion"] == "svid-jwt";
		};
		(void)TokenExchange(ep, svid, "user-token-for-node", "api");
		Check(sent_as_type(), "a token exchange sends the assertion as its type");
		(void)OnBehalfOf(ep, svid, "user-token-for-node", "api://secrets/.default");
		Check(sent_as_type(), "an On-Behalf-Of sends the assertion as its type");
	});

	Scenario("Azure managed identity - IMDS and the App Service endpoint (spec 012)", [&] {
		ManagedIdentity identity;
		identity.resource = "api://svc";
		identity.imds = idp.Issuer();
		auto system = ManagedIdentityToken(identity);
		Check(system.Ok() && system.access_token == "mi-token" && system.expires_at > Now() + 3000,
		      "IMDS: the Metadata header, a token, the expiry read from a string: " + system.error);
		identity.client_id = "user-assigned";
		ManagedIdentityToken(identity);
		{
			std::lock_guard<std::mutex> guard(idp.exchange_mutex);
			Check(idp.last_mi == "api://svc|user-assigned", "the resource and a user-assigned identity are asked for");
		}
		ManagedIdentity remote = identity;
		remote.imds = "http://metadata.example.com";
		Check(!ManagedIdentityToken(remote).Ok(), "an IMDS that is neither loopback nor link-local is refused");
#ifndef _WIN32
		setenv("IDENTITY_ENDPOINT", (idp.Issuer() + "/msi/token").c_str(), 1);
		setenv("IDENTITY_HEADER", "hdr", 1);
		auto app = ManagedIdentityToken(identity);
		Check(app.Ok() && app.access_token == "app-token" && app.expires_at > Now(),
		      "App Service: IDENTITY_ENDPOINT with its header, expires_on read: " + app.error);
		setenv("IDENTITY_HEADER", "quoted-identity-header", 1);
		auto quoted = ManagedIdentityToken(identity);
		Check(!quoted.Ok() && quoted.error.find("quoted-identity-header") == std::string::npos,
		      "an endpoint quoting the identity header back: it is cut out: " + quoted.error);
		setenv("IDENTITY_HEADER", "far-future-header", 1);
		auto far = ManagedIdentityToken(identity);
		Check(far.Ok() && far.expires_at <= Now() + 366 * 86400, "an expires_on beyond a year is clamped");
		setenv("IDENTITY_HEADER", "hdr", 1);
		for (auto *address : {"http://169.254.attacker.example/msi", "http://127.0.0.1@evil.example/msi",
		                      "http://127.0.0.1.nip.io/msi", "http://1270.0.0.1/msi"}) {
			setenv("IDENTITY_ENDPOINT", address, 1);
			Check(!ManagedIdentityToken(identity).Ok(), std::string("not a literal local address: ") + address);
		}
		setenv("IDENTITY_ENDPOINT", "http://10.1.2.3/msi/token", 1);
		auto elsewhere = ManagedIdentityToken(identity);
		Check(!elsewhere.Ok() && elsewhere.error.find("loopback") != std::string::npos,
		      "an IDENTITY_ENDPOINT elsewhere is refused, nothing sent: " + elsewhere.error);
		unsetenv("IDENTITY_ENDPOINT");
		unsetenv("IDENTITY_HEADER");
#endif
	});

	Scenario("GitHub Actions' OIDC token (spec 012)", [&] {
#ifndef _WIN32
		unsetenv("ACTIONS_ID_TOKEN_REQUEST_URL");
		auto none = GithubActionsToken("aud");
		Check(!none.Ok() && none.error.find("id-token") != std::string::npos, "no job token: said so");
		setenv("ACTIONS_ID_TOKEN_REQUEST_URL", (idp.Issuer() + "/gh?api-version=2.0").c_str(), 1);
		setenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "ghtok", 1);
		auto token = GithubActionsToken("api://AzureADTokenExchange");
		{
			std::lock_guard<std::mutex> guard(idp.exchange_mutex);
			Check(token.Ok() && token.access_token.rfind("eyJ", 0) == 0 &&
			          idp.last_github == "api://AzureADTokenExchange",
			      "the job's token for the audience asked: " + token.error);
			Check(token.expires_at > Now() + 500 && token.expires_at <= Now() + 600,
			      "its expiry read from the JWT's exp");
		}
		setenv("ACTIONS_ID_TOKEN_REQUEST_URL", "http://token.actions.example/x", 1);
		Check(!GithubActionsToken("aud").Ok(), "a GitHub token URL that is neither https nor loopback is refused");
		unsetenv("ACTIONS_ID_TOKEN_REQUEST_URL");
		unsetenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN");
#endif
	});

	Scenario("the audience parameter on the three requests (spec 012)", [&] {
		ClientAuth svc;
		svc.client_id = "svc";
		svc.client_secret = "s3cr3t";
		auto granted = ClientCredentials(ep, svc, "", {{"audience", "https://api.example"}});
		std::string cc_audience;
		{
			std::lock_guard<std::mutex> guard(idp.exchange_mutex);
			cc_audience = idp.last_cc_audience;
		}
		auto overridden =
		    ClientCredentials(ep, svc, "", {{"client_id", "someone-else"}, {"client_secret", "not-the-secret"}});
		auto begun = DeviceBegin(ep, "cli", "openid", {{"audience", "https://api.example"}});
		auto authorize = BuildAuthorizationRequest(ep, "cli", "http://127.0.0.1/cb", "openid",
		                                           {{"audience", "https://api.example"},
		                                            {"state", "forged"},
		                                            {"request_uri", "urn:forged"},
		                                            {"response_mode", "form_post"}});
		std::lock_guard<std::mutex> guard(idp.exchange_mutex);
		Check(granted.Ok() && cc_audience == "https://api.example", "client credentials carries it");
		Check(overridden.Ok(), "an extra never replaces the client's own id or secret");
		Check(begun.Ok() && idp.last_device_audience == "https://api.example", "the device request carries it");
		Check(authorize.url.find("audience=https%3A%2F%2Fapi.example") != std::string::npos &&
		          authorize.url.find("state=forged") == std::string::npos &&
		          authorize.url.find("request_uri") == std::string::npos &&
		          authorize.url.find("response_mode") == std::string::npos,
		      "the authorization request carries it - and an extra never replaces the flow's own parameters");
	});

	Scenario("client_credentials - the machine identity flow", [&] {
		auto granted = ClientCredentials(ep, "svc", "s3cr3t");
		Check(granted.Ok() && granted.access_token == "cc-token", "the right secret earns a token");
		Check(granted.expires_at > 0, "the expiry travelled");
		auto denied = ClientCredentials(ep, "svc", "wrong");
		Check(!denied.Ok() && denied.error_code == "invalid_client",
		      "a wrong secret is the protocol's own refusal: " + denied.error);
	});

	Scenario("password grant and its refresh", [&] {
		auto granted = PasswordGrant(ep, "cli", "", "analyst", "pw");
		Check(granted.Ok() && granted.access_token == "pw-token", "user/password earns a token");
		Check(granted.refresh_token == "rt-1", "with a refresh token");
		auto renewed = RefreshGrant(ep, "cli", "", granted.refresh_token);
		Check(renewed.Ok() && renewed.access_token == "pw-token-2", "the refresh renews silently");
		{
			std::lock_guard<std::mutex> guard(idp.exchange_mutex);
			Check(idp.last_refresh_scope.empty(), "no scope asked unless given");
		}
		renewed = RefreshGrant(ep, "cli", "", granted.refresh_token, "openid other-service");
		{
			std::lock_guard<std::mutex> guard(idp.exchange_mutex);
			Check(renewed.Ok() && idp.last_refresh_scope == "openid other-service",
			      "a refresh for another service's scope sends it (spec 011)");
		}
		auto denied = PasswordGrant(ep, "cli", "", "analyst", "nope");
		Check(!denied.Ok() && denied.error_code == "invalid_grant", "wrong credentials refused");
	});

	Scenario("device flow - begin, pending, granted", [&] {
		auto begun = DeviceBegin(ep, "cli");
		Check(begun.Ok() && begun.user_code == "WDJB-MJHT", "the user gets a code to type");
		idp.pending_polls = 2;
		auto deadline =
		    std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch())
		        .count() +
		    30;
		auto granted = DevicePoll(ep, "cli", begun.device_code, "", /*interval*/ 0, deadline);
		Check(granted.Ok() && granted.access_token == "device-token",
		      "the poll rides out authorization_pending: " + granted.error);
		Check(idp.device_polls_seen >= 3, "at least two pendings were actually answered before the grant");
		auto denied = DevicePoll(ep, "cli", "dc-bogus", "", 0, deadline);
		Check(!denied.Ok() && denied.error_code == "access_denied", "an unknown device code is refused");
		idp.pending_polls = 1000; // never granted - only the cancellation can end this poll
		auto cancelled = DevicePoll(ep, "cli", begun.device_code, "", 0, deadline, [] { return true; });
		Check(!cancelled.Ok() && cancelled.error_code == "cancelled",
		      "a cancellation ends the poll before the deadline");
	});

	Scenario("device flow - PKCE where the issuer advertises S256 (spec 017)", [&] {
		auto deadline =
		    std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch())
		        .count() +
		    30;
		auto plain = Discover(idp.Issuer());
		auto begun = DeviceBegin(plain, "cli");
		{
			std::lock_guard<std::mutex> guard(idp.exchange_mutex);
			Check(!plain.pkce_s256 && begun.Ok() && begun.code_verifier.empty() && idp.device_challenge.empty(),
			      "an issuer that advertises no PKCE is sent none (Entra)");
		}
		idp.advertise_pkce = true;
		auto pkce = Discover(idp.Issuer());
		Check(pkce.pkce_s256, "code_challenge_methods_supported with S256 is read");
		auto refused = DeviceBegin(plain, "cli");
		Check(!refused.Ok() && refused.error.find("code_challenge_method") != std::string::npos,
		      "without it, an issuer that requires PKCE refuses the device request: " + refused.error);
		begun = DeviceBegin(pkce, "cli", "", {{"code_challenge", "forged"}});
		std::string challenge;
		{
			std::lock_guard<std::mutex> guard(idp.exchange_mutex);
			challenge = idp.device_challenge;
		}
		Check(begun.Ok() && begun.code_verifier.size() == 43 && challenge == PkceChallenge(begun.code_verifier),
		      "the device request carries the S256 challenge of the 43-character verifier it returns - never an "
		      "extra's");
		idp.pending_polls = 0;
		auto without = DevicePoll(pkce, "cli", begun.device_code, "", 0, deadline);
		Check(!without.Ok() && without.error_code == "invalid_grant", "a poll without the verifier is refused");
		auto wrong =
		    DevicePoll(pkce, "cli", begun.device_code, "not-the-verifier-0123456789-0123456789-0123", 0, deadline);
		Check(!wrong.Ok() && wrong.error.find("not-the-verifier") == std::string::npos,
		      "a wrong verifier is refused, and never echoed into the error: " + wrong.error);
		auto granted = DevicePoll(pkce, "cli", begun.device_code, begun.code_verifier, 0, deadline);
		Check(granted.Ok() && granted.access_token == "device-token", "the poll with it is granted: " + granted.error);
		idp.advertise_pkce = false;
		std::lock_guard<std::mutex> guard(idp.exchange_mutex);
		idp.device_challenge.clear();
	});

	Scenario("PKCE: the RFC 7636 appendix B vector, and fresh randomness", [&] {
		Check(PkceChallenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk") ==
		          "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
		      "S256 of the RFC's verifier is the RFC's challenge");
		auto a = RandomUrlSafe(32), b = RandomUrlSafe(32);
		Check(a.size() == 43 && a != b, "32 random bytes are 43 url-safe chars, and never twice the same");
		Check(a.find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_") ==
		          std::string::npos,
		      "only the base64url alphabet, no padding");
	});

	Scenario("the browser flow: authorization code + PKCE over a loopback redirect", [&] {
		Check(ep.authorization_endpoint == idp.Issuer() + "/authorize", "authorization endpoint discovered");
		std::thread browser;
		std::string seen_url;
		auto granted = AuthorizationCodeLogin(
		    ep, "cli", "openid offline_access",
		    [&](const std::string &url) {
			    seen_url = url;
			    browser = std::thread([url] { Browse(url); });
		    },
		    Now() + 30);
		if (browser.joinable()) {
			browser.join();
		}
		Check(granted.Ok() && granted.access_token == "browser-token", "the code is exchanged: " + granted.error);
		Check(granted.refresh_token == "rt-b", "with a refresh token");
		Check(seen_url.find("code_challenge_method=S256") != std::string::npos &&
		          seen_url.find("redirect_uri=http%3A%2F%2F127.0.0.1%3A") != std::string::npos,
		      "the request carries S256 and a 127.0.0.1 redirect");
		Check(idp.codes_exchanged == 1, "exactly one exchange");
	});

	Scenario("the browser flow: the IdP's refusal, a forged callback, a wrong verifier", [&] {
		std::thread browser;
		auto denied = AuthorizationCodeLogin(
		    ep, "denied", "", [&](const std::string &url) { browser = std::thread([url] { Browse(url); }); },
		    Now() + 30);
		browser.join();
		Check(!denied.Ok() && denied.error_code == "access_denied", "access_denied comes back: " + denied.error);

		// a forged callback (another state) is refused and ignored; the real one still completes
		LoopbackRedirect receiver;
		std::string error;
		Check(receiver.Start(error), "the receiver binds: " + error);
		Check(!receiver.Start(error), "a second Start is refused, not a second listener");
		auto request = BuildAuthorizationRequest(ep, "cli", receiver.RedirectUri(), "openid");
		Check(request.Ok() && request.verifier.size() == 43, "a request with a 43-char verifier");
		receiver.Expect(request.state);
		std::atomic<int> forged_status {0};
		browser = std::thread([&] {
			auto base = receiver.RedirectUri().substr(std::string("http://").size());
			auto slash = base.find('/');
			duckdb_httplib::Client local("http://" + base.substr(0, slash));
			auto forged = local.Get(base.substr(slash) + "?code=evil&state=not-the-state");
			forged_status = forged ? forged->status : -1;
			Browse(request.url);
		});
		auto redirect = receiver.Wait(Now() + 30);
		browser.join();
		Check(forged_status == 400, "the forged callback (the state is expected, it is not it) is answered 400");
		Check(redirect.Ok() && redirect.code == "ac-1", "the real callback's code, not the forged one");
		auto again = receiver.Wait(Now() + 30);
		Check(again.Ok() && again.code == "ac-1", "a second Wait reports the same end, it does not spin");
		auto wrong = ExchangeAuthorizationCode(ep, "cli", redirect.code, RandomUrlSafe(32), request.redirect_uri);
		Check(!wrong.Ok() && wrong.error_code == "invalid_grant", "a verifier that is not the challenge's is refused");
		auto right = ExchangeAuthorizationCode(ep, "cli", redirect.code, request.verifier, request.redirect_uri);
		Check(right.Ok(), "the right verifier is accepted: " + right.error);
	});

	Scenario("the browser flow: an IdP that redirects back at once, a port nobody may share", [&] {
		// present() itself completes the round trip before Wait() is reached - an IdP with a live SSO
		// session does exactly that (the review's race: the callback used to be refused for good)
		int status = 0;
		auto granted = AuthorizationCodeLogin(
		    ep, "cli", "", [&](const std::string &url) { status = Browse(url); }, Now() + 10);
		Check(status == 200, "the early callback is accepted, not answered 400");
		Check(granted.Ok() && granted.access_token == "browser-token", "and the login completes: " + granted.error);
		Check(Wait0Receiver(), "a Wait on a receiver never started refuses at once instead of spinning");
#ifndef _WIN32
		LoopbackRedirect receiver;
		std::string error;
		receiver.Start(error);
		auto uri = receiver.RedirectUri();
		auto port = std::stoi(uri.substr(std::string("http://127.0.0.1:").size()));
		Check(!BindShared(port), "another socket cannot bind the receiver's port, SO_REUSEPORT or not");
#endif
	});

	Scenario("HttpSend: any method, headers, a body", [&] {
		auto put =
		    HttpSend("PUT", idp.Issuer() + "/echo", {{"Authorization", "Bearer t-1"}}, "{\"a\":1}", "application/json");
		Check(put.status == 201 && put.body == "PUT|Bearer t-1|application/json|{\"a\":1}",
		      "the method, the header, the content type and the body arrive: " + put.body);
		auto del = HttpSend("DELETE", idp.Issuer() + "/echo", {});
		Check(del.status == 204 && del.error.empty(), "a bodyless DELETE");
		auto get =
		    HttpSend("GET", idp.Issuer() + "/.well-known/openid-configuration", {{"Accept", "application/json"}});
		Check(get.Ok() && get.body.find("token_endpoint") != std::string::npos, "a GET");
	});

	Scenario("the browser flow: cancellation, the deadline, and the endpoints' checks", [&] {
		auto cancelled = AuthorizationCodeLogin(
		    ep, "cli", "", [](const std::string &) {}, Now() + 30, [] { return true; });
		Check(!cancelled.Ok() && cancelled.error_code == "cancelled", "a cancellation ends the wait");
		auto expired = AuthorizationCodeLogin(
		    ep, "cli", "", [](const std::string &) {}, Now() - 1);
		Check(!expired.Ok() && expired.error_code == "expired_token", "the deadline ends the wait");
		LoopbackRedirect timed_out;
		std::string receiver_error;
		timed_out.Start(receiver_error);
		timed_out.Expect("s");
		timed_out.Wait(Now() - 1);
		Check(timed_out.Wait(Now() + 30).error_code == "expired_token", "a second Wait reports the first one's end");
		Endpoints machine_only = ep;
		machine_only.authorization_endpoint.clear();
		auto none = AuthorizationCodeLogin(
		    machine_only, "cli", "", [](const std::string &) {}, Now() + 30);
		Check(!none.Ok() && none.error.find("no authorization_endpoint") != std::string::npos,
		      "an issuer without the endpoint is told apart: " + none.error);
		auto downgrade = ParseDiscoveryDocument("https://idp.test/downgrade",
		                                        HttpGet(idp.Issuer() + "/downgrade/.well-known/openid-configuration"));
		Check(!downgrade.Ok() && downgrade.error.find("cleartext endpoint") != std::string::npos,
		      "a cleartext authorization endpoint of an https issuer is refused: " + downgrade.error);
	});

	Scenario("token exchange (RFC 8693) and Entra's On-Behalf-Of", [&] {
		auto exchanged = TokenExchange(ep, "node", "node-secret", "user-token-for-node", "duckdb-secrets");
		Check(exchanged.Ok() && exchanged.access_token == "exchanged-for-duckdb-secrets",
		      "the token is exchanged for the audience: " + exchanged.error);
		Check(exchanged.issued_token_type == "urn:ietf:params:oauth:token-type:access_token" &&
		          exchanged.expires_at > 0,
		      "with its issued_token_type and expiry");
		{
			std::lock_guard<std::mutex> guard(idp.exchange_mutex);
			Check(!idp.last_exchange.count("scope") && !idp.last_exchange.count("resource"),
			      "scope and resource are absent when not given");
		}
		TokenExchange(ep, "node", "node-secret", "user-token-for-node", "duckdb-secrets", "openid", "https://api/");
		{
			std::lock_guard<std::mutex> guard(idp.exchange_mutex);
			Check(idp.last_exchange["scope"] == "openid" && idp.last_exchange["resource"] == "https://api/",
			      "and passed through when given");
		}
		std::vector<TokenSet> refusals {
		    TokenExchange(ep, "node", "wrong", "user-token-for-node", "duckdb-secrets"),
		    TokenExchange(ep, "node", "node-secret", "someone-elses-token", "duckdb-secrets"),
		    TokenExchange(ep, "node", "node-secret", "user-token-for-node", "forbidden"),
		    TokenExchange(ep, "node", "node-secret", "user-token-for-node", "hand-me-a-refresh-token")};
		Check(!refusals[0].Ok() && refusals[0].error_code == "invalid_client", "a wrong client secret");
		Check(!refusals[1].Ok() && refusals[1].error_code == "invalid_grant", "an unknown subject token");
		Check(!refusals[2].Ok() && refusals[2].error_code == "invalid_target", "an audience out of reach");
		Check(!refusals[3].Ok() && refusals[3].error_code == "invalid_token_type" && refusals[3].access_token.empty() &&
		          refusals[3].refresh_token.empty(),
		      "a refresh token in an access token's place is refused, and not handed out: " + refusals[3].error);
		refusals.push_back(TokenExchange(ep, "node", "node-secret", "user-token-for-node", "hand-me-an-id-token"));
		Check(!refusals[4].Ok() && refusals[4].error_code == "invalid_token_type" && refusals[4].access_token.empty(),
		      "so is an ID token");
		refusals.push_back(TokenExchange(ep, "unregistered", "x", "user-token-for-node", "duckdb-secrets"));
		Check(!refusals[5].Ok() && refusals[5].error_code == "unauthorized_client",
		      "a client the IdP does not let exchange");
		refusals.push_back(TokenExchange(ep, "node", "node-secret", "quote-me-back", "duckdb-secrets"));
		Check(!refusals[6].Ok() && refusals[6].error.find("quote-me-back") == std::string::npos &&
		          refusals[6].error.find("<redacted>") != std::string::npos,
		      "an IdP quoting the subject token back: redacted, every time: " + refusals[6].error);
		const std::vector<std::string> presented {"user-token-for-node", "someone-elses-token", "user-token-for-node",
		                                          "user-token-for-node", "user-token-for-node", "user-token-for-node",
		                                          "quote-me-back"};
		for (size_t i = 0; i < refusals.size(); i++) {
			auto &error = refusals[i].error;
			Check(error.find(presented[i]) == std::string::npos && error.find("rt-in-disguise") == std::string::npos &&
			          error.find("rt2") == std::string::npos && error.find("id-in-disguise") == std::string::npos,
			      "no token in an error: " + error);
		}
		auto kept = TokenExchange(ep, "node", "node-secret", "user-token-for-node", "with-refresh");
		Check(kept.Ok() && kept.refresh_token.empty(), "a refresh token from an exchange is dropped");
		Check(kept.issued_token_type.empty(), "an answer without issued_token_type is taken as an access token");
		auto public_node = TokenExchange(ep, "public-node", "", "user-token-for-node", "duckdb-secrets");
		Check(public_node.Ok(), "a public exchanger sends no client_secret: " + public_node.error);
		{
			std::lock_guard<std::mutex> guard(idp.exchange_mutex);
			Check(!idp.last_exchange.count("client_secret") && idp.last_exchange["audience"] == "duckdb-secrets",
			      "no client_secret sent for a public exchanger");
		}
		auto no_target = TokenExchange(ep, "node", "node-secret", "user-token-for-node", "");
		auto no_subject = TokenExchange(ep, "node", "node-secret", "", "duckdb-secrets");
		Check(no_target.error_code == "invalid_request" && no_subject.error_code == "invalid_request",
		      "no target or no subject token: refused before any request");
		// asked for a refresh token (spec 006): the refresh-typed answer is taken, its refresh token kept
		auto refreshable = TokenExchange(ep, "node", "node-secret", "user-token-for-node", "api-a", "", "", true);
		Check(refreshable.Ok() && refreshable.access_token == "exchanged-with-refresh" &&
		          refreshable.refresh_token == "rt-x" && refreshable.expires_at > 0,
		      "with_refresh: the access token and its refresh token: " + refreshable.error);
		{
			std::lock_guard<std::mutex> guard(idp.exchange_mutex);
			Check(idp.last_exchange["requested_token_type"] == "urn:ietf:params:oauth:token-type:refresh_token",
			      "with_refresh asks for the refresh token type");
		}
		auto unsupported =
		    TokenExchange(ep, "node", "node-secret", "user-token-for-node", "no-refresh-here", "", "", true);
		Check(!unsupported.Ok() && unsupported.error_code == "invalid_request" && unsupported.refresh_token.empty(),
		      "an IdP that does not issue refresh tokens by exchange says so: " + unsupported.error);
		// RFC 8693's strict shape - the refresh token itself in access_token - is never taken for an access token
		for (auto aud : {"strict-rfc", "same-twice"}) {
			auto strict = TokenExchange(ep, "node", "node-secret", "user-token-for-node", aud, "", "", true);
			Check(!strict.Ok() && strict.error_code == "invalid_token_type" && strict.access_token.empty() &&
			          strict.refresh_token.empty() && strict.error.find("rt-") == std::string::npos,
			      std::string("a refresh token alone is refused (") + aud + "): " + strict.error);
		}
		// after flagged calls, an unflagged one is as before: a refresh-typed answer refused, nothing kept
		auto after = TokenExchange(ep, "node", "node-secret", "user-token-for-node", "hand-me-a-refresh-token");
		Check(!after.Ok() && after.error_code == "invalid_token_type" && after.refresh_token.empty(),
		      "not asked: a refresh-typed answer is refused");
		// a refresh token quoted back by the IdP is redacted from RefreshGrant's error too
		auto quoted = RefreshGrant(ep, "node", "node-secret", "rt-quote-me");
		Check(!quoted.Ok() && quoted.error.find("rt-quote-me") == std::string::npos &&
		          quoted.error.find("<redacted>") != std::string::npos,
		      "RefreshGrant redacts the presented refresh token: " + quoted.error);
		auto obo = OnBehalfOf(ep, "node", "node-secret", "user-token-for-node", "api://secrets/.default");
		Check(obo.Ok() && obo.access_token == "obo-for-api://secrets/.default", "On-Behalf-Of: " + obo.error);
		{
			std::lock_guard<std::mutex> guard(idp.exchange_mutex);
			Check(idp.last_exchange["requested_token_use"] == "on_behalf_of" &&
			          idp.last_exchange["scope"] == "api://secrets/.default" &&
			          idp.last_exchange["assertion"] == "user-token-for-node",
			      "the On-Behalf-Of request as Entra wants it");
		}
		auto obo_kept =
		    OnBehalfOf(ep, "node", "node-secret", "user-token-for-node", "api://x/.default offline_access", true);
		auto obo_dropped =
		    OnBehalfOf(ep, "node", "node-secret", "user-token-for-node", "api://x/.default offline_access");
		Check(obo_kept.Ok() && obo_kept.refresh_token == "rt-obo" && obo_dropped.Ok() &&
		          obo_dropped.refresh_token.empty(),
		      "On-Behalf-Of: Entra's refresh token kept with the flag, dropped without it");
		Check(OnBehalfOf(ep, "node", "node-secret", "user-token-for-node", "").error_code == "invalid_request" &&
		          OnBehalfOf(ep, "node", "node-secret", "", "api://x/.default").error_code == "invalid_request",
		      "On-Behalf-Of without a scope or an assertion: refused before any request");
		auto obo_refused = OnBehalfOf(ep, "node", "node-secret", "stale", "api://secrets/.default");
		Check(!obo_refused.Ok() && obo_refused.error_code == "invalid_grant" &&
		          obo_refused.error.find("stale") == std::string::npos,
		      "On-Behalf-Of refused, the IdP's words, not the token: " + obo_refused.error);
	});

	Scenario("a CA bundle beside the system's roots (spec 016)", [&] {
		// a bundle is about TLS trust alone: a plain-http request does not read it, whatever it names
		{
			CaBundleScope scope("/nonexistent/ca.pem");
			Check(HttpGet(idp.Issuer() + "/.well-known/openid-configuration").Ok(),
			      "plain http does not read the bundle");
		}
#ifndef DUCKDB_EXT_COMMON_OIDC_TLS
		CaBundleScope scope("/nonexistent/ca.pem");
		auto refused = HttpGet("https://127.0.0.1:1/");
		Check(refused.error.find("TLS-enabled build") != std::string::npos,
		      "a plain build refuses https, bundle or not: " + refused.error);
#else
		char dir_template[] = "/tmp/oidc-ca-XXXXXX";
		std::string dir = mkdtemp(dir_template);
		PrivateCa ca(dir, "private-ca");
		PrivateCa other(dir, "other-ca");
		TlsServer node(dir, "node", ca, "IP:127.0.0.1,DNS:localhost");

		auto none = HttpGet(node.Url());
		Check(!none.Ok() && none.status == 0 && !none.error.empty(),
		      "without the bundle the private CA's server does not verify: " + none.error);
		{
			CaBundleScope scope(ca.pem_path);
			auto with = HttpGet(node.Url());
			Check(with.Ok() && with.body == "hello", "with the bundle in a scope it verifies: " + with.error);
			{
				CaBundleScope inner("");
				Check(!HttpGet(node.Url()).Ok(), "an empty inner scope is the system's roots alone");
			}
			Check(HttpGet(node.Url()).Ok(), "the outer scope is restored after it");
			bool other_thread_ok = true;
			std::thread([&] { other_thread_ok = HttpGet(node.Url()).Ok(); }).join();
			Check(!other_thread_ok, "another thread does not see the scope");
			Check(HttpSend("GET", node.Url(), {{"Accept", "text/plain"}}).Ok(), "HttpSend in the scope verifies");
		}
		SetDefaultCaBundle(ca.pem_path);
		Check(HttpGet(node.Url()).Ok(), "the process's default bundle verifies");
		{
			CaBundleScope empty("");
			Check(!HttpGet(node.Url()).Ok(), "an empty scope over a default is the system's roots alone");
		}
		{
			CaBundleScope wrong(other.pem_path);
			Check(!HttpGet(node.Url()).Ok(), "a scope's bundle wins over the default (another CA: refused)");
		}
		SetDefaultCaBundle("");
		Check(!HttpGet(node.Url()).Ok(), "a cleared default is the system's roots alone");

		// a bundle of several certificates; a trusted CA's leaf named for another host still fails
		WriteFile(dir + "/both.pem", CertPem(other.cert.get()) + CertPem(ca.cert.get()));
		TlsServer elsewhere(dir, "elsewhere", ca, "DNS:elsewhere.test");
		{
			CaBundleScope scope(dir + "/both.pem");
			Check(HttpGet(node.Url()).Ok(), "a bundle of several certificates: each counts");
			auto wrong_name = HttpGet(elsewhere.Url());
			Check(!wrong_name.Ok(),
			      "a trusted CA's certificate for another name still fails (hostname checked): " + wrong_name.error);
		}
		// what OpenSSL's file loader takes: a TRUSTED CERTIFICATE block, text around the blocks, another block
		// between them (a public key: ignored), CRLF line ends
		{
			std::unique_ptr<BIO, decltype(&BIO_free)> bio(BIO_new(BIO_s_mem()), BIO_free);
			PEM_write_bio_X509_AUX(bio.get(), ca.cert.get());
			char *data = nullptr;
			auto size = BIO_get_mem_data(bio.get(), &data);
			std::string trusted(data, size_t(size));
			KeyPtr stray(EVP_EC_gen("P-256"), EVP_PKEY_free);
			std::string crlf;
			for (char c : "# a bundle's comment\n" + Pem(stray.get(), false) + trusted) {
				crlf += c == '\n' ? std::string("\r\n") : std::string(1, c);
			}
			WriteFile(dir + "/trusted.pem", crlf);
			Check(trusted.find("TRUSTED CERTIFICATE") != std::string::npos, "the AUX form is a TRUSTED CERTIFICATE");
			CaBundleScope scope(dir + "/trusted.pem");
			auto result = HttpGet(node.Url());
			Check(result.Ok(), "a TRUSTED CERTIFICATE block, comments, another block, CRLF: verifies " + result.error);
		}

		// the bundle alone (spec 024)
		{
			CaBundleScope alone(ca.pem_path, CaTrust::BUNDLE_ONLY);
			auto result = HttpGet(node.Url());
			Check(result.Ok(), "BUNDLE_ONLY: the bundle's CA verifies: " + result.error);
			{
				CaBundleScope wrong(other.pem_path, CaTrust::BUNDLE_ONLY);
				auto before = node.hits.load();
				Check(!HttpGet(node.Url()).Ok() && node.hits.load() == before,
				      "BUNDLE_ONLY: another CA's server is refused before the request is sent");
			}
			{
				CaBundleScope unnamed("", CaTrust::BUNDLE_ONLY);
				auto none_named = HttpGet(node.Url());
				Check(none_named.error.find("no CA bundle is named") != std::string::npos,
				      "BUNDLE_ONLY without a bundle fails, never the system's roots: " + none_named.error);
			}
		}

		// a bundle that cannot be used fails the request before it is sent - no fallback
		auto hits = node.hits.load();
		WriteFile(dir + "/garbage.pem", "not a certificate\n");
		KeyPtr lone_key(EVP_EC_gen("P-256"), EVP_PKEY_free);
		WriteFile(dir + "/key-only.pem", Pem(lone_key.get(), true));
		WriteFile(dir + "/truncated.pem", CertPem(ca.cert.get()) + "-----BEGIN CERTIFICATE-----\nAAAA\n");
		WriteFile(dir + "/empty.pem", "");
		// a FIFO is refused before it is opened: opening one would wait for a writer
		mkfifo((dir + "/fifo.pem").c_str(), 0600);
		struct Bad {
			std::string path;
			const char *says;
		};
		for (auto &bad : std::vector<Bad> {{"/nonexistent/ca.pem", "cannot be read"},
		                                   {dir, "cannot be read"},
		                                   {dir + "/fifo.pem", "cannot be read"},
		                                   {dir + "/garbage.pem", "holds no PEM certificate"},
		                                   {dir + "/key-only.pem", "holds no PEM certificate"},
		                                   {dir + "/truncated.pem", "holds no PEM certificate"},
		                                   {dir + "/empty.pem", "holds no PEM certificate"}}) {
			CaBundleScope scope(bad.path);
			auto result = HttpGet(node.Url());
			Check(!result.Ok() && result.status == 0 && result.error.find(bad.says) != std::string::npos &&
			          result.error.find(bad.path) != std::string::npos &&
			          result.error.find("PRIVATE KEY") == std::string::npos,
			      "an unusable bundle fails the request: " + result.error);
		}
		Check(node.hits.load() == hits, "none of them reached the server");

#ifndef __APPLE__
		// the system's roots still count beside a bundle. Network-free: OpenSSL's default paths read
		// SSL_CERT_FILE, so a second private CA stands in for the system's. (On macOS the bundled httplib reads
		// the keychain and adds the default paths only when the keychain gives nothing; there the network
		// check below covers it.)
		PrivateCa system_ca(dir, "system-ca");
		setenv("SSL_CERT_FILE", system_ca.pem_path.c_str(), 1);
		TlsServer public_node(dir, "public", system_ca, "IP:127.0.0.1");
		Check(HttpGet(public_node.Url()).Ok(), "the stand-in system root verifies without a bundle");
		{
			CaBundleScope scope(ca.pem_path);
			Check(HttpGet(public_node.Url()).Ok(), "the system's roots still count with a bundle set");
			Check(HttpGet(node.Url()).Ok(), "and the bundle's CA beside them");
			{
				CaBundleScope alone(ca.pem_path, CaTrust::BUNDLE_ONLY);
				Check(HttpGet(node.Url()).Ok(), "BUNDLE_ONLY: the bundle's CA");
				auto before = public_node.hits.load();
				Check(!HttpGet(public_node.Url()).Ok() && public_node.hits.load() == before,
				      "BUNDLE_ONLY: a system root's server is refused, no request sent");
			}
			Check(HttpGet(public_node.Url()).Ok(), "the outer scope's trust is restored after it");
		}
		unsetenv("SSL_CERT_FILE");
#endif
		// a real public host with a bundle set, where the network is allowed (OIDC_TEST_NETWORK=1)
		if (getenv("OIDC_TEST_NETWORK")) {
			CaBundleScope scope(ca.pem_path);
			auto result = HttpGet("https://www.google.com/");
			Check(result.error.empty() && result.status > 0,
			      "a public host still verifies with a bundle set: " + result.error);
			CaBundleScope alone(ca.pem_path, CaTrust::BUNDLE_ONLY);
			auto refused = HttpGet("https://www.google.com/");
			Check(!refused.Ok() && refused.status == 0, "BUNDLE_ONLY: a public host is refused: " + refused.error);
		}
		auto cleanup = "rm -rf '" + dir + "'";
		(void)system(cleanup.c_str());
#endif
	});

	Scenario("the TLS branch is compiled in exactly when DUCKDB_EXT_COMMON_OIDC_TLS is", [&] {
		// port 1 on loopback: nothing listens, so a TLS build fails to CONNECT; a plain build refuses
		// before trying (spec 003: the gate once tested a macro nobody defined)
		auto result = HttpGet("https://127.0.0.1:1/");
		auto refused_for_tls = result.error.find("TLS-enabled build") != std::string::npos;
#ifdef DUCKDB_EXT_COMMON_OIDC_TLS
		Check(!result.Ok() && !refused_for_tls, "a TLS build attempts the connection: " + result.error);
#else
		Check(!result.Ok() && refused_for_tls, "a plain build refuses https outright: " + result.error);
#endif
	});

	Scenario("the cache serves only tokens with margin left", [&] {
		auto &cache = TokenCache::Instance();
		TokenSet fresh;
		fresh.access_token = "cached";
		fresh.expires_at =
		    std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch())
		        .count() +
		    600;
		cache.Set(&idp, "kc", fresh);
		Check(cache.Get(&idp, "kc").access_token == "cached", "a fresh token is served");
		Check(cache.Get(&idp, "kc", /*margin*/ 700).access_token.empty(),
		      "inside the margin it is not served (and the stale row is dropped)");
		Check(cache.Get(&idp, "kc").access_token.empty(), "the stale read erased it");
		cache.Set(&idp, "kc", fresh);
		cache.Invalidate(&idp, "kc");
		Check(cache.Get(&idp, "kc").access_token.empty(), "invalidate removes it");
	});

	idp.Stop();
	std::cout << (failures == 0 ? "PASS" : "FAIL") << " test_oidc_core" << std::endl;
	return failures == 0 ? 0 : 1;
}
