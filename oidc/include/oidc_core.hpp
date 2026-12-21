//===----------------------------------------------------------------------===//
// oidc_core.hpp - the OIDC client core (duckdb-ext-common spec 002; from duckdb-acl spec 060)
//
// The acquisition primitives every client-side layer shares: endpoint discovery (RFC 8414), the
// POST flows (client_credentials / password / device, RFC 8628), refresh, the authorization code
// flow with PKCE and a loopback redirect (RFC 7636, RFC 8252 - spec 003), and a token cache with a
// refresh margin. Deliberately duckdb-free (std + yyjson + the bundled httplib in the one TU,
// both from the consumer's duckdb tree - charter R10), so a standalone test can link it. It obtains
// tokens; it never verifies them. Generalised from hugr-lab/mssql-extension's Azure implementation.
//===----------------------------------------------------------------------===//

#pragma once

// The namespace is the consumer's (spec 002 §4, charter R13): the module is compiled into every
// consumer, and two consumers linked into one image must not produce the same symbols. duckdb-acl
// sets `acl` (so the names stay `duckdb::acl::oidc::...`), tresor sets `tresor`.
#ifndef DUCKDB_EXT_COMMON_OIDC_NAMESPACE
#error "define DUCKDB_EXT_COMMON_OIDC_NAMESPACE=<your extension's namespace> on every TU that includes oidc_core.hpp"
#endif

#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <utility>
#include <vector>

namespace duckdb {
namespace DUCKDB_EXT_COMMON_OIDC_NAMESPACE {
namespace oidc {

//! One HTTP exchange. `error` is non-empty only on transport failure; an HTTP
//! error status arrives as `status` + `body` for the caller to interpret.
struct HttpResult {
	int status = 0;
	std::string body;
	std::string error;

	bool Ok() const {
		return error.empty() && status >= 200 && status < 300;
	}
};

//! GET / form-POST against an http(s) URL. With the built-in client, https needs a TLS-enabled build
//! (DUCKDB_EXT_COMMON_OIDC_TLS, where the consumer links OpenSSL); without one it returns a transport
//! error that says so rather than silently downgrading. A consumer's transport carries its own TLS.
HttpResult HttpGet(const std::string &url, int timeout_seconds = 10);
HttpResult HttpPostForm(const std::string &url, const std::map<std::string, std::string> &params,
                        int timeout_seconds = 30);
//! Any method, with headers and an optional body: the transport a consumer's own REST calls ride
//! (tresor's service API), so an image carries one TLS-compiled httplib, this module's (spec 003).
HttpResult HttpSend(const std::string &method, const std::string &url,
                    const std::map<std::string, std::string> &headers, const std::string &body = "",
                    const std::string &content_type = "", int timeout_seconds = 30);

//! A transport that carries this module's requests instead of its own httplib client (spec 013): the
//! consumer's, such as DuckDB's HTTPUtil - in a wasm build, the browser's fetch through httpfs. It gets each
//! request as HttpSend does, a GET and a form POST included. Its contract, as the built-in client keeps it:
//! - it verifies the server's TLS certificate for https;
//! - it follows **no redirect**: a 3xx is returned as the answer (a followed 307 would re-send a secret, a
//!   refresh token or a code verifier to wherever it points);
//! - it logs no request header or body (an Authorization header, a form's secret);
//! - an HTTP answer is `status` + `body` with an empty `error`; a failure is `error` with status 0, and the
//!   error names no header or body content (the module redacts what it sent, anyway);
//! - it keeps alive whatever it captures for as long as it may be called: clearing a default does not wait
//!   for a request already running on another thread.
//! A transport that calls back into this module (HttpSend, a grant) reaches the built-in client, not itself.
using Transport = std::function<HttpResult(const std::string &method, const std::string &url,
                                           const std::map<std::string, std::string> &headers, const std::string &body,
                                           const std::string &content_type, int timeout_seconds)>;
//! The process's transport where no scope sets one; empty (the default) is the built-in client. It is this
//! consumer's alone (each compiles its own copy of the module); the last one set wins.
void SetDefaultTransport(Transport transport);
//! The calling thread's transport while this lives: every request made on the thread, the module's own
//! included (a token refresh inside a consumer's call). Scopes nest; the previous one is restored. A local
//! variable only - never on the heap, never ended out of order. An empty transport is the built-in client,
//! whatever the default.
class TransportScope {
public:
	explicit TransportScope(Transport transport);
	~TransportScope();
	TransportScope(const TransportScope &) = delete;
	TransportScope &operator=(const TransportScope &) = delete;

private:
	std::shared_ptr<Transport> previous;
};

//! A CA bundle the built-in client trusts for https IN ADDITION to the system's roots (spec 016): a PEM file
//! of one or more certificates - a private CA's, say, beside a public IdP's. Verification stays on; the
//! system's roots are replaced only where a scope says so (CaTrust). The file is read on each https request; one
//! that cannot be read or holds no certificate fails the request (no fallback to the system roots alone). A
//! consumer's transport carries its own TLS and ignores it; a build without TLS refuses https whatever is set.
//! The process's bundle where no scope sets one; empty (the default) is the system roots alone.
void SetDefaultCaBundle(std::string path);
//! What a scope's bundle is trusted with (spec 024).
enum class CaTrust {
	BESIDE_SYSTEM, // the system's roots count too (spec 016)
	BUNDLE_ONLY    // the bundle alone: a certificate a public CA issued is refused
};
//! The calling thread's bundle while this lives, the module's own requests inside the call included. Scopes
//! nest, the previous one is restored; a local variable only, ended in order. An empty path is the system
//! roots alone, whatever the default - and, with BUNDLE_ONLY, no anchor at all: every https request fails.
class CaBundleScope {
public:
	explicit CaBundleScope(std::string path, CaTrust trust = CaTrust::BESIDE_SYSTEM);
	~CaBundleScope();
	CaBundleScope(const CaBundleScope &) = delete;
	CaBundleScope &operator=(const CaBundleScope &) = delete;

private:
	std::shared_ptr<const std::string> previous;
	CaTrust previous_trust;
};

//! The issuer's endpoints, discovered or assembled by the caller.
struct Endpoints {
	std::string issuer;
	std::string token_endpoint;
	std::string device_authorization_endpoint; // may be empty: not every issuer offers RFC 8628
	std::string authorization_endpoint;        // may be empty: a machine-only issuer has no browser flow
	std::string revocation_endpoint;           // may be empty: RFC 7009 not offered (spec 011)
	bool pkce_s256 = false; // `code_challenge_methods_supported` lists S256: the device flow sends PKCE (spec 017)
	std::string error;      // non-empty when discovery failed

	bool Ok() const {
		return error.empty() && !token_endpoint.empty();
	}
};

//! GET `<issuer>/.well-known/openid-configuration` (RFC 8414). The advertised
//! issuer must equal the asked-for one — a mismatch is refused, not adopted.
Endpoints Discover(const std::string &issuer_url, int timeout_seconds = 10);

//! What a token endpoint answered. `error` carries the human-readable failure;
//! `error_code` the protocol's machine code (authorization_pending, slow_down,
//! invalid_grant, ...), empty on success.
struct TokenSet {
	std::string access_token;
	std::string refresh_token;     // empty when the grant returns none
	int64_t expires_at = 0;        // epoch seconds; 0 = the response carried no expiry
	std::string issued_token_type; // RFC 8693's answer field; empty when the response carried none
	std::string token_type;        // "Bearer", or RFC 8693's "N_A" for a token that is not an access token
	std::string error;
	std::string error_code;

	bool Ok() const {
		return error.empty() && !access_token.empty();
	}
};

//! How a confidential client proves itself at a token endpoint (spec 012). The first given of:
//! - `private_key_pem` (private_key_jwt, RFC 7523 §2.2): an assertion signed here for each request, its `aud`
//!   the token endpoint it goes to (or `assertion_audience`: Auth0 wants its issuer URL); `key_id` sets the
//!   header's kid, `certificate_pem` adds x5t / x5t#S256;
//! - `assertion` (a federated client assertion): a JWT the platform issued - a Kubernetes service-account
//!   token, GitHub Actions' OIDC token, a SPIFFE JWT-SVID - presented as is, as `assertion_type` (the full URN;
//!   empty: RFC 7523's jwt-bearer; Keycloak's SPIFFE authentication wants
//!   urn:ietf:params:oauth:client-assertion-type:jwt-spiffe, spec 019). An assertion signed here is always
//!   jwt-bearer;
//! - `client_secret` (client_secret_post).
//! Signing needs a TLS build (OpenSSL). Nothing of a key, a certificate, an assertion or a secret reaches an
//! error: what the caller presented is cut out of the IdP's answer before it is read.
struct ClientAuth {
	std::string client_id;
	std::string client_secret;
	std::string private_key_pem;
	std::string key_id;
	std::string certificate_pem;
	std::string assertion_audience;
	std::string assertion;
	std::string assertion_type;
};

//! RFC 7523: a client assertion - iss = sub = client_id, aud = `audience` (the token endpoint), jti random,
//! iat now, exp now + 300 s (no nbf: an IdP whose clock runs behind must not see it as not yet valid) - signed
//! RS256 (an RSA key of 2048 bits or more) or ES256 (a P-256 key, nothing else). An encrypted key is refused.
struct SignedAssertion {
	std::string jwt;
	std::string error;
};
SignedAssertion SignClientAssertion(const std::string &client_id, const std::string &audience,
                                    const std::string &private_key_pem, const std::string &key_id = "",
                                    const std::string &certificate_pem = "");

//! grant_type=client_credentials — the machine identity flow.
TokenSet ClientCredentials(const Endpoints &ep, const std::string &client_id, const std::string &client_secret,
                           const std::string &scope = "");
//! ... with any ClientAuth, and extra parameters (`audience` for Auth0-style IdPs, spec 012).
TokenSet ClientCredentials(const Endpoints &ep, const ClientAuth &auth, const std::string &scope = "",
                           const std::map<std::string, std::string> &extra = {});

//! Azure managed identity (spec 012): a token for `resource` from the platform itself. App Service, Functions
//! and Container Apps: IDENTITY_ENDPOINT + IDENTITY_HEADER (a loopback or link-local literal address only);
//! elsewhere IMDS. Service Fabric (a remote https endpoint) and Azure Arc (a challenge flow) are not supported:
//! refused, or answered by IMDS's absence. No retry: a VM still booting answers the caller's next attempt.
struct ManagedIdentity {
	std::string resource;                        // the app ID URI (or client id) the token is for
	std::string client_id;                       // a user-assigned identity; empty: the system-assigned one
	std::string imds = "http://169.254.169.254"; // loopback or link-local only (tests point it at a fake)
};
TokenSet ManagedIdentityToken(const ManagedIdentity &identity, int timeout_seconds = 5);

//! GitHub Actions' OIDC token for `audience` (spec 012): ACTIONS_ID_TOKEN_REQUEST_URL (https, or loopback) and
//! ACTIONS_ID_TOKEN_REQUEST_TOKEN from the job's environment. The token comes back as access_token, its expiry
//! read from the JWT's own `exp`.
TokenSet GithubActionsToken(const std::string &audience, int timeout_seconds = 10);

//! grant_type=password — the resource-owner flow; only where the IdP and the
//! admin allow it (design/016: an admin-enabled row of the menu, never forced).
TokenSet PasswordGrant(const Endpoints &ep, const std::string &client_id, const std::string &client_secret,
                       const std::string &username, const std::string &password, const std::string &scope = "");

//! RFC 8693 token exchange (spec 004): the client (client_secret_post; empty secret for a public one)
//! presents `subject_token` - an access token it received - and asks the IdP for an access token for
//! `audience` (and/or `resource`, `scope`; at least one). An answer that is not an access token is refused,
//! a refresh token in the answer is dropped, and the subject token never appears in an error.
//! `with_refresh` (spec 006) asks for a refresh token too (requested_token_type refresh_token - Keycloak's
//! standard exchange issues one only so): the answer may then be typed as a refresh token, must still carry
//! an access token, and keeps its refresh token for RefreshGrant. The IdP may refuse the type
//! ("requested_token_type unsupported"): the caller decides whether to ask again without it. A
//! refresh-typed answer is accepted only in Keycloak's shape - an access token and a distinct refresh token
//! beside it; RFC 8693's strict shape (the refresh token itself in access_token, token_type N_A) is refused,
//! so a refresh token is never taken for an access token. The flag may still succeed with no refresh token
//! (an IdP that ignores it): an empty refresh_token means no renewal.
TokenSet TokenExchange(const Endpoints &ep, const std::string &client_id, const std::string &client_secret,
                       const std::string &subject_token, const std::string &audience, const std::string &scope = "",
                       const std::string &resource = "", bool with_refresh = false);
//! ... as a client that proves itself with any ClientAuth (spec 012).
TokenSet TokenExchange(const Endpoints &ep, const ClientAuth &auth, const std::string &subject_token,
                       const std::string &audience, const std::string &scope = "", const std::string &resource = "",
                       bool with_refresh = false);

//! Entra's On-Behalf-Of (RFC 7523 jwt-bearer, requested_token_use=on_behalf_of): `assertion` is the
//! access token the client received, `scope` names the downstream API (api://.../.default). Both required;
//! the answer is treated as TokenExchange's. `with_refresh` keeps a refresh token Entra returns (it does when
//! `scope` includes offline_access); without offline_access there is none - an empty refresh_token.
TokenSet OnBehalfOf(const Endpoints &ep, const std::string &client_id, const std::string &client_secret,
                    const std::string &assertion, const std::string &scope, bool with_refresh = false);
//! ... as a client that proves itself with any ClientAuth (spec 012: Entra OBO with a certificate).
TokenSet OnBehalfOf(const Endpoints &ep, const ClientAuth &auth, const std::string &assertion, const std::string &scope,
                    bool with_refresh = false);

//! grant_type=refresh_token — silent renewal off a previous TokenSet. `scope`, when given, is sent (RFC 6749
//! §6): one refresh token then serves another resource the IdP lets it reach (spec 011, single sign-on).
TokenSet RefreshGrant(const Endpoints &ep, const std::string &client_id, const std::string &client_secret,
                      const std::string &refresh_token, const std::string &scope = "");

//! RFC 7009: ask the issuer to revoke a token (a refresh token by default). ok when the issuer answered 200 -
//! which it does for a token it no longer knows, too. The token never reaches the error.
struct RevokeResult {
	bool ok = false;
	std::string error;
	std::string error_code;
};
RevokeResult Revoke(const Endpoints &ep, const std::string &client_id, const std::string &client_secret,
                    const std::string &token, const std::string &token_type_hint = "refresh_token");

//! The device flow's first half (RFC 8628 §3.1-3.2): what to show the user.
struct DeviceAuthorization {
	std::string device_code;
	std::string user_code;
	std::string verification_uri;
	std::string verification_uri_complete; // may be empty
	std::string code_verifier;             // PKCE (spec 017): when the request sent a challenge - DevicePoll's to send
	int64_t interval = 5;                  // seconds between polls
	int64_t expires_in = 600;
	std::string error;

	bool Ok() const {
		return error.empty() && !device_code.empty();
	}
};

DeviceAuthorization DeviceBegin(const Endpoints &ep, const std::string &client_id, const std::string &scope = "",
                                const std::map<std::string, std::string> &extra = {});

//! The parsers behind the exchanges above, over a response already received:
//! pure functions of the bytes an IdP answered, which is what the fuzz target
//! (oidc/fuzz/fuzz_oidc_parse.cpp) feeds them. Every value out is
//! bounded or refused; nothing is inferred from a malformed document.
//! `issuer` is the asked-for issuer, already stripped of trailing slashes.
TokenSet ParseTokenResponse(const HttpResult &response);
Endpoints ParseDiscoveryDocument(const std::string &issuer, const HttpResult &response);
DeviceAuthorization ParseDeviceAuthorization(const HttpResult &response);

//! The device flow's second half: poll until granted, denied, the deadline, or
//! the caller's own cancellation. Honours authorization_pending (wait
//! `interval`) and slow_down (+5s, §3.5); sleeps in one-second slices so a
//! cancellation (a query interrupt) is honoured promptly. `interval` of 0
//! polls without sleeping (tests); the poll never outlives
//! `deadline_epoch_seconds`.
//! `code_verifier`: the DeviceAuthorization's (spec 017), sent when not empty - an issuer that took the challenge
//! checks it, whether its client enforces PKCE or not (Keycloak). No default, on purpose: a caller that does not
//! pass it would fail at every such issuer's poll, so it does not compile.
TokenSet DevicePoll(const Endpoints &ep, const std::string &client_id, const std::string &device_code,
                    const std::string &code_verifier, int64_t interval_seconds, int64_t deadline_epoch_seconds,
                    const std::function<bool()> &cancelled = nullptr);

//! PKCE (RFC 7636 §4.2): BASE64URL(SHA256(verifier)), no padding - `S256`, never `plain`.
std::string PkceChallenge(const std::string &verifier);

//! `bytes` bytes of OS randomness (std::random_device), base64url without padding: a PKCE verifier
//! (32 bytes -> 43 chars) or a `state`.
std::string RandomUrlSafe(size_t bytes = 32);

//! The browser flow's first half: the URL to send the person to, and what must be remembered to
//! finish it. `redirect_uri` is the loopback receiver's.
struct AuthorizationRequest {
	std::string url;
	std::string state;
	std::string verifier;
	std::string redirect_uri;
	std::string error;

	bool Ok() const {
		return error.empty() && !url.empty();
	}
};

AuthorizationRequest BuildAuthorizationRequest(const Endpoints &ep, const std::string &client_id,
                                               const std::string &redirect_uri, const std::string &scope = "",
                                               const std::map<std::string, std::string> &extra = {});

//! grant_type=authorization_code with the PKCE verifier - a public client, no secret.
TokenSet ExchangeAuthorizationCode(const Endpoints &ep, const std::string &client_id, const std::string &code,
                                   const std::string &verifier, const std::string &redirect_uri);

//! The redirect receiver of a native client (RFC 8252 §7.3): an http server on 127.0.0.1, on a
//! port the OS picks and no other socket may share, that waits for the one `GET /callback` carrying
//! the expected `state`. Until `Expect` names that state every callback is refused; afterwards a
//! callback with another state is answered 400 and ignored - the wait goes on. Nothing from a
//! request is reflected into the page the browser gets. One login per receiver.
class LoopbackRedirect {
public:
	LoopbackRedirect();
	~LoopbackRedirect();
	LoopbackRedirect(const LoopbackRedirect &) = delete;
	LoopbackRedirect &operator=(const LoopbackRedirect &) = delete;

	//! Binds and starts serving; false (with `error`) when no port could be bound or it was started
	//! before.
	bool Start(std::string &error);
	//! http://127.0.0.1:<port>/callback - valid after Start.
	std::string RedirectUri() const;
	//! The state this login sent. Call it BEFORE the browser is sent anywhere: a callback that lands
	//! before it is refused, and a browser does not retry (the review's finding).
	void Expect(const std::string &state);

	struct Result {
		std::string code;
		std::string error;      // human-readable
		std::string error_code; // the IdP's `error`, or expired_token / cancelled / invalid_request

		bool Ok() const {
			return error.empty() && !code.empty();
		}
	};
	//! Until the expected callback, the deadline or the cancellation (checked every 200 ms, outside the
	//! lock the callback takes). The server is stopped on return; a second Wait reports the first's end.
	Result Wait(int64_t deadline_epoch_seconds, const std::function<bool()> &cancelled = nullptr);

private:
	struct Impl;
	std::unique_ptr<Impl> impl;
};

//! The whole browser flow: receiver, request, `present(url)` (the consumer prints it and opens a
//! browser - the module spawns nothing), wait, exchange. Failures come back like every flow's:
//! the IdP's error code (access_denied, ...), expired_token at the deadline, cancelled.
TokenSet AuthorizationCodeLogin(const Endpoints &ep, const std::string &client_id, const std::string &scope,
                                const std::function<void(const std::string &url)> &present,
                                int64_t deadline_epoch_seconds, const std::function<bool()> &cancelled = nullptr,
                                const std::map<std::string, std::string> &extra = {});

//! The cache: keyed by an owner pointer (a DatabaseInstance, a provider, ...)
//! plus a caller-chosen key; a token is served only while it has more than
//! `margin_seconds` of life left, so a consumer never receives one about to
//! die mid-use. mssql-extension's TokenCache, generalised.
class TokenCache {
public:
	static TokenCache &Instance();

	//! The cached set, or an empty one when absent / inside the margin (a stale
	//! entry is erased on read).
	TokenSet Get(const void *owner, const std::string &key, int64_t margin_seconds = 300);
	void Set(const void *owner, const std::string &key, TokenSet set);
	void Invalidate(const void *owner, const std::string &key);
	void Clear();

private:
	std::mutex mutex;
	std::map<std::pair<const void *, std::string>, TokenSet> cache;
};

} // namespace oidc
} // namespace DUCKDB_EXT_COMMON_OIDC_NAMESPACE
} // namespace duckdb
