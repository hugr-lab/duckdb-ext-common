# oidc/ — the OIDC client core

duckdb-free token acquisition shared by duckdb-acl, tresor and (later) mssql-extension (charter
R10): endpoint discovery (RFC 8414, with the issuer-match check), the client-credentials, password,
refresh-token and device (RFC 8628) flows, the browser flow (authorization code + PKCE with a
loopback redirect, RFC 7636 / RFC 8252 - spec 003; opening the browser is the consumer's `present`
callback), token exchange (RFC 8693) and Entra's On-Behalf-Of for a server acting for a user
(spec 004; with a refresh token when asked, spec 006), the parsers behind them, and a token cache with a refresh
margin. Uses only the httplib and yyjson duckdb bundles, taken from the consumer's own duckdb tree;
TLS comes from the consumer's build. From duckdb-acl spec 060, moved here by spec 002.

## Consuming it

```cmake
include(duckdb-ext-common/oidc/oidc.cmake)
include_directories(${DUCKDB_EXT_COMMON_OIDC_INCLUDE} duckdb/third_party/httplib duckdb/third_party/yyjson/include)
list(APPEND EXTENSION_SOURCES ${DUCKDB_EXT_COMMON_OIDC_SOURCES})
target_compile_definitions(<target> PRIVATE DUCKDB_EXT_COMMON_OIDC_NAMESPACE=<ns>)   # your extension's namespace
target_compile_definitions(<target> PRIVATE DUCKDB_EXT_COMMON_OIDC_TLS=1)            # where you link OpenSSL
```

The namespace is yours (charter R13): the header refuses to compile without
`DUCKDB_EXT_COMMON_OIDC_NAMESPACE`, and the names become `duckdb::<ns>::oidc::...` - duckdb-acl
says `acl`, tresor `tresor`. Every TU that includes `oidc_core.hpp` needs the definition, the
standalone tests of your own included.

## A transport of your own (spec 013)

Every request goes through `HttpSend`, and through a consumer's transport when one is set: a
`TransportScope` for the calling thread (the module's own requests inside the call included), or
`SetDefaultTransport` for the process. A wasm consumer routes them through DuckDB's `HTTPUtil` (the
browser's `fetch`), where sockets do not exist.

## Without the built-in client: wasm (spec 018)

Under `__EMSCRIPTEN__` (or with `DUCKDB_EXT_COMMON_OIDC_NO_BUILTIN` defined) the core compiles no httplib and
starts no thread: no sockets, no OpenSSL, nothing a browser cannot resolve. Every request needs a transport
(without one it is refused), the loopback receiver does not start, and `DUCKDB_EXT_COMMON_OIDC_TLS` must not be
defined (a compile error) - a wasm consumer links no OpenSSL.

## A CA bundle beside the system's roots (spec 016)

The built-in client verifies https against the system's roots, and against a consumer's CA bundle as well
when one is set: a PEM file (one or more certificates) through a `CaBundleScope` for the calling thread or
`SetDefaultCaBundle` for the process - a private CA's next to a public IdP's. It never replaces the
system's roots; a bundle that cannot be read fails the request. tresor passes DuckDB's `ca_cert_file`. On
Windows a bundle turns off httplib's extra Schannel check (revocation, the Disallowed store) for every host;
OpenSSL's verification still decides.

A server whose certificate only one private CA may have issued - a Kubernetes API server a service account's token
goes to - is read under `CaBundleScope(path, CaTrust::BUNDLE_ONLY)` (spec 024): the bundle alone, a public CA's
certificate refused before the request is sent.

## Testing it

```sh
scripts/test_oidc.sh <duckdb source tree>       # the fake-IdP test, nothing of a built duckdb
OIDC_TLS=1 scripts/test_oidc.sh <duckdb tree>   # the TLS variant consumers ship (system OpenSSL; OPENSSL_ROOT=...)
OIDC_NO_BUILTIN=1 scripts/test_oidc.sh <duckdb tree>   # without the built-in client: no socket/thread/TLS symbol
CXX=clang++ scripts/fuzz_oidc.sh <duckdb tree>  # the parsers under libFuzzer (linux)
```

Layout: `include/oidc_core.hpp`, `src/oidc_core.cpp`, `oidc.cmake`, `test/` (the test and a shim of
duckdb's `RegexMatch` wrapper the bundled httplib reaches for), `fuzz/` (the target and its corpus).
