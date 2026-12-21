# Spec 024: a CA bundle alone, without the system's roots

- **Status**: implemented
- **Date**: 2026-12-21
- **Author**: hugr lab (the duckdb-acl session)
- **Consumer side**: duckdb-acl specs/225-cluster-issuer

## Summary

`CaBundleScope` takes what its bundle is trusted with: `CaTrust::BESIDE_SYSTEM` (the default, spec 016) or
`CaTrust::BUNDLE_ONLY`, where the system's roots do not count.

## Problem

duckdb-acl reads a Kubernetes cluster's own issuer with the node's service account token in the `Authorization`
header. The only server that may receive it is one the cluster's CA vouches for. Spec 016's bundle is added beside the
system's roots, so any host with a public certificate would verify too and be sent the token.

## Design

```cpp
enum class CaTrust { BESIDE_SYSTEM, BUNDLE_ONLY };
explicit CaBundleScope(std::string path, CaTrust trust = CaTrust::BESIDE_SYSTEM);
```

- `BUNDLE_ONLY` turns httplib's system roots off for the request's client (`enable_system_ca(false)`), said outright
  rather than left to httplib's default. Everything else is spec 016's: the file read on each request, one that cannot
  be used fails the request, the hostname checked, nothing sent before the handshake verified.
- An empty path under `BUNDLE_ONLY` names no anchor: an https request fails. It never means the system's roots.
- The trust is the scope's, nested and restored with its path. The process's default bundle stays beside the system's
  roots: a process-wide "bundle alone" has no consumer.
- A consumer's transport (spec 013) carries its own TLS and ignores this too: a caller that needs the guarantee also
  sets an empty `TransportScope` (the built-in client).

## Compatibility

Source compatible: existing calls keep their meaning. No contract changes, no stamp. Ships in the tag after v0.20.0.

## Testing

`oidc/test/test_oidc_core.cpp`, TLS build: the bundle's CA verifies alone; another CA's server is refused with no
request received; an empty path fails; on Linux a server of the (stand-in) system root is refused under `BUNDLE_ONLY`
and accepted again when the scope ends; with `OIDC_TEST_NETWORK=1` a public host is refused.

## Alternatives considered

- Replacing the roots whenever a bundle is set: spec 016's consumers need both sets.
- Pinning in duckdb-acl with an HTTP client of its own: a second TLS client in the image, which spec 003 avoids.

## Follow-ups

- A tag and its `docs/compatibility.md` rows, after merge (the owner).
