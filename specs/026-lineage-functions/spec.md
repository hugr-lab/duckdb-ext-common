# Spec 026: the functions a lineage edge goes through (ACLA 6)

- **Status**: implemented
- **Date**: 2026-12-29
- **Author**: hugr lab (the duckdb-acl session; asked for by the owner 2026-12-28)
- **Consumer side**: duckdb-acl spec 262 (the producer), acl-otel (renders it)

## Summary

`AuditLineageEdge::functions`: which functions made the target's value out of the source's, and which extension each
comes from.

## Problem

An edge says `DIRECT/AGGREGATION`. Whether that was `sum`, `median` or a cluster centre from an extension is not in the
event, and a reader of the graph cannot tell.

## Design

`contracts/acl_audit.hpp`:

- `AuditLineageFunction { string name; string extension; }`. `extension` is empty for duckdb's own.
- `vector<AuditLineageFunction> AuditLineageEdge::functions`, the innermost first, each named once. It is a set in the
  order met, not a call tree: `sum(x) / count(x)` is one edge through `sum`, `count` and `/`, and an edge's
  size stays bounded by the functions of the statement.
- `AuditHooks::CONTRACT_VERSION` = 6 (R4). No other contract changes.

A transport writes it to OpenLineage's `transformations[].description` ("a string representation of the transformation
applied").

## Enforcement

- A name of the catalog's, never an argument, a constant or the expression's text.
- A producer leaves it empty where the function would tell what its policy hides: a mask, a row filter.

## Coupling

duckdb-acl, acl-otel and tresor re-pin to this tag together, and hugr-node takes the three at once (it compares the
headers byte for byte). tresor uses none of this.

## Alternatives

- **A ready text** (`round(sum(x))`): constants and policy texts would have to be cut out of it, and a consumer would
  parse it back to know the extension.
- **Without the extension's name**: `emeans_agg` alone does not say where to look for its meaning.
