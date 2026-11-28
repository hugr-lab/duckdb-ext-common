#!/usr/bin/env bash
# The contracts' own tests (spec 020): header-only, against a duckdb source tree's headers.
#
#   scripts/test_contracts.sh <duckdb source dir> [build dir]
set -euo pipefail
duckdb="${1:?usage: test_contracts.sh <duckdb source dir> [build dir]}"
out="${2:-build/contracts-test}"
mkdir -p "$out"
for t in contracts/test/test_*.cpp; do
	name="$(basename "$t" .cpp)"
	${CXX:-c++} ${CXXFLAGS:-} -std=c++17 ${OPT:--O1} -pthread -I contracts -I hooks -I "$duckdb/src/include" \
		-I "$duckdb/third_party/fmt/include" "$t" -o "$out/$name"
	echo "$name:"
	"$out/$name"
done
