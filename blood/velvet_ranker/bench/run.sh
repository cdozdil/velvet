#!/usr/bin/env bash
# Run from an unintegrated checkout without adding host capabilities to the library.
set -euo pipefail
cd "$(dirname "$0")/.."
work=$(mktemp -d bench/.ranker-bench.XXXXXXXX)
trap 'rm -rf -- "$work"' EXIT
mkdir -p "$work/velvet_ranker/bench" "$work/velvet_proto"
cp ../velvet_proto/*.blood "$work/velvet_proto/"
cp ./*.blood "$work/velvet_ranker/"
cp bench/*.blood "$work/velvet_ranker/bench/"
cat > "$work/workspace.blood" <<'WORKSPACE'
Workspace {
    toolchain: "0.0.26"
    members: ["velvet_proto", "velvet_ranker", "velvet_ranker/bench"]
}
WORKSPACE
(
    cd "$work"
    blood build velvet.ranker.bench.main --opt 3 --lto thin -o ranker_bench
    ./ranker_bench "$@"
)
