#!/usr/bin/env bash
# The Wave 0 kill tests: Blood's native layer against the Rust brain's own code.
#
#   native/wasmhost/kill-tests.sh [1|2|3|4 ...]     (default: all four)
#
# Needs blood 0.0.26, cargo, clang, OpenSSL 3, libsqlite3, sqlite3, openssl, curl,
# python3 and wasm-tools, and the MoonBit plugins (plugins/build.sh). Works in a
# temporary directory; exits non-zero at the first failure.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(cd "$here/../.." && pwd)"
work="$(mktemp -d "${TMPDIR:-/tmp}/velvet-kill-XXXXXX")"
disk="" # for the benchmark: /tmp is often a tmpfs, where fsync is free
server=""
cleanup() {
  [[ -z "$server" ]] || kill -9 "$server" 2>/dev/null || true
  rm -rf "$work" ${disk:+"$disk"}
}
trap cleanup EXIT

say() { printf '\n== %s\n' "$*"; }
ok() { printf '   ok  %s\n' "$*"; }
die() { printf '   FAIL %s\n' "$*" >&2; exit 1; }
same() { [[ "$1" == "$2" ]] || die "$3: '$1' is not '$2'"; ok "$3"; }
field() { python3 -Ic 'import json,sys; print(json.loads(sys.argv[1])[sys.argv[2]])' "$1" "$2"; }

stop() {
  kill -9 "$server"
  wait "$server" 2>/dev/null || true
  server=""
  : > "$work/port"
}

say "Build"
"$here/stage.sh"
cargo build --release --locked --manifest-path "$here/Cargo.toml" -p parity
parity="$here/target/release/parity"

# A package path must be a real directory inside its workspace, and blood/workspace.blood is not
# this script's to edit, so the packages are checked in a staged workspace of their own.
ws="$work/ws"
mkdir -p "$ws"
cp -r "$root/blood/velvet_native" "$root/blood/velvet_store" "$ws/"
cat > "$ws/workspace.blood" <<'WS'
Workspace {
    toolchain: "0.0.26"
    members: ["velvet_native/*", "velvet_store"]
}
WS
cd "$ws"
blood check
blood test
for kt in kt1 kt2 kt3 kt4 tls; do
  blood build "velvet.native.killtests.$kt.main" -o "$work/$kt"
done

nonce="$(printf '5a%.0s' {1..32})"

kill_test_1() {
  say "Kill test 1: brain identity, Rust <-> Blood"
  local rust blood theirs fp pub sig
  mkdir "$work/from-rust"
  rust="$(field "$("$parity" identity "$work/from-rust")" fingerprint)"
  read -r fp pub sig < <("$work/kt1" prove "$work/from-rust" "$nonce" 1)
  same "$fp" "$rust" "Rust's brain-identity.pk8 has the same fingerprint in Blood ($fp)"
  "$parity" identity-verify "$pub" "$nonce" 1 "$sig" >/dev/null
  ok "ring verifies Blood's DER signature"
  if "$parity" identity-verify "$pub" "$nonce" 0 "$sig" >/dev/null 2>&1; then die "ring took a proof for another auth mode"; fi
  ok "ring refuses it for the other auth mode"
  # The openssl CLI, knowing neither implementation.
  printf 'velvet-brain-identity-v1\0' > "$work/msg"
  printf "$(printf '\\x5a%.0s' {1..32})\\x01" >> "$work/msg"
  python3 -Ic 'import sys; sys.stdout.buffer.write(bytes.fromhex(sys.argv[1]))' "$sig" > "$work/sig"
  openssl pkey -inform DER -in "$work/from-rust/brain-identity.pk8" -pubout -out "$work/pub.pem"
  openssl dgst -sha256 -verify "$work/pub.pem" -signature "$work/sig" "$work/msg" >/dev/null
  ok "so does the openssl command"

  read -r fp pub sig < <("$work/kt1" prove "$work/from-blood" "$nonce" 0)
  blood="$(field "$("$parity" identity "$work/from-blood")" fingerprint)"
  same "$blood" "$fp" "Blood's brain-identity.pk8 loads in Rust with the same fingerprint"
  same "$(stat -c %a "$work/from-blood/brain-identity.pk8")" 600 "and is private"
  theirs="$("$parity" identity-sign "$work/from-blood" "$nonce" 1)"
  "$work/kt1" verify "$(field "$theirs" public_key)" "$nonce" 1 "$(field "$theirs" signature)"
  ok "Blood verifies Rust's signature"
  tls
}

# `tls_case PORT HOST CA STATUS WHAT`: the TLS client's exit status and output.
tls_case() {
  local got=0 text
  text="$("$work/tls" "127.0.0.1:$1" "$2" "$3" 2>&1)" || got=$?
  same "$got" "$4" "TLS: $5${text:+ ($text)}"
}

tls_server() {
  openssl s_server -quiet -www -accept "127.0.0.1:$port" -cert "$work/leaf.pem" -key "$work/leaf.key" "$@" >/dev/null 2>&1 &
  server=$!
  for _ in {1..200}; do (: < "/dev/tcp/127.0.0.1/$port") 2>/dev/null && return; sleep 0.01; done
  die "openssl s_server did not start"
}

tls() {
  local port=$((20000 + RANDOM % 20000)) v
  for v in ca leaf other; do openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$work/$v.key" 2>/dev/null; done
  openssl req -x509 -new -key "$work/ca.key" -subj /CN=velvet-test-ca -days 2 -out "$work/ca.pem"
  openssl req -x509 -new -key "$work/other.key" -subj /CN=other-ca -days 2 -out "$work/other.pem"
  openssl req -new -key "$work/leaf.key" -subj /CN=leaf |
    openssl x509 -req -CA "$work/ca.pem" -CAkey "$work/ca.key" -days 2 -out "$work/leaf.pem" \
      -extfile <(echo 'subjectAltName=DNS:tv.velvet.test,IP:127.0.0.1') 2>/dev/null
  for v in 2 3; do
    tls_server "-tls1_$v"
    tls_case "$port" tv.velvet.test "$work/ca.pem" 0 "1.$v handshake, request, answer, close_notify"
    stop
  done
  tls_server
  tls_case "$port" 127.0.0.1 "$work/ca.pem" 0 "an IP literal matches the certificate's address"
  tls_case "$port" evil.velvet.test "$work/ca.pem" 2 "another host name is refused"
  tls_case "$port" 127.0.0.2 "$work/ca.pem" 2 "another address is refused"
  tls_case "$port" tv.velvet.test - 2 "an unknown CA is refused"
  tls_case "$port" tv.velvet.test "$work/other.pem" 2 "and so is the wrong one"
  stop
  python3 -I "$here/truncate.py" "$work/leaf.pem" "$work/leaf.key" > "$work/port" &
  server=$!
  while [[ ! -s "$work/port" ]]; do sleep 0.01; done
  tls_case "$(cat "$work/port")" tv.velvet.test "$work/ca.pem" 3 "an answer cut off without close_notify is an error, not an end"
  stop
}

sound() {
  same "$(sqlite3 "$1" 'PRAGMA integrity_check')" ok "$2: integrity_check"
  same "$(sqlite3 "$1" 'PRAGMA foreign_key_check')" "" "$2: foreign_key_check"
}

# A connection, statement or transaction that a function forgets must not compile.
leaks_refused() {
  local leak report
  for leak in 'let s = db.prepare("SELECT 1")?' 'let tx = db.begin()?' \
    'let tx = db.begin()?
    db.exec("DELETE FROM t")?
    tx.commit(mut db)?' 'let other = velvet.native.sqlite.Db.open(":memory:", .{})?'; do
    printf 'namespace velvet.native.killtests.leak\nfn leak(mut db: velvet.native.sqlite.Db) needs { velvet.native.sqlite.Sys } fails { velvet.native.sqlite.SqlError } {\n    %s\n}\n' \
      "$leak" > "$ws/velvet_native/killtests/leak.blood"
    if report="$(blood check 2>&1)"; then die "this compiled: $leak"; fi
    grep -q linear_not_consumed <<<"$report" || die "refused for another reason: $report"
    ok "does not compile: ${leak//$'\n' /;}"
  done
  rm "$ws/velvet_native/killtests/leak.blood"
}

kill_test_2() {
  say "Kill test 2: one database, Turso <-> libsqlite3"
  local db="$work/velvet.db" fresh="$work/blood.db" stamp
  "$parity" schema | cmp - "$root/blood/velvet_store/schema.blood"
  ok "schema.blood is what the Rust store creates today"
  "$parity" turso-create "$db" >/dev/null
  "$work/kt2" interop "$db"
  ok "Blood read Rust's progress, device, kv and radar rows, and wrote its own"
  sound "$db" "after Blood"
  "$parity" turso-verify "$db" >/dev/null
  ok "Rust read Blood's rows through VelvetDb and wrote again"
  sound "$db" "after Rust"

  "$work/kt2" create "$fresh"
  stamp="$(sqlite3 "$fresh" 'PRAGMA user_version')"
  "$parity" turso-open "$fresh" >/dev/null
  same "$(sqlite3 "$fresh" 'PRAGMA user_version')" "$stamp" "Rust accepts a database Blood created without migrating it"
  same "$((stamp >> 16))" "$((0x560B))" "its epoch is 0x560B"
  sound "$fresh" "Blood's own"

  leaks_refused
  disk="$(mktemp -d "$here/target/bench-XXXXXX")"
  echo "   bench on $(df --output=fstype "$disk" | tail -n1), 10000 rows; a commit is durable (synchronous = FULL)"
  "$work/kt2" bench "$disk/blood.db" 10000
  "$parity" turso-bench "$disk/turso.db" 10000
}

kill_test_3() {
  say "Kill test 3: Wasmtime in a Blood process"
  local plugins="$root/plugins" how plain wasm code_plain code_wasm
  for f in "$plugins/dist/tmdb.component.wasm" "$plugins/dist-test/spin.component.wasm"; do
    [[ -f "$f" ]] || die "$f is missing: run plugins/build.sh"
  done
  wasm-tools parse "$here/fixtures/misbehave.wat" -o "$work/misbehave.wasm"
  for how in cold warm; do
    "$work/kt3" plugins $how "$work/cwasm" "$work/misbehave.wasm" \
      "$plugins/dist/tmdb.component.wasm" "$plugins/dist-test/spin.component.wasm"
  done
  ok "guest faults stay in the guest, and a real MoonBit plugin runs from the authenticated cache"

  # Blood's own traps must look the same with Wasmtime's signal handlers installed.
  for how in index stack; do
    code_plain=0 code_wasm=0
    plain="$("$work/kt3" trap plain "$how" 2>&1)" || code_plain=$?
    wasm="$("$work/kt3" trap wasm "$how" "$work/misbehave.wasm" 2>&1)" || code_wasm=$?
    # Load addresses differ from run to run.
    plain="$(sed -E 's/0x[0-9a-f]+/ADDR/g' <<<"$plain")"
    wasm="$(sed -E 's/0x[0-9a-f]+/ADDR/g' <<<"$wasm")"
    [[ "$code_plain" != 0 ]] || die "Blood's $how trap did not fail"
    same "$code_wasm" "$code_plain" "Blood's own $how trap still exits $code_plain"
    [[ "$wasm" == "$plain" ]] || die "another report: $wasm"
    ok "with the same report:"
    sed -n '2s/^/       /p' <<<"$plain"
  done
}

serve() {
  "$work/kt4" "$1" "$work/film.mkv" > "$work/port" 2> "$work/kt4.err" &
  server=$!
  for _ in {1..200}; do
    [[ -s "$work/port" ]] && return
    kill -0 "$server" 2>/dev/null || die "kt4 did not start: $(cat "$work/kt4.err")"
    sleep 0.01
  done
  die "kt4 did not start"
}

kill_test_4() {
  say "Kill test 4: sized 206 responses, client aborts, restarts"
  head -c 200000003 /dev/urandom > "$work/film.mkv"
  serve 0
  local port url range first last want
  port="$(cat "$work/port")"
  url="http://127.0.0.1:$port/film"
  for range in 0-0 0-1023 1-200000002 123456789-150000000 199999999- -17; do
    curl -sS -D "$work/head" -o "$work/body" -H "Range: bytes=$range" "$url"
    grep -q '^HTTP/1.1 206 ' "$work/head" || die "bytes=$range is not a 206"
    if grep -qi '^transfer-encoding' "$work/head"; then die "bytes=$range is chunked"; fi
    read -r first last < <(sed -nE 's/^Content-Range: bytes ([0-9]+)-([0-9]+)\/200000003\r$/\1 \2/p' "$work/head")
    want=$((last - first + 1))
    grep -q "^Content-Length: $want"$'\r$' "$work/head" || die "bytes=$range has the wrong length"
    same "$(stat -c %s "$work/body")" "$want" "bytes=$range: 206, Content-Range $first-$last, $want bytes"
    cmp "$work/body" <(tail -c +"$((first + 1))" "$work/film.mkv" | head -c "$want" || true)
  done
  same "$(curl -sS -o /dev/null -w '%{http_code}' -H 'Range: bytes=200000003-' "$url")" 416 "a range past the end is a 416"

  python3 -I "$here/abort.py" "$port" 200
  kill -0 "$server" || die "the server died: $(cat "$work/kt4.err")"
  curl -sS -o "$work/body" "$url"
  cmp "$work/body" "$work/film.mkv"
  ok "200 clients aborted mid-stream (half with RST); the next one got the whole file"

  local i
  for i in {1..20}; do
    python3 -I "$here/abort.py" "$port" hold "$work/held" &
    local holder=$!
    while [[ ! -e "$work/held" ]]; do sleep 0.005; done
    stop
    serve "$port"
    same "$(cat "$work/port")" "$port" "restart $i" >/dev/null
    rm "$work/held"
    wait "$holder"
  done
  same "$(curl -sS -o /dev/null -w '%{http_code}' -H 'Range: bytes=0-9' "$url")" 206 "20 kills with a stream open: each restart had port $port back at once"
  [[ ! -s "$work/kt4.err" ]] || die "kt4 wrote to stderr: $(cat "$work/kt4.err")"
  stop
}

for n in ${*:-1 2 3 4}; do "kill_test_$n"; done
say "Passed; binaries (bytes)"
stat -c '   %s  %n' "$work"/kt[1-4] "$here/target/release/libvelvet_wasmhost.a"
