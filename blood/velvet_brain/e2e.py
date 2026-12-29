"""Run with python3 e2e.py PATH_TO_STRIPPED_BINARY PATH_TO_PLUGINS_DIST."""
import hashlib
import http.client
import json
import os
from pathlib import Path
import random
import secrets
import signal
import socket
import sqlite3
import struct
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[2]
BINARY, PLUGINS = (Path(p).resolve() for p in sys.argv[1:])
MCP, ADMIN, LAN = (secrets.token_hex(32) for _ in range(3))
ENV = dict(PATH=os.environ["PATH"], VELVET_MCP_TOKEN=MCP, VELVET_ADMIN_TOKEN=ADMIN, VELVET_LAN_TOKEN=LAN)
AUTH = {"Authorization": f"Bearer {ADMIN}"}
RPC = {"Authorization": f"Bearer {MCP}"}
STAMP = "2026-01-01T12:00:00Z"
DEVICE = dict(device_id="tv", name="Den", model="TV1", max_width=1920, max_height=1080,
              supports_hevc=False, supports_av1=False, supports_dolby_vision=False,
              supports_hdr10=False, audio_output="stereo_pcm", max_bitrate_mbps=30)
MOVIE = dict(media_id="movie:1", kind="movie", title="Test")
REPORT = dict(MOVIE, position_secs=90, duration_secs=900, percent=10, watched=False, last_played=STAMP)


def seed(path):
    """Only inspect this disposable SQLite fixture while its brain is stopped."""
    with sqlite3.connect(path) as db:
        assert db.execute("PRAGMA user_version").fetchone()[0] >> 16 == 0x560B
        assert db.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
        for name in ("kid", "adult"):
            profile = dict(id=f"profile:{name}", name=name, avatar="", color="", audio_mode="original",
                           source_matching="balanced", is_kids=name == "kid")
            db.execute("INSERT INTO household_profiles VALUES (?,?,?)",
                       (profile["id"], name, json.dumps(dict(profile=profile, playback={}))))
        db.execute("INSERT INTO devices VALUES ('broken','{}',?)", (STAMP,))
        db.execute("INSERT INTO radar_requests(viewer_id,title_key,revision,request) VALUES ('household','movie:1','r',?)",
                   (json.dumps(dict(MOVIE, mode="copy")),))
        rail = dict(id="warm", title="Warm", section="movies", card_style="poster", items=[])
        db.execute("INSERT INTO catalog_rails VALUES ('warm','movies','Warm','poster',1,?,?)", (json.dumps(rail), STAMP))
        db.execute("INSERT INTO release_facts(info_hash,file_idx,container,vcodec,probed_at) VALUES (?,0,'mp4','av1',?)",
                   ("a" * 40, STAMP))
        db.execute("INSERT INTO release_outcome(info_hash,file_idx,device_model,decoder_fails,updated_at) VALUES (?,0,'TV1',2,?)",
                   ("b" * 40, STAMP))
    db.close()


def verify_signature(root, proof, fingerprint):
    point = bytes.fromhex(proof["public_key"])
    assert hashlib.sha256(point).hexdigest() == fingerprint
    # SEC1 uncompressed point wrapped in an ASN.1 prime256v1 SubjectPublicKeyInfo.
    (root / "pub.der").write_bytes(bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d030107034200") + point)
    (root / "sig").write_bytes(bytes.fromhex(proof["signature"]))
    subprocess.run(["openssl", "dgst", "-sha256", "-keyform", "DER", "-verify", "pub.der", "-signature", "sig"],
                   cwd=root, input=b"velvet-brain-identity-v1\0" + bytes(range(32)) + bytes([proof["require_auth"]]), check=True)


def exchange(port, path, data=None, headers=None, status=200, method=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=4)
    try:
        body = data if isinstance(data, bytes) or data is None else json.dumps(data).encode()
        conn.request(method or ("POST" if body is not None else "GET"), path, body,
                     {"Content-Type": "application/json", **(headers or {})})
        reply = conn.getresponse()
        raw = reply.read()
        assert reply.status == status, (path.split("/lan/")[0], reply.status, status)
        assert not reply.getheader("Transfer-Encoding")
        if method != "HEAD":
            assert int(reply.getheader("Content-Length")) == len(raw)
        if reply.getheader("Content-Type") == "application/json" and raw:
            return json.loads(raw)
        return raw, reply.headers
    finally:
        conn.close()


def malformed(port):
    rng = random.Random(77)
    first = b"POST /api/v1/progress HTTP/1.1\r\nHost: localhost\r\n"
    for header in [b"Content-Length: -1", b"Transfer-Encoding: chunked", b"X: \xff",
                   b"Content-Length: 0\r\nContent-Length: 2", b"X: bad\nfield"]:
        with socket.create_connection(("127.0.0.1", port), timeout=3) as s:
            s.sendall(first + header + b"\r\n\r\n")
            assert s.recv(128).startswith(b"HTTP/1.1 400")
    for _ in range(100):
        with socket.create_connection(("127.0.0.1", port), timeout=3) as s:
            s.sendall(rng.randbytes(rng.randrange(1, 100)) + b"\r\n\r\n")
            assert s.recv(128).startswith(b"HTTP/1.1 400")
    for body in [b"{", b"null", b"\xff", b"[" * 10000, b'{"nonce":"\xc3\xa9"}', b'{"nonce":"' + b"z" * 64 + b'"}']:
        exchange(port, "/api/v1/identity/challenge", body, status=400)
    exchange(port, "/api/v1/progress", b"", {"Content-Length": "1048577"}, 413)
    exchange(port, "/api/v1/home", {}, status=405)
    exchange(port, "/api/v1/nonexistent", status=404)
    exchange(port, "/api/v1/progress", dict(REPORT, percent=1e250), status=400)
    exchange(port, "/api/v1/progress", dict(REPORT, last_played="1677-09-21T00:12:43.145224193Z"), status=400)
    with socket.create_connection(("127.0.0.1", port), timeout=3) as slow:
        slow.sendall(b"GET /")
        assert exchange(port, "/health")["status"] == "ok"
    print("PASS malformed HTTP, JSON, oversized body, methods, slow client, health after errors")


def exercise(root, port, fingerprint):
    def api(path, *args, **kwargs):
        return exchange(port, "/api/v1/" + path, *args, **kwargs)

    assert api("pairing")["pair_code"] == ""
    assert len(api("pairing", headers=AUTH)["pair_code"]) == 6
    assert not api("pairing", headers={**AUTH, "Forwarded": "by=proxy"})["pair_code"]
    api("streams/resolve", {"device_id": "broken", "candidates": []}, status=500)
    assert api("devices/register", dict(DEVICE, device_id="broken", name="Repaired"))["ok"]
    proof = api("identity/challenge", {"nonce": bytes(range(32)).hex()})
    assert not proof["require_auth"]
    verify_signature(root, proof, fingerprint)
    assert api("devices/register", DEVICE)["ok"]
    assert api("devices/register", dict(DEVICE, name="Den 2"))["ok"]
    api("devices/register", {}, status=400)
    assert api("progress", REPORT)["upserted"] == 1
    assert api("progress/batch", [REPORT])["upserted"] == 0
    other = dict(REPORT, media_id="movie:2")
    api("progress/batch", [other, dict(REPORT, media_id=" ")], status=400)
    rails = api("home")["rails"]
    assert rails[1]["id"] == "warm" and len(rails[0]["items"]) == 1
    assert rails[0]["items"][0]["progress"]["position_secs"] == 90
    assert api("progress/batch", {"items": [other]})["upserted"] == 1
    assert api("saved", dict(MOVIE, saved=True))["saved"]
    assert api("saved")["items"][0]["id"] == "movie:1"
    assert api("radar")["items"][0]["media_id"] == "movie:1"
    assert not api("saved", dict(MOVIE, saved=False))["saved"]
    assert api("saved")["items"] == []
    assert [p["id"] for p in api("profiles")["profiles"]] == ["household", "profile:adult", "profile:kid"]
    adult = {"X-Velvet-Profile": "profile:adult"}
    api("saved", dict(MOVIE, saved=True), adult)
    assert len(api("saved", headers=adult)["items"]) == 1 and not api("saved")["items"]
    assert len(api("home", headers=adult)["rails"]) == 1
    api("home", headers={"X-Velvet-Profile": "profile:kid"}, status=401)
    api("progress", dict(REPORT, viewer_id="profile:adult"), status=400)
    print("PASS identity signature, pairing redaction, device upsert, transactional progress, home, saved, profiles, radar")

    pool = [dict(id=name, raw_title="Film.1080p.WEB-DL.x264.AAC", cached=True, file_idx=0,
                 info_hash=key * 40) for name, key in (("facts", "a"), ("outcome", "b"), ("good", "c"))]
    pool.append(dict(id="hardware", raw_title="Film.2160p.HEVC", cached=True))
    ranked = api("streams/resolve", dict(device_id="tv", candidates=pool))["candidates"]
    assert ranked[0]["id"] == "good" and ranked[0].get("veto", 0) == 0
    assert all(row["veto"] for row in ranked[1:]) and len(ranked) == 4
    assert next(row for row in ranked if row["id"] == "facts")["why"] & 1
    print("PASS resolve with hardware, measured codec and decoder failure vetoes")

    req = dict(jsonrpc="2.0", id='r"1', method="initialize", params=dict(protocolVersion="2025-06-18"))
    exchange(port, "/mcp", req, status=401)
    exchange(port, "/mcp", req, AUTH, 401)
    exchange(port, "/mcp", req, {**RPC, "Origin": "http://localhost.evil"}, 401)
    result = exchange(port, "/mcp", req, {**RPC, "Origin": "http://[::1]:8080"})
    assert result["id"] == req["id"] and result["result"]["protocolVersion"] == "2025-06-18"
    exchange(port, "/mcp", dict(jsonrpc="2.0", method="notifications/initialized"), RPC, 202)
    tools = exchange(port, "/mcp", dict(req, method="tools/list"), RPC)["result"]["tools"]
    assert {t["name"] for t in tools} == {"velvet_doctor", "velvet_list_devices"}
    for tool in tools:
        call = dict(req, method="tools/call", params={"name": tool["name"], "arguments": {}})
        data = exchange(port, "/mcp", call, RPC)["result"]["structuredContent"]
        if tool["name"] == "velvet_doctor":
            assert data["fingerprint"] == fingerprint
        else:
            assert {d["name"] for d in data["devices"]} == {"Den 2", "Repaired"}
    print("PASS MCP origin, bearer, initialize, notification, list and both tool calls")

    assert exchange(port, "/remote")[0] == (ROOT / "web-remote/index.html").read_bytes()
    assert exchange(port, "/remote/app.js")[0] == (ROOT / "web-remote/app.js").read_bytes()
    for path in ("/remote/../velvet.toml", "/remote/%2e%2e/app.js", "/remote//etc/passwd"):
        exchange(port, path, status=404)
    art, headers = api("artwork/poster/test.etc2")
    assert art.startswith(b"VET2") and "immutable" in headers["Cache-Control"]
    api("artwork/poster/link.webp", status=404)
    api("streams/lan/bad/test.mkv", status=404)
    path = f"streams/lan/{LAN}/test.mkv"
    media = (root / "media/test.mkv").read_bytes()
    assert api(path)[0] == media
    chunk, headers = api(path, headers={"Range": "bytes=3-27"}, status=206)
    assert chunk == media[3:28] and headers["Content-Range"] == f"bytes 3-27/{len(media)}"
    raw, headers = api(path, headers={"Range": "bytes=-7"}, status=206, method="HEAD")
    assert raw == b"" and headers["Content-Length"] == "7"
    api(path, headers={"Range": "bytes=99999999-"}, status=416)
    print("PASS remote assets, traversal, immutable artwork, LAN GET/HEAD 200/206/416 and framing")
    malformed(port)


def run(root):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    config = root / "velvet.toml"
    config.write_text(f"""[brain]
name = "E2E"
bind_addr = "127.0.0.1:{port}"
data_dir = "data"
plugins_dir = "{PLUGINS}"
enable_web_remote = true
web_remote_dir = "{ROOT / 'web-remote'}"
lan_dir = "media"
update_check = false
[secrets]
path = "secrets.toml"
""")
    cmd = [BINARY, "--config", config]
    assert b"blood" in subprocess.check_output([BINARY, "--version"], env=ENV)
    doctor = json.loads(subprocess.check_output([*cmd, "doctor", "--json"], cwd=root, env=ENV))
    ids = sorted(p.name.removesuffix(".component.wasm") for p in PLUGINS.glob("*.component.wasm"))
    assert ids and sorted(doctor["plugin_ids"]) == ids and doctor["plugins_cached"] == 0
    db = root / "data/velvet.db"
    seed(db)
    art = root / "data/artwork/poster"
    art.mkdir(parents=True)
    (art / "test.etc2").write_bytes(struct.pack("<4s4BHHI", b"VET2", 1, 1, 1, 0, 4, 4, 8) + bytes(8))
    (art / "link.webp").symlink_to(config)
    (root / "media").mkdir()
    (root / "media/test.mkv").write_bytes(bytes(range(256)) * 10000)
    for sig in [signal.SIGTERM, signal.SIGINT]:
        if sig == signal.SIGINT:
            config.write_text(config.read_text().replace("enable_web_remote = true", "enable_web_remote = false\nrequire_auth = true"))
            cache = next((root / "data/plugin-cache").glob("*.cwasm"))
            cache.write_bytes(cache.read_bytes()[:-1] + bytes([cache.read_bytes()[-1] ^ 1]))
        proc = subprocess.Popen(cmd + ([] if sig == signal.SIGTERM else ["serve"]), cwd=root, env=ENV)
        try:
            deadline = time.monotonic() + 30
            while time.monotonic() < deadline and proc.poll() is None:
                try:
                    health = exchange(port, "/health")
                    break
                except ConnectionRefusedError:
                    time.sleep(.01)
            else:
                raise RuntimeError("startup failed")
            assert health["engine"] == "blood" and health["name"] == "E2E" and health["ranker"] == "pure-blood"
            assert health["plugins_cached"] == len(ids) - int(sig == signal.SIGINT)
            assert health["fingerprint"] == doctor["fingerprint"]
            if sig == signal.SIGTERM:
                exercise(root, port, health["fingerprint"])
            else:
                exchange(port, "/remote", status=404)
                exchange(port, "/api/v1/home", status=401)
                assert len(exchange(port, "/api/v1/home", headers=AUTH)["rails"][0]["items"]) == 2
                proof = exchange(port, "/api/v1/identity/challenge", {"nonce": bytes(range(32)).hex()})
                assert proof["require_auth"]
                verify_signature(root, proof, health["fingerprint"])
        finally:
            proc.send_signal(sig)
            try:
                assert proc.wait(timeout=4) == 0
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
                raise
    with sqlite3.connect(db) as con:
        con.execute(f"PRAGMA user_version = {0x560C << 16}")
    con.close()
    refused = subprocess.run([*cmd, "doctor", "--json"], cwd=root, env=ENV, capture_output=True)
    assert refused.returncode == 1 and b"refusing newer database schema" in refused.stderr
    print("PASS CLI, cold/warm Wasmtime cache, tamper recovery, auth, restart persistence, SIGTERM/SIGINT, downgrade refusal")


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Python assertions must be enabled")
    with tempfile.TemporaryDirectory(prefix="velvet-brain-") as directory:
        run(Path(directory))
