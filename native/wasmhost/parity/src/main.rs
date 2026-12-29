//! The Rust side of the kill tests, over the code that ships: `BrainIdentity`
//! is compiled from the brain's own source file and `VelvetDb` is the real
//! Turso store.
//!
//! Every subcommand but `schema` and `turso-bench` prints one line of JSON; all
//! fail with a non-zero status.

use std::collections::BTreeMap;
use std::path::Path;
use std::time::Instant;

use anyhow::{Context, Result, bail, ensure};
use chrono::{DateTime, TimeZone, Utc};
use ring::signature::{ECDSA_P256_SHA256_ASN1, UnparsedPublicKey};
use serde_json::json;
use velvet_db::VelvetDb;
use velvet_proto::radar::{Assessment, Confidence, Mode, Request, State};
use velvet_proto::{DeviceProfile, MediaKind, WatchProgress};

#[allow(dead_code)]
#[path = "../../../../crates/velvet-brain/src/fs_acl.rs"]
mod fs_acl;
#[allow(dead_code)]
#[path = "../../../../crates/velvet-brain/src/identity.rs"]
mod identity;

/// What `identity.rs` needs from the brain's `config.rs`: publish a complete
/// private file without replacing one that already exists.
mod config {
    use std::io::Write;
    use std::path::Path;

    pub(crate) fn write_atomic(
        path: &Path,
        bytes: &[u8],
        if_missing: bool,
    ) -> anyhow::Result<bool> {
        let temp = path.with_extension("parity-tmp");
        let mut file = crate::fs_acl::create_private_new(&temp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        if if_missing {
            std::fs::hard_link(&temp, path)?;
            std::fs::remove_file(&temp)?;
        } else {
            crate::fs_acl::rename_replacing(&temp, path)?;
        }
        Ok(true)
    }
}

fn generate_tv_pair_code() -> String {
    unreachable!("the parity tool never pairs a TV")
}

const T0: i64 = 1_798_000_000;

fn at(secs: i64) -> DateTime<Utc> {
    Utc.timestamp_opt(T0 + secs, 0).unwrap()
}

fn progress(id: &str, episode: Option<u16>, position: f64, when: i64) -> WatchProgress {
    WatchProgress {
        media_id: id.into(),
        kind: if episode.is_some() {
            MediaKind::Series
        } else {
            MediaKind::Movie
        },
        title: format!("Title {id} \u{2014} \u{65e5}\u{672c}"),
        season: episode.map(|_| 1),
        episode,
        position_secs: position,
        duration_secs: Some(5400.0),
        percent: (position / 54.0) as f32,
        watched: false,
        last_played: at(when),
    }
}

fn device(id: &str) -> Result<DeviceProfile> {
    Ok(serde_json::from_value(json!({
        "device_id": id, "name": "Living room", "model": "AFTDCT31",
        "max_width": 3840, "max_height": 2160,
        "supports_hevc": true, "supports_av1": true, "supports_dolby_vision": true,
        "supports_hdr10": true,
        "audio_output": "hdmi_earc",
        "max_bitrate_mbps": 60,
    }))?)
}

fn request(id: &str) -> Request {
    Request {
        media_id: id.into(),
        kind: MediaKind::Movie,
        title: "Radar title".into(),
        mode: Mode::Copy,
        work_id: None,
        season: None,
        episode: None,
    }
}

/// Rows only Rust wrote. Blood's `KT2` reads each of them back.
async fn turso_create(path: &Path) -> Result<serde_json::Value> {
    let db = VelvetDb::open(path).await?;
    db.upsert_watch_progress(&progress("movie:603", None, 1234.5, 0))
        .await?;
    db.upsert_watch_progress(&progress("series:1399", Some(3), 600.25, 5))
        .await?;
    db.register_device(&device("tv-rust")?).await?;
    db.kv_set("rust.key", "from \u{1f35e} rust").await?;
    db.set_saved("movie:603", MediaKind::Movie, "Saved title", None, true)
        .await?;
    ensure!(
        db.monitor_title("movie:603", &request("movie:603")).await?,
        "monitor refused"
    );
    let watch = db
        .radar_due(i64::MAX, 8)
        .await?
        .pop()
        .context("no due monitor")?;
    let ready = Assessment {
        state: State::Ready,
        summary: "Ready in 4K".into(),
        confidence: Confidence::Confirmed,
        found: 1,
        total: 1,
        checked_at: Utc::now().timestamp(),
    };
    ensure!(
        db.radar_publish(&watch, "tv-rust", "p1", &ready, None)
            .await?,
        "publish refused"
    );
    Ok(json!({ "revision": watch.revision }))
}

/// Rows Blood wrote (see `kt2` in `blood/velvet_store`), through the public API.
async fn turso_verify(path: &Path) -> Result<serde_json::Value> {
    let db = VelvetDb::open(path).await?;
    let movie = db
        .watch_progress("movie:603", None, None)
        .await?
        .context("Rust's row is gone")?;
    ensure!(
        movie.position_secs == 2000.0,
        "Blood's newer position lost: {movie:?}"
    );
    let blood = db
        .watch_progress("movie:155", None, None)
        .await?
        .context("Blood's row is missing")?;
    ensure!(
        blood.title == "Blood \u{2014} \u{8840}" && blood.position_secs == 42.5,
        "{blood:?}"
    );
    ensure!(
        db.kv_get("rust.key").await?.as_deref() == Some("from \u{1f35e} rust"),
        "rust.key"
    );
    ensure!(
        db.kv_get("blood.key").await?.as_deref() == Some("from blood"),
        "blood.key"
    );
    let ids: Vec<_> = db
        .devices()
        .await?
        .into_iter()
        .map(|d| d.device_id)
        .collect();
    ensure!(
        ids.contains(&"tv-blood".into()) && ids.contains(&"tv-rust".into()),
        "{ids:?}"
    );
    let entries = db.radar_entries("tv-rust", "p1").await?;
    let old = entries
        .iter()
        .find(|e| e.request.media_id == "movie:603")
        .context("radar 603")?;
    ensure!(!old.newly_ready, "Blood dismissed this arrival");
    let new = entries
        .iter()
        .find(|e| e.request.media_id == "movie:155")
        .context("radar 155")?;
    ensure!(new.request.title == "Blood radar", "{new:?}");
    // Still writable by Rust after Blood.
    db.upsert_watch_progress(&progress("movie:155", None, 99.0, 1_000_000))
        .await?;
    Ok(json!({ "devices": ids.len(), "radar": entries.len() }))
}

/// The same workload as Blood's bench, with the same SQL and PRAGMAs, straight
/// on the `turso` crate so neither side pays for application caches.
async fn turso_bench(path: &Path, rows: i64) -> Result<()> {
    drop(VelvetDb::open(path).await?);
    let db = turso::Builder::new_local(&path.to_string_lossy())
        .build()
        .await?;
    let conn = db.connect()?;
    for pragma in [
        "foreign_keys = ON",
        "cache_size = -8192",
        "temp_store = MEMORY",
    ] {
        let mut r = conn.query(format!("PRAGMA {pragma}"), ()).await?;
        while r.next().await?.is_some() {}
    }
    let ms = |from: Instant| from.elapsed().as_secs_f64() * 1e3;
    println!("rust/turso 0.8.4");

    let started = Instant::now();
    conn.execute("BEGIN IMMEDIATE", ()).await?;
    let mut insert = conn
        .prepare_cached(include_str!("upsert_progress.sql"))
        .await?;
    let row = |i: i64, position: f64, second: i64| {
        (
            format!("movie:{i}"),
            "movie",
            format!("Title {i}"),
            -1i64,
            -1i64,
            position,
            5400.0,
            12.5,
            0i64,
            format!("2026-12-01T00:{:02}:{:02}+00:00", second / 60, second % 60),
            0i64,
            "household",
        )
    };
    for i in 0..rows {
        insert.execute(row(i, i as f64, 0)).await?;
    }
    conn.execute("COMMIT", ()).await?;
    println!("  {rows}-row transaction    {:.3} ms", ms(started));

    let started = Instant::now();
    let mut select = conn
        .prepare_cached("SELECT media_id, kind, title, season, episode, position_secs, duration_secs, percent, watched, last_played \
                         FROM watch_progress WHERE viewer_id=?1 AND media_id=?2 AND season=?3 AND episode=?4")
        .await?;
    let mut sum = 0.0;
    let mut each = Vec::new();
    for i in 0..rows {
        let id = format!("movie:{}", (i * 7919) % rows);
        let t = Instant::now();
        let mut r = select.query(("household", id, -1i64, -1i64)).await?;
        let row = r.next().await?.context("row")?;
        let title: String = row.get(2)?;
        sum += row.get::<f64>(5)?;
        ensure!(title.starts_with("Title"), "{title}");
        each.push(t.elapsed().as_nanos() as f64 / 1e3);
    }
    ensure!(sum == (rows * (rows - 1) / 2) as f64, "wrong rows read");
    println!(
        "  {rows} indexed reads      {:.3} ms; {}",
        ms(started),
        quantiles(each)
    );

    let mut each = Vec::new();
    for i in 0..500 {
        let t = Instant::now();
        ensure!(
            insert.execute(row(rows, i as f64, i)).await? == 1,
            "no change"
        );
        each.push(t.elapsed().as_nanos() as f64 / 1e3);
    }
    println!("  1-row commits          {}", quantiles(each));
    Ok(())
}

fn quantiles(mut us: Vec<f64>) -> String {
    us.sort_by(f64::total_cmp);
    let at = |p: usize| us[(us.len() - 1) * p / 100];
    format!(
        "p50 {:.1} us, p99 {:.1} us, max {:.1} us ({} ops)",
        at(50),
        at(99),
        at(100),
        us.len()
    )
}

/// `blood/velvet_store/schema.blood`: the DDL of a database the Rust store has
/// just created. The kill tests fail when the checked-in file differs.
async fn schema() -> Result<String> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("velvet.db");
    drop(VelvetDb::open(&path).await?);
    let db = turso::Builder::new_local(&path.to_string_lossy())
        .build()
        .await?;
    let mut rows = db
        .connect()?
        .query("SELECT sql FROM sqlite_master WHERE sql IS NOT NULL", ())
        .await?;
    let mut out = String::from(
        "/// Velvet's schema, as the Rust store creates it.\n///\n\
         /// Generated by `parity schema` (native/wasmhost); do not edit.\n\
         namespace velvet.store\n\n\
         /// Idempotent: every statement is `IF NOT EXISTS`.\n\
         priv const SCHEMA: str = r#\"\n",
    );
    while let Some(row) = rows.next().await? {
        let sql: String = row.get(0)?;
        let mut sql = sql
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .replace("DEFAULT - 1", "DEFAULT -1");
        for kind in [
            "CREATE TABLE ",
            "CREATE INDEX ",
            "CREATE UNIQUE INDEX ",
            "CREATE TRIGGER ",
        ] {
            if let Some(rest) = sql
                .strip_prefix(kind)
                .filter(|r| !r.starts_with("IF NOT EXISTS"))
            {
                sql = format!("{kind}IF NOT EXISTS {rest}");
            }
        }
        ensure!(
            sql.contains("IF NOT EXISTS") && !sql.contains("\"#"),
            "unexpected DDL: {sql}"
        );
        out.push_str(&sql);
        out.push_str(";\n");
    }
    out.push_str("\"#\n");
    Ok(out)
}

fn nonce(hex: &str) -> Result<[u8; 32]> {
    hex::decode(hex)?
        .try_into()
        .ok()
        .context("nonce is 32 bytes")
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    if args[..] == ["schema"] {
        print!("{}", rt.block_on(schema())?);
        return Ok(());
    }
    let out = match args[..] {
        // Creates the key when it is missing, exactly as the brain does.
        ["identity", dir] => {
            let id = identity::BrainIdentity::load_or_create(Path::new(dir))?;
            json!({ "fingerprint": id.fingerprint() })
        }
        ["identity-sign", dir, n, auth] => {
            let id = identity::BrainIdentity::load_or_create(Path::new(dir))?;
            serde_json::to_value(id.sign(&nonce(n)?, auth == "1")?)?
        }
        ["identity-verify", public, n, auth, signature] => {
            let message = [
                &b"velvet-brain-identity-v1\0"[..],
                &nonce(n)?,
                &[u8::from(auth == "1")],
            ]
            .concat();
            UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, hex::decode(public)?)
                .verify(&message, &hex::decode(signature)?)
                .map_err(|_| anyhow::anyhow!("ring refused the signature"))?;
            json!({ "verified": true })
        }
        ["turso-create", db] => rt.block_on(turso_create(Path::new(db)))?,
        ["turso-verify", db] => rt.block_on(turso_verify(Path::new(db)))?,
        ["turso-open", db] => {
            rt.block_on(async { VelvetDb::open(db).await.map(drop) })?;
            json!({ "opened": true })
        }
        ["turso-bench", db, rows] => return rt.block_on(turso_bench(Path::new(db), rows.parse()?)),
        _ => bail!(
            "usage: parity schema|identity|identity-sign|identity-verify|turso-create|turso-verify|turso-open|turso-bench ..."
        ),
    };
    let _: BTreeMap<String, serde_json::Value> = serde_json::from_value(out.clone())?;
    println!("{out}");
    Ok(())
}
