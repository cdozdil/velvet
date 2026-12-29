//! The artifact-cache key names the exact Wasmtime version and target triple
//! (see `crates/velvet-plugins/build.rs`). The version is pinned with `=` in
//! Cargo.toml, so it is read from there rather than from the lock file.

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=Cargo.toml");
    let target = std::env::var("TARGET").expect("cargo sets TARGET");
    println!("cargo:rustc-env=VWH_TARGET={target}");
    let manifest = std::fs::read_to_string("Cargo.toml").expect("own manifest");
    let version = manifest
        .lines()
        .find_map(|l| {
            l.strip_prefix("wasmtime = { version = \"=")?
                .split('"')
                .next()
        })
        .expect("wasmtime is pinned with `=` in Cargo.toml");
    println!("cargo:rustc-env=VWH_WASMTIME={version}");
}
