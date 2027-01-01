//! Finds MSYS2 the way `engine/msys2.ps1` does.

use std::path::{Path, PathBuf};

pub fn msys2() -> PathBuf {
    let own = Path::new(env!("CARGO_MANIFEST_DIR")).join(r"..\.tools\msys64");
    let given = std::env::var_os("MSYS2_ROOT").map(PathBuf::from);
    given.into_iter().chain([own, r"C:\msys64".into()]).find(|p| p.join("usr/bin/sh.exe").exists()).expect("MSYS2")
}
