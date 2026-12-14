//! Builds the i18n catalog from `locales/` (see `src/i18n.rs` for how the app uses it).
//!
//! `rune_i18n::codegen` writes `$OUT_DIR/i18n.rs` (the key list, the plural bases, the locale
//! table and `CATALOG`) plus one text blob and span table per locale, and asks Cargo to rerun
//! this script whenever anything under `locales/` changes. A key typo in a view therefore fails
//! the build rather than showing an empty label.
//!
//! On a Windows target it also compiles `assets/meshly.rc` into the binary: the `.ico` Explorer and
//! the taskbar draw, and the resource `rune::set_app_icon_resource` loads at window sizes. Without
//! it the release `.exe` shows Windows' blank default icon in a shortcut and on the taskbar —
//! `#![windows_subsystem = "windows"]` gives it no console, but an icon is not something the
//! linker provides.

fn main() {
    let manifest = std::path::PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let out_dir = std::path::PathBuf::from(std::env::var("OUT_DIR").expect("OUT_DIR"));
    rune_i18n::codegen::generate(&manifest.join("locales"), &out_dir)
        .unwrap_or_else(|e| panic!("i18n catalog: {e}"));
    // `cfg!(target_os)` in a build script is the host, so ask Cargo which target this build is for.
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        windows_icon(&manifest);
    }
}

/// Compiles `assets/meshly.rc` (the app icon) and links it into the executable.
///
/// `manifest_required`, not `manifest_optional`: the latter treats "no resource compiler found" as
/// success, which would ship an iconless `.exe` from a machine that merely lacks `rc.exe`/`llvm-rc`.
/// The build fails there instead.
fn windows_icon(manifest: &std::path::Path) {
    let assets = manifest.join("assets");
    // The `.rc` names `AppIcon.ico`; `embed-resource` runs the resource compiler from the `.rc`'s
    // own directory, and these two lines keep a re-rendered icon triggering a rebuild — it only
    // tracks `#include`s by itself.
    println!("cargo:rerun-if-changed={}", assets.join("meshly.rc").display());
    println!("cargo:rerun-if-changed={}", assets.join("AppIcon.ico").display());
    embed_resource::compile(assets.join("meshly.rc"), embed_resource::NONE)
        .manifest_required()
        .unwrap_or_else(|e| panic!("windows icon resource: {e:?}"));
}
