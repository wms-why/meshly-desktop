//! Builds the i18n catalog from `locales/` (see `src/i18n.rs` for how the app uses it).
//!
//! `rune_i18n::codegen` writes `$OUT_DIR/i18n.rs` (the key list, the plural bases, the locale
//! table and `CATALOG`) plus one text blob and span table per locale, and asks Cargo to rerun
//! this script whenever anything under `locales/` changes. A key typo in a view therefore fails
//! the build rather than showing an empty label.

fn main() {
    let manifest = std::path::PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let out_dir = std::path::PathBuf::from(std::env::var("OUT_DIR").expect("OUT_DIR"));
    rune_i18n::codegen::generate(&manifest.join("locales"), &out_dir)
        .unwrap_or_else(|e| panic!("i18n catalog: {e}"));
}
