//! The one place the meshly-web origin is spelled.
//!
//! `net` opens the only socket to meshly-web, so this is where the default lives — and nowhere
//! else. It mirrors `meshly_core_common::defaults::DEFAULT_WEB_URL`, which the engine's own
//! dependency spells for the control-plane side; the two are the same deployment, so a domain move
//! edits one line in each crate and no view, test fixture or document carries a literal.
//!
//! Precedence, highest first:
//!
//! 1. `MESHLY_DEFAULT_WEB_URL` at run time (a staging build, an operator's shell);
//! 2. `MESHLY_DEFAULT_WEB_URL` at compile time;
//! 3. `VITE_MESHLY_WEB_URL` at compile time (the name the Tauri-era build used, kept so an
//!    existing packaging recipe keeps working);
//! 4. [`FALLBACK_WEB_URL`], the current provisional default.
//!
//! The user's own override (`connection.webUrlOverride` in `settings.json`) is not this: it is a
//! per-install setting and outranks all four.

/// The provisional production origin. Change this and `meshly-web`'s `site-config.ts` together.
pub const FALLBACK_WEB_URL: &str = "https://meshly.mysoul.fun";

/// The build's origin, before the user's own override.
pub const COMPILE_TIME_WEB_URL: &str = match option_env!("MESHLY_DEFAULT_WEB_URL") {
    Some(url) => url,
    None => match option_env!("VITE_MESHLY_WEB_URL") {
        Some(url) => url,
        None => FALLBACK_WEB_URL,
    },
};

/// The environment variable that moves the default without a rebuild.
pub const WEB_URL_ENV: &str = "MESHLY_DEFAULT_WEB_URL";

/// The origin a build with no override talks to.
///
/// Read per call rather than cached: a test that changes the variable, or a packaging script that
/// sets it for one launch, must see the change.
pub fn default_web_url() -> String {
    match std::env::var(WEB_URL_ENV) {
        Ok(url) if !url.trim().is_empty() => url.trim().trim_end_matches('/').to_owned(),
        _ => COMPILE_TIME_WEB_URL.trim_end_matches('/').to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_compile_time_default_is_a_usable_origin() {
        // Whatever a build was pointed at, it must be an `https://` origin (or loopback `http://`,
        // which is what a test build points at): the value ends up in a cookie jar and a URL join.
        let url = default_web_url();
        assert!(
            url.starts_with("https://") || url.starts_with("http://127.0.0.1"),
            "{url}"
        );
        assert!(!url.ends_with('/'), "trailing slashes are stripped: {url}");
    }

    #[test]
    fn the_fallback_is_the_provisional_domain_and_not_a_stale_one() {
        assert_eq!(FALLBACK_WEB_URL, "https://meshly.mysoul.fun");
        // The literal the Tauri client shipped is not a default anywhere any more.
        assert_ne!(COMPILE_TIME_WEB_URL, "https://meshly.link");
    }
}
