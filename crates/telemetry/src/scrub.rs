//! The free-text scrubber: every `panic.msg` and `error.detail` goes through [`scrub`] before it
//! is queued, so a NodeID, an address, a path or a shared secret cannot leave the process even if
//! some future `Display` impl starts including one.
//!
//! What is redacted, in order:
//!
//! 1. every double-quoted span (`"…"` → `"[redacted]"`), the shape `{:?}` gives a name or an id,
//! 2. the value of a sensitive `key=value` pair (`shared_secret`, `group_token`, `token`,
//!    `service`, `node_id`, `install`, `session` …),
//! 3. any chunk containing `://` (a URL carries a host, and often a path or a token),
//! 4. a 64-character hex string (a NodeID; also any longer hex run),
//! 5. a base32 run of 52 characters or more (a NodeID in its unpadded form),
//! 6. an 8-4-4-4-12 UUID (an `install` / `session` id must never ride along in free text),
//! 7. an IPv4 or IPv6 address, and a `host:port` / `[v6]:port` pair,
//! 8. an absolute path (`/…`, `C:\…`, `\\server\share`).
//!
//! Then the whole field is truncated to [`MAX_FIELD`] characters. A bare service name in prose
//! ("dialing photos") is not detectable by shape; that is why the two engine error sources send no
//! free text at all (see the crate docs), and the leak test asserts the quoted and `service=` forms
//! are redacted.

/// The longest free-text field this crate will send, after redaction.
pub const MAX_FIELD: usize = 120;

/// Keys whose *value* is a secret or an identifier this telemetry must never carry.
const SENSITIVE_KEYS: &[&str] = &[
    "shared_secret",
    "sharedsecret",
    "secret",
    "group_token",
    "group",
    "token",
    "service",
    "node_id",
    "nodeid",
    "install",
    "session",
    "device_id",
    "user",
    "email",
];

/// Redacts the shapes above, then truncates to [`MAX_FIELD`] characters on a char boundary.
pub fn scrub(raw: &str) -> String {
    let unquoted = redact_quoted(raw);
    let mut out = String::with_capacity(unquoted.len());
    let mut first = true;
    for chunk in unquoted.split_whitespace() {
        if !first {
            out.push(' ');
        }
        first = false;
        out.push_str(&scrub_chunk(chunk));
    }
    truncate(&out, MAX_FIELD)
}

/// Replaces every `"…"` span (quotes included) with `"[redacted]"`. A `{:?}`-formatted name, id or
/// row is the most likely way a quoted identifier would reach a message.
fn redact_quoted(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(open) = rest.find('"') {
        out.push_str(&rest[..open]);
        out.push_str("\"[redacted]\"");
        let after = &rest[open + 1..];
        match after.find('"') {
            Some(close) => rest = &after[close + 1..],
            // An unbalanced quote runs to the end of the field: redact all of it.
            None => return out,
        }
    }
    out.push_str(rest);
    out
}

fn scrub_chunk(chunk: &str) -> String {
    // A URL is a host plus, often, a path or a token. Nothing in a telemetry detail needs one.
    if chunk.contains("://") {
        return "[url]".to_owned();
    }

    // `key=value` for a key whose value must not travel. Only the value is dropped so the
    // message still says what failed.
    if let Some((key, _)) = chunk.split_once('=')
        && SENSITIVE_KEYS.contains(&key.to_ascii_lowercase().trim_matches('"'))
    {
        return format!("{key}=[redacted]");
    }

    // Absolute paths. A chunk that starts with a separator, or a Windows drive / UNC prefix.
    if is_absolute_path(chunk) {
        return "[path]".to_owned();
    }

    // An 8-4-4-4-12 UUID, quotes already stripped by `redact_quoted` above.
    if let Some(redacted) = redact_uuid(chunk) {
        return redacted;
    }

    // `host:port`, `[v6]:port` and a bare IPv6 chunk. A single colon with a numeric tail is a
    // host and a port; two or more colons is an IPv6 address.
    let colons = chunk.matches(':').count();
    if colons > 0 && !chunk.contains("://") {
        let (head, tail) = chunk.rsplit_once(':').unwrap_or((chunk, ""));
        let port = tail.trim_end_matches([',', ';', ')', '.', '"', '\'']);
        if colons == 1 && !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) {
            return "[host:port]".to_owned();
        }
        if colons >= 2
            && !head.is_empty()
            && head
                .trim_start_matches('[')
                .trim_end_matches(']')
                .chars()
                .all(is_ipv6_char)
        {
            return "[ip]".to_owned();
        }
    }

    // Runs of alphanumerics inside the chunk: a NodeID, an IPv4 address, a bare hex blob.
    let redacted = redact_runs(chunk);
    if redacted != chunk {
        return redacted;
    }

    chunk.to_owned()
}

/// Replaces an 8-4-4-4-12 hex UUID, with whatever punctuation surrounds it kept.
fn redact_uuid(chunk: &str) -> Option<String> {
    let bytes = chunk.as_bytes();
    for start in 0..bytes.len() {
        // A UUID begins at a boundary, not in the middle of a longer alphanumeric word — and
        // never inside a multi-byte character.
        if !chunk.is_char_boundary(start) {
            continue;
        }
        if start > 0 && (bytes[start - 1].is_ascii_alphanumeric() || bytes[start - 1] == b'-') {
            continue;
        }
        let end = start + 36;
        if end > bytes.len() || !chunk.is_char_boundary(end) {
            continue;
        }
        let candidate = &chunk[start..end];
        if is_uuid(candidate)
            && !bytes[end.min(bytes.len())..]
                .first()
                .is_some_and(u8::is_ascii_alphanumeric)
        {
            return Some(format!("{}[uuid]{}", &chunk[..start], &chunk[end..]));
        }
    }
    None
}

fn is_uuid(text: &str) -> bool {
    if text.len() != 36 {
        return false;
    }
    text.char_indices().all(|(index, ch)| match index {
        8 | 13 | 18 | 23 => ch == '-',
        _ => ch.is_ascii_hexdigit(),
    })
}

/// Walks a chunk and replaces every maximal alphanumeric run that looks like an identifier.
fn redact_runs(chunk: &str) -> String {
    let bytes = chunk.as_bytes();
    let mut out = String::with_capacity(chunk.len());
    let mut index = 0;
    while index < bytes.len() {
        if !bytes[index].is_ascii_alphanumeric() {
            out.push(bytes[index] as char);
            index += 1;
            continue;
        }
        let start = index;
        while index < bytes.len() && (bytes[index].is_ascii_alphanumeric() || bytes[index] == b'.')
        {
            index += 1;
        }
        let run = &chunk[start..index];
        out.push_str(&classify_run(run));
    }
    out
}

fn classify_run(run: &str) -> String {
    let trimmed = run.trim_end_matches('.');
    let trailing = &run[trimmed.len()..];

    if is_ipv4(trimmed) {
        return format!("[ip]{trailing}");
    }
    if trimmed.len() >= 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return format!("[node-id]{trailing}");
    }
    if trimmed.len() >= 52
        && trimmed
            .bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'2'..=b'7'))
    {
        return format!("[node-id]{trailing}");
    }
    // A `uuid`-shaped value: 8-4-4-4-12 hex with dashes is not an alphanumeric run, but the run
    // scan above splits it; leave it to the hex check by rejoining what a dash split.
    run.to_owned()
}

fn is_ipv4(run: &str) -> bool {
    let parts: Vec<&str> = run.split('.').collect();
    parts.len() == 4
        && parts.iter().all(|part| {
            !part.is_empty()
                && part.len() <= 3
                && part.bytes().all(|b| b.is_ascii_digit())
                && part.parse::<u16>().is_ok_and(|n| n <= 255)
        })
}

fn is_ipv6_char(c: char) -> bool {
    c.is_ascii_hexdigit() || c == ':' || c == '.' || c == '%' || c.is_ascii_alphabetic()
}

fn is_absolute_path(chunk: &str) -> bool {
    let stripped = chunk.trim_start_matches(['(', '[', '"', '\'']);
    stripped.starts_with('/')
        || stripped.starts_with("\\\\")
        || (stripped.len() > 2
            && stripped.as_bytes()[0].is_ascii_alphabetic()
            && stripped.as_bytes()[1] == b':'
            && matches!(stripped.as_bytes()[2], b'\\' | b'/'))
}

fn truncate(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_owned();
    }
    let mut out: String = text.chars().take(max.saturating_sub(1)).collect();
    out.push('…');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const NODE_HEX: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const NODE_BASE32: &str = "aebagbafaydqqcikbmga2dqpymm6c42bzao2dqpymm6c42bzao2dqpym";

    #[test]
    fn a_hex_node_id_never_survives() {
        let out = scrub(&format!("failed to dial {NODE_HEX}"));
        assert!(!out.contains(NODE_HEX));
        assert!(out.contains("[node-id]"), "{out}");
    }

    #[test]
    fn a_base32_node_id_never_survives() {
        let out = scrub(&format!("node={NODE_BASE32}"));
        assert!(!out.contains(NODE_BASE32));
    }

    #[test]
    fn addresses_and_paths_are_redacted() {
        let out = scrub("dial 127.0.0.1:8080 at /Users/ada/Library/meshly/settings.json");
        assert!(!out.contains("127.0.0.1"), "{out}");
        assert!(!out.contains("/Users"), "{out}");
        assert!(!out.contains("8080"), "{out}");

        let out = scrub("bind C:\\Users\\ada\\settings.json failed");
        assert!(!out.contains("C:\\"), "{out}");

        let out = scrub("peer [fe80::1]:443 unreachable");
        assert!(!out.contains("fe80"), "{out}");
        assert!(!out.contains("443"), "{out}");
    }

    #[test]
    fn secrets_and_service_names_in_key_value_form_are_redacted() {
        let out = scrub("pair failed: service=photos shared_secret=deadbeefdeadbeef");
        assert!(!out.contains("photos"), "{out}");
        assert!(!out.contains("deadbeef"), "{out}");
        assert!(out.contains("service=[redacted]"));
        assert!(out.contains("shared_secret=[redacted]"));
    }

    #[test]
    fn a_long_message_is_truncated_to_the_last_char_boundary() {
        let out = scrub(&"中".repeat(400));
        assert_eq!(out.chars().count(), MAX_FIELD);
        assert!(out.ends_with('…'));
    }

    #[test]
    fn a_url_never_survives() {
        let out = scrub("POST https://meshly.example/api/telemetry failed");
        assert!(!out.contains("meshly.example"), "{out}");
        assert!(!out.contains("https"), "{out}");
        assert!(out.contains("[url]"), "{out}");
        // A URL in a key=value is still a URL, not a host:port.
        let out = scrub("endpoint=http://127.0.0.1:8080/api/telemetry");
        assert!(!out.contains("127.0.0.1"), "{out}");
        assert!(!out.contains("8080"), "{out}");
    }

    #[test]
    fn a_uuid_never_survives() {
        let out = scrub("install 1f0c2a3b-4c5d-4e6f-8a9b-0c1d2e3f4a5b was rejected");
        assert!(!out.contains("1f0c2a3b"), "{out}");
        assert!(out.contains("[uuid]"), "{out}");

        // Attached punctuation is kept, the id is not.
        let out = scrub("(9f3c2a3b-4c5d-4e6f-8a9b-0c1d2e3f4a5b)");
        assert!(!out.contains("9f3c2a3b"), "{out}");
        assert!(out.starts_with('(') && out.contains("[uuid]"), "{out}");
    }

    #[test]
    fn a_double_quoted_span_never_survives() {
        let out = scrub("expose \"photos\": shared_secret is empty");
        assert!(!out.contains("photos"), "{out}");
        assert!(out.contains("\"[redacted]\""), "{out}");

        // Even a whole quoted row, spaces included.
        let out = scrub("row {\"id\": \"direct-aaa-photos\", \"service\": \"photos\"}");
        assert!(!out.contains("photos"), "{out}");
        assert!(!out.contains("direct-aaa"), "{out}");

        // An unbalanced quote redacts the rest of the field.
        let out = scrub("name \"photos is broken");
        assert!(!out.contains("photos"), "{out}");
    }

    #[test]
    fn ordinary_prose_is_untouched() {
        let message = "consumer dial timed out after 30s";
        assert_eq!(scrub(message), message);
    }
}
