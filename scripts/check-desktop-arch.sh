#!/usr/bin/env bash
#
# Architectural gates for meshly-desktop. See AGENTS.md ("The Rune pin",
# "Fixed decisions") and the umbrella's docs/development.md §2.5.
#
#   D1  every Rune git dependency/patch shares one rev, matching RUNE PIN + RUNE_REV
#   D2  official domains live only in their single source of truth (not code/tests)
#   D3  secret generation never falls back to SystemTime in crates/store
#   D4  no local meshly-core path patch in the root Cargo.toml
#   D5  NodeID normaliser and reserved service names exist once; contract fixtures present
#   D6  telemetry limits fixture present and telemetry caps come from it, not hard-coded
#   D7  config-dir resolution and user-config writes live only in crates/store
#   D8  meshly-core deps live only in engine (client/proto/config); retired common/run_with_ names are absent
#
# All eight are hard gates: any hit exits non-zero.
#
# Works on macOS (BSD userland, Python 3.9+) and Ubuntu. Uses python3 only for
# parsing (no `tomllib`, which needs Python 3.11+); no third-party packages.
#
# Usage:
#   ./scripts/check-desktop-arch.sh        # run every gate
#   ./scripts/check-desktop-arch.sh --help

set -euo pipefail

usage() {
    sed -n '2,/^$/p' "$0" | sed 's/^# \{0,1\}//'
}

for arg in "$@"; do
    case "$arg" in
        -h | --help)
            usage
            exit 0
            ;;
        *)
            printf 'check-desktop-arch: unknown argument: %s\n' "$arg" >&2
            printf 'try: ./scripts/check-desktop-arch.sh --help\n' >&2
            exit 2
            ;;
    esac
done

# Always run from the repository root so the reported paths are stable.
cd "$(dirname "$0")/.."

if ! command -v python3 >/dev/null 2>&1; then
    printf 'check-desktop-arch: python3 is required\n' >&2
    exit 2
fi

if python3 - <<'PY'
from pathlib import Path
import json
import re
import subprocess
import sys

ROOT = Path.cwd()
failures = 0


def fail(message):
    global failures
    print(message, file=sys.stderr)
    failures += 1


# --- shared parsers ---------------------------------------------------------

def strip_toml_comments(text):
    """Remove `#` comments outside basic/literal strings, preserving newlines."""
    out = []
    quote = None
    escaped = False
    comment = False
    for ch in text:
        if comment:
            if ch == "\n":
                comment = False
                out.append(ch)
            else:
                out.append(" ")
            continue
        if quote:
            out.append(ch)
            if quote == '"':
                if escaped:
                    escaped = False
                elif ch == "\\":
                    escaped = True
                elif ch == '"':
                    quote = None
            elif ch == "'":
                quote = None
            continue
        if ch == "#":
            comment = True
            out.append(" ")
        elif ch == '"' or ch == "'":
            quote = ch
            out.append(ch)
        else:
            out.append(ch)
    return "".join(out)


def skip_rust_literal(text, i):
    """If a Rust string/raw-string/char literal starts at i, return the index just
    past it; otherwise return None. Used to keep braces inside literals out of
    the brace matcher (the text has already had comments masked)."""
    n = len(text)
    if i >= n:
        return None
    c = text[i]

    # Raw strings: r"..." / r#"..."# and byte/C variants br#, cr#.
    j = i
    if c in "bBcC" and i + 1 < n and text[i + 1] == "r":
        j = i + 1
    if text[j] == "r":
        k = j + 1
        hashes = 0
        while k < n and text[k] == "#":
            hashes += 1
            k += 1
        if k < n and text[k] == '"':
            close = '"' + "#" * hashes
            end = text.find(close, k + 1)
            return n if end == -1 else end + len(close)

    # Strings: "..." / b"..." / c"..."
    q = i
    if c in "bBcC" and i + 1 < n and text[i + 1] == '"':
        q = i + 1
    if text[q] == '"':
        k = q + 1
        while k < n:
            if text[k] == "\\":
                k += 2
            elif text[k] == '"':
                return k + 1
            else:
                k += 1
        return n

    # Char literals: 'x', '\n', '\u{...}', b'x'. A lifetime ('a) is left alone.
    q = i
    if c in "bBcC" and i + 1 < n and text[i + 1] == "'":
        q = i + 1
    if text[q] == "'":
        if q + 1 < n and text[q + 1] == "\\":
            k = q + 2
            if k < n and text[k] == "u":
                close = text.find("}", k)
                if close != -1 and close + 1 < n and text[close + 1] == "'":
                    return close + 2
            if k < n and k + 1 < n and text[k + 1] == "'":
                return k + 2
            if q + 2 < n and text[q + 2] == "'":
                return q + 3
        elif q + 2 < n and text[q + 2] == "'":
            return q + 3
    return None


def strip_rust_comments(text):
    """Replace // and nested /* */ comments with spaces, preserving strings and
    newlines so line numbers stay intact."""
    out = []
    n = len(text)
    i = 0
    while i < n:
        lit_end = skip_rust_literal(text, i)
        if lit_end is not None:
            out.append(text[i:lit_end])
            i = lit_end
            continue
        if text.startswith("//", i):
            j = i
            while j < n and text[j] != "\n":
                j += 1
            out.append(" " * (j - i))
            i = j
            continue
        if text.startswith("/*", i):
            depth = 1
            j = i + 2
            while j < n and depth > 0:
                if text.startswith("/*", j):
                    depth += 1
                    j += 2
                elif text.startswith("*/", j):
                    depth -= 1
                    j += 2
                else:
                    j += 1
            chunk = text[i:j]
            out.append("".join("\n" if ch == "\n" else " " for ch in chunk))
            i = j
            continue
        out.append(text[i])
        i += 1
    return "".join(out)


def mask_cfg_test_blocks(text):
    """Blank every `#[cfg(test)]` item body in comment-stripped Rust source."""
    out = list(text)
    n = len(text)
    attr_re = re.compile(r"#\s*\[\s*cfg\s*\(\s*test\s*\)\s*\]")
    pos = 0
    while True:
        m = attr_re.search(text, pos)
        if not m:
            break
        i = m.end()
        # Skip whitespace and any further attributes (`#[allow(...)]`, etc.).
        while True:
            while i < n and text[i].isspace():
                i += 1
            if i + 1 < n and text[i] == "#" and text[i + 1] == "[":
                depth = 0
                j = i
                while j < n:
                    lit_end = skip_rust_literal(text, j)
                    if lit_end is not None:
                        j = lit_end
                        continue
                    if text[j] == "[":
                        depth += 1
                    elif text[j] == "]":
                        depth -= 1
                        if depth == 0:
                            j += 1
                            break
                    j += 1
                i = j
                continue
            break

        # Find the item body (`{`) or a semicolon-terminated item.
        j = i
        brace_pos = None
        while j < n:
            lit_end = skip_rust_literal(text, j)
            if lit_end is not None:
                j = lit_end
                continue
            if text[j] == "{":
                brace_pos = j
                break
            if text[j] == ";":
                break
            j += 1

        if brace_pos is not None:
            depth = 0
            k = brace_pos
            while k < n:
                lit_end = skip_rust_literal(text, k)
                if lit_end is not None:
                    k = lit_end
                    continue
                if text[k] == "{":
                    depth += 1
                elif text[k] == "}":
                    depth -= 1
                    if depth == 0:
                        k += 1
                        break
                k += 1
            end = k
        else:
            end = j + 1 if j < n and text[j] == ";" else m.end()

        for z in range(m.start(), end):
            if out[z] != "\n":
                out[z] = " "
        pos = max(end, m.end())
    return "".join(out)


def function_body(text, name, search_from=0):
    """Return (body, span_start, span_end) for the named Rust fn, or None."""
    n = len(text)
    m = re.search(r"\bfn\s+" + re.escape(name) + r"\b", text[search_from:])
    if not m:
        return None
    start = search_from + m.end()
    j = start
    while j < n:
        lit_end = skip_rust_literal(text, j)
        if lit_end is not None:
            j = lit_end
            continue
        if text[j] == "{":
            break
        if text[j] == ";":
            return None
        j += 1
    if j >= n:
        return None
    depth = 0
    k = j
    while k < n:
        lit_end = skip_rust_literal(text, k)
        if lit_end is not None:
            k = lit_end
            continue
        if text[k] == "{":
            depth += 1
        elif text[k] == "}":
            depth -= 1
            if depth == 0:
                k += 1
                break
        k += 1
    return text[j:k], m.start(), k


# --- D1: Rune pin internal consistency -------------------------------------

def parse_rune_lines(manifest_path, text):
    """Yield (line_no, table, name, git, rev) for Rune git entries in a manifest."""
    stripped = strip_toml_comments(text)
    table = ""
    lines = stripped.splitlines()
    for lineno, raw in enumerate(lines, 1):
        line = raw.strip()
        if line.startswith("[") and line.endswith("]"):
            table = line[1:-1].strip()
            continue
        if "=" not in line or "{" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip().strip('"').strip("'")
        if not value.lstrip().startswith("{"):
            continue
        git_m = re.search(r'\bgit\s*=\s*"([^"]+)"', value)
        if not git_m:
            continue
        pkg_m = re.search(r'\bpackage\s*=\s*"([^"]+)"', value)
        name = pkg_m.group(1) if pkg_m else key
        git = git_m.group(1).rstrip("/")
        rev_m = re.search(r'\brev\s*=\s*"([^"]+)"', value)
        rev = rev_m.group(1) if rev_m else None
        is_rune = (
            name == "rune"
            or name.startswith("rune-")
            or name.startswith("rune_")
            or "github.com/anomalyco/rune" in git
        )
        if is_rune:
            yield (lineno, table, name, git, rev)


def gate_d1():
    problems = []
    cargo_path = ROOT / "Cargo.toml"
    if not cargo_path.is_file():
        fail("FAIL: D1 root Cargo.toml is missing")
        return
    text = cargo_path.read_text(encoding="utf-8")

    pin_m = re.search(r"(?m)^\s*#\s*RUNE PIN:\s*([0-9a-fA-F]{40})\b", text)
    pin = pin_m.group(1).lower() if pin_m else None
    if not pin:
        problems.append("Cargo.toml: missing `# RUNE PIN: <40-hex>` comment at the top")

    main_path = ROOT / "crates/app/src/main.rs"
    rune_rev = None
    if main_path.is_file():
        main_text = main_path.read_text(encoding="utf-8")
        rev_m = re.search(
            r'pub\s+const\s+RUNE_REV\s*:\s*&str\s*=\s*"([0-9a-fA-F]+)"\s*;',
            main_text,
        )
        if rev_m:
            rune_rev = rev_m.group(1).lower()
    if not rune_rev:
        problems.append("crates/app/src/main.rs: missing `pub const RUNE_REV`")
    elif pin and (len(rune_rev) != 10 or not pin.startswith(rune_rev)):
        problems.append(
            "crates/app/src/main.rs: RUNE_REV %r is not the 10-character prefix of RUNE PIN %s"
            % (rune_rev, pin)
        )

    entries = list(parse_rune_lines(cargo_path, text))
    if not entries:
        problems.append("Cargo.toml: no Rune git dependency found")
    names = {name for _, _, name, _, _ in entries}
    for required in ("rune", "rune-kit", "rune-i18n"):
        if required not in names:
            problems.append("Cargo.toml: missing Rune dependency `%s`" % required)

    pins = set()
    urls = set()
    for path, path_entries in [(cargo_path, entries)]:
        for lineno, table, name, git, rev in path_entries:
            where = "%s:%d" % (path.relative_to(ROOT), lineno)
            label = "%s.%s" % (table, name) if table else name
            if not rev:
                problems.append("%s: %s has no `rev`" % (where, label))
                continue
            pins.add(rev.lower())
            urls.add(git)
            if pin and rev.lower() != pin:
                problems.append(
                    "%s: %s rev %s does not match RUNE PIN %s"
                    % (where, label, rev, pin)
                )
        if len(pins) > 1:
            problems.append(
                "Cargo.toml: Rune lines use more than one rev: %s"
                % ", ".join(sorted(pins))
            )
        if len(urls) > 1:
            problems.append(
                "Cargo.toml: Rune lines use more than one git URL: %s"
                % ", ".join(sorted(urls))
            )

    # Member manifests carry Rune dependencies too (rune-notify, rune-mac, ...).
    member_lines = []
    for member in sorted((ROOT / "crates").glob("*/Cargo.toml")):
        member_text = member.read_text(encoding="utf-8")
        member_entries = list(parse_rune_lines(member, member_text))
        for lineno, table, name, git, rev in member_entries:
            member_lines.append((member, lineno, table, name, git, rev))
    all_pins = set(pins)
    all_urls = set(urls)
    for path, lineno, table, name, git, rev in member_lines:
        where = "%s:%d" % (path.relative_to(ROOT), lineno)
        label = "%s.%s" % (table, name) if table else name
        if not rev:
            problems.append("%s: %s has no `rev`" % (where, label))
            continue
        all_pins.add(rev.lower())
        all_urls.add(git)
        if pin and rev.lower() != pin:
            problems.append(
                "%s: %s rev %s does not match RUNE PIN %s"
                % (where, label, rev, pin)
            )
    if len(all_pins) > 1:
        problems.append(
            "workspace: Rune lines use more than one rev: %s"
            % ", ".join(sorted(all_pins))
        )
    if len(all_urls) > 1:
        problems.append(
            "workspace: Rune lines use more than one git URL: %s"
            % ", ".join(sorted(all_urls))
        )

    if problems:
        for problem in problems:
            print(problem, file=sys.stderr)
        fail(
            "FAIL: D1 Rune pin is inconsistent — every Rune git line must share one rev "
            "and match `RUNE PIN` / `RUNE_REV`"
        )
    else:
        count = len(entries) + len(member_lines)
        print("ok: D1 Rune pin %s agrees across %d line(s)" % (pin[:10], count))


# --- D2: placeholder default origins only in single sources of truth ---------

DOMAIN_RE = re.compile(
    r"(meshly\.invalid|meshly-server\.invalid)",
    re.IGNORECASE,
)

DOMAIN_SOURCES = {
    "crates/net/src/defaults.rs",
    "crates/telemetry/src/lib.rs",
}
# `crates/app/src/tests.rs` is a `#[cfg(test)] mod tests;` file, not a `tests/`
# integration directory; keep the allowlist exact and source-only.
DOMAIN_TEST_FILES = {
    "crates/app/src/tests.rs",
}


def is_domain_exempt(rel):
    if rel in DOMAIN_SOURCES or rel in DOMAIN_TEST_FILES:
        return True
    parts = rel.split("/")
    # Integration test directories: crates/<crate>/tests/**
    return len(parts) >= 3 and parts[0] == "crates" and parts[2] == "tests"


def gate_d2():
    hits = []
    for path in sorted((ROOT / "crates").rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(ROOT).as_posix()
        if is_domain_exempt(rel):
            continue
        suffix = path.suffix
        if suffix not in (".rs", ".toml", ".json"):
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        if suffix == ".rs":
            text = mask_cfg_test_blocks(strip_rust_comments(text))
        elif suffix == ".toml":
            text = strip_toml_comments(text)
        for lineno, line in enumerate(text.splitlines(), 1):
            for match in DOMAIN_RE.finditer(line):
                hits.append(
                    "%s:%d: %s" % (rel, lineno, match.group(1))
                )
    if hits:
        for hit in hits:
            print(hit, file=sys.stderr)
        fail(
            "FAIL: D2 found %d hardcoded placeholder default origin(s) — use "
            "crates/net/src/defaults.rs or crates/telemetry/src/lib.rs" % len(hits)
        )
    else:
        print("ok: D2 placeholder origins live only in their single source of truth")


# --- D3: no SystemTime fallback in secret generation -----------------------

def mask_rust_literals(text):
    """Blank string/char literals (comments already stripped) preserving lines."""
    out = []
    n = len(text)
    i = 0
    while i < n:
        lit_end = skip_rust_literal(text, i)
        if lit_end is not None:
            chunk = text[i:lit_end]
            out.append("".join("\n" if ch == "\n" else " " for ch in chunk))
            i = lit_end
            continue
        out.append(text[i])
        i += 1
    return "".join(out)


def gate_d3():
    store_path = ROOT / "crates/store/src/lib.rs"
    if not store_path.is_file():
        fail("FAIL: D3 crates/store/src/lib.rs is missing")
        return
    text = strip_rust_comments(store_path.read_text(encoding="utf-8"))
    found_generate = False
    problems = []
    offset = 0
    while True:
        m = re.search(r"\bfn\s+([A-Za-z_][A-Za-z0-9_]*)\b", text[offset:])
        if not m:
            break
        name = m.group(1)
        start = offset + m.start()
        offset = offset + m.end()
        if "generate" not in name or "secret" not in name:
            continue
        found_generate = True
        body_info = function_body(text, name, start)
        if body_info is None:
            continue
        body = mask_rust_literals(body_info[0])
        if re.search(r"\bSystemTime\b", body):
            problems.append(
                "crates/store/src/lib.rs: `%s` uses SystemTime — a CSPRNG failure must "
                "fail closed, never fall back to the clock" % name
            )
    if not found_generate:
        problems.append(
            "crates/store/src/lib.rs: no generate*secret* function found — update D3"
        )
    if problems:
        for problem in problems:
            print(problem, file=sys.stderr)
        fail("FAIL: D3 secret generation falls back to SystemTime")
    else:
        print("ok: D3 secret generation never falls back to SystemTime")


# --- D4: no local meshly-core path patch in root Cargo.toml ----------------

def gate_d4():
    cargo_path = ROOT / "Cargo.toml"
    if not cargo_path.is_file():
        fail("FAIL: D4 root Cargo.toml is missing")
        return
    text = strip_toml_comments(cargo_path.read_text(encoding="utf-8"))
    hits = []
    for lineno, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if stripped.startswith("["):
            header = stripped.strip("[]").strip()
            if header.startswith("patch.") and "meshly-core" in header:
                hits.append("Cargo.toml:%d: %s" % (lineno, stripped))
    if hits:
        for hit in hits:
            print(hit, file=sys.stderr)
        fail(
            "FAIL: D4 root Cargo.toml contains a local meshly-core patch — remove it and "
            "pin crates/engine/Cargo.toml to a pushed meshly-core rev"
        )
    else:
        print("ok: D4 root Cargo.toml carries no local meshly-core patch")


# --- D5: NodeID / service-name contracts and single definitions ------------

def gate_d5():
    problems = []
    canonical = "crates/store/src/lib.rs"
    patterns = {
        "NodeID normaliser": re.compile(r"\bfn\s+normalize_node_id\b"),
        "reserved service-name list": re.compile(
            r"\b(?:const|static)\s+[A-Za-z0-9_]*RESERVED[A-Za-z0-9_]*\b"
        ),
    }
    definitions = {label: [] for label in patterns}
    for path in sorted((ROOT / "crates").rglob("*.rs")):
        if not path.is_file():
            continue
        rel = path.relative_to(ROOT).as_posix()
        try:
            text = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        text = mask_cfg_test_blocks(strip_rust_comments(text))
        for label, pattern in patterns.items():
            for match in pattern.finditer(text):
                lineno = text.count("\n", 0, match.start()) + 1
                definitions[label].append("%s:%d" % (rel, lineno))
    for label, hits in definitions.items():
        outside = [hit for hit in hits if not hit.startswith(canonical + ":")]
        if len(hits) != 1 or outside:
            problems.append(
                "%s must be defined exactly once in %s; found: %s"
                % (label, canonical, ", ".join(hits) if hits else "none")
            )

    for rel in (
        "tests/contracts/node-ids.json",
        "tests/contracts/service-names.json",
    ):
        fixture = ROOT / rel
        if not fixture.is_file():
            problems.append("%s is missing" % rel)
            continue
        try:
            content = fixture.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError) as error:
            problems.append("%s cannot be read: %s" % (rel, error))
            continue
        if not content.strip():
            problems.append("%s is empty" % rel)

    if problems:
        for problem in problems:
            print(problem, file=sys.stderr)
        fail(
            "FAIL: D5 NodeID / service-name contract is not single-sourced — keep the "
            "normaliser and reserved list in crates/store/src/lib.rs and the contract "
            "fixtures under tests/contracts"
        )
    else:
        print(
            "ok: D5 NodeID / service-name definitions are single-sourced and "
            "contract fixtures are present"
        )


# --- D6: telemetry request limits come from the shared contract fixture ----

def gate_d6():
    problems = []
    fixture_rel = "tests/contracts/telemetry-limits.json"
    fixture_path = ROOT / fixture_rel
    caps = None
    if not fixture_path.is_file():
        problems.append("%s is missing" % fixture_rel)
    else:
        try:
            content = fixture_path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError) as error:
            problems.append("%s cannot be read: %s" % (fixture_rel, error))
        else:
            if not content.strip():
                problems.append("%s is empty" % fixture_rel)
            else:
                try:
                    data = json.loads(content)
                except ValueError as error:
                    problems.append("%s is not valid JSON: %s" % (fixture_rel, error))
                else:
                    caps = {}
                    for key in (
                        "max_events_per_request",
                        "max_usage_keys_per_event",
                        "max_rows_per_request",
                    ):
                        value = data.get(key)
                        if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
                            problems.append(
                                "%s: %s must be a positive integer" % (fixture_rel, key)
                            )
                        else:
                            caps[key] = value

    telemetry_root = ROOT / "crates" / "telemetry"
    if not telemetry_root.is_dir():
        problems.append("crates/telemetry is missing")
    else:
        source_files = sorted(telemetry_root.rglob("*.rs"))
        loads_fixture = False
        for path in source_files:
            try:
                raw = path.read_text(encoding="utf-8")
            except (UnicodeDecodeError, OSError):
                continue
            if re.search(
                r'include_str!\s*\(\s*"[^"]*tests/contracts/telemetry-limits\.json"',
                raw,
            ):
                loads_fixture = True
        if not loads_fixture:
            problems.append(
                "crates/telemetry does not load tests/contracts/telemetry-limits.json "
                "with include_str!"
            )

        if caps:
            for path in source_files:
                rel = path.relative_to(ROOT).as_posix()
                try:
                    raw = path.read_text(encoding="utf-8")
                except (UnicodeDecodeError, OSError):
                    continue
                text = mask_rust_literals(strip_rust_comments(raw))
                for lineno, line in enumerate(text.splitlines(), 1):
                    lower = line.lower()
                    for key, value in caps.items():
                        number = re.compile(
                            r"(?<![0-9A-Za-z_])%d(?:[ui](?:8|16|32|64|size))?(?![0-9A-Za-z_])"
                            % value,
                            re.IGNORECASE,
                        )
                        if not number.search(line):
                            continue
                        cap_context = re.search(
                            r"(max|limit|cap|chunk|row|event|usage|key)", lower
                        )
                        if cap_context:
                            problems.append(
                                "%s:%d: hard-coded %s value (%s) — read it from %s"
                                % (rel, lineno, key, value, fixture_rel)
                            )

    if problems:
        for problem in problems:
            print(problem, file=sys.stderr)
        fail(
            "FAIL: D6 telemetry limits must come from %s — keep the fixture present, "
            "load it with include_str!, and never duplicate the caps as literals"
            % fixture_rel
        )
    else:
        print(
            "ok: D6 telemetry limits come from %s and carry no hard-coded duplicate"
            % fixture_rel
        )


# --- D7: config-dir SSOT and store-only user-config writes ------------------

def gate_d7():
    problems = []
    config_env_re = re.compile(r'"(APPDATA|XDG_CONFIG_HOME|HOME)"')
    config_hardcoded_re = re.compile(r'Library/Application Support|dirs::config_dir\s*\(')
    write_call_re = re.compile(
        r'\b(?:std::fs|fs)::(?:write|create_dir_all|create_dir|rename|remove_file|remove_dir_all|hard_link|copy|set_permissions)\s*\('
        r'|\b(?:(?:std::)?fs::)?(?:OpenOptions\s*::\s*new|File\s*::\s*create)\s*\('
    )
    # Update artifacts are not user config: the updater stages archives/downloads and installs a
    # binary or .app, and meshly-manifest writes the release manifest the pipeline passes in --out.
    # They are still subject to the config-path ban above.
    write_allowlist = {
        "crates/updater/src/install.rs",
        "crates/updater/src/worker.rs",
        "crates/updater/src/bin/meshly-manifest.rs",
    }

    for path in sorted((ROOT / "crates").rglob("*.rs")):
        rel = path.relative_to(ROOT).as_posix()
        parts = rel.split("/")
        if path.name == "build.rs" or rel == "crates/app/src/tests.rs":
            continue
        if len(parts) >= 3 and parts[0] == "crates" and parts[2] == "tests":
            continue
        try:
            raw = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        text = mask_cfg_test_blocks(strip_rust_comments(raw))
        in_store = rel.startswith("crates/store/src/")
        for lineno, line in enumerate(text.splitlines(), 1):
            if not in_store:
                if config_env_re.search(line) or config_hardcoded_re.search(line):
                    problems.append(
                        "%s:%d: hand-rolled config-directory resolution outside crates/store"
                        % (rel, lineno)
                    )
            if not in_store and rel not in write_allowlist:
                if write_call_re.search(line):
                    problems.append(
                        "%s:%d: filesystem write outside crates/store" % (rel, lineno)
                    )

    if problems:
        for problem in problems:
            print(problem, file=sys.stderr)
        fail(
            "FAIL: D7 config paths and user-config writes must live in crates/store — "
            "resolve the config dir there with dirs::config_dir() and route user file writes "
            "through it (updater install artifacts are the documented write allowlist)"
        )
    else:
        print("ok: D7 config-dir resolution and user-config writes live only in crates/store")


# --- D8: meshly-core dependency surface and retired names ------------------

def gate_d8():
    problems = []
    allowed = {"meshly-core-client", "meshly-core-proto", "meshly-core-config"}
    engine_manifest = ROOT / "crates/engine/Cargo.toml"
    if not engine_manifest.is_file():
        problems.append("crates/engine/Cargo.toml is missing")
    else:
        text = strip_toml_comments(engine_manifest.read_text(encoding="utf-8"))
        for lineno, line in enumerate(text.splitlines(), 1):
            for match in re.finditer(r"\bmeshly-core-[A-Za-z0-9_-]+", line):
                name = match.group(0)
                if name not in allowed:
                    problems.append(
                        "crates/engine/Cargo.toml:%d: meshly-core dependency `%s` is not allowed "
                        "(allowed: %s)" % (lineno, name, ", ".join(sorted(allowed)))
                    )

    for manifest in sorted((ROOT / "crates").glob("*/Cargo.toml")):
        if manifest == engine_manifest:
            continue
        rel = manifest.relative_to(ROOT).as_posix()
        try:
            raw = manifest.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError) as error:
            problems.append("%s cannot be read: %s" % (rel, error))
            continue
        text = strip_toml_comments(raw)
        for lineno, line in enumerate(text.splitlines(), 1):
            for match in re.finditer(r"\bmeshly-core-[A-Za-z0-9_-]+", line):
                problems.append(
                    "%s:%d: only crates/engine/Cargo.toml may name a meshly-core dependency "
                    "(`%s`)" % (rel, lineno, match.group(0))
                )

    banned = ("meshly_core_common", "meshly-core-common", "run_with_")
    try:
        listed = subprocess.run(
            ["git", "ls-files", "-z", "--", "crates"],
            cwd=ROOT,
            check=True,
            capture_output=True,
        )
    except (OSError, subprocess.CalledProcessError) as error:
        problems.append("could not list tracked crates files with git: %s" % error)
        tracked = []
    else:
        tracked = [item for item in listed.stdout.decode("utf-8", "replace").split("\0") if item]

    for rel in sorted(tracked):
        if not (rel.endswith(".rs") or rel.endswith("/Cargo.toml")):
            continue
        path = ROOT / rel
        if not path.is_file():
            continue
        try:
            content = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError) as error:
            problems.append("%s cannot be read: %s" % (rel, error))
            continue
        for lineno, line in enumerate(content.splitlines(), 1):
            for term in banned:
                if term in line:
                    problems.append("%s:%d: retired meshly-core name `%s`" % (rel, lineno, term))

    if problems:
        for problem in problems:
            print(problem, file=sys.stderr)
        fail(
            "FAIL: D8 meshly-core deps live only in crates/engine/Cargo.toml as "
            "client/proto/config and tracked crates sources must not contain "
            "meshly_core_common, meshly-core-common, or run_with_"
        )
    else:
        print(
            "ok: D8 meshly-core deps live only in engine (client/proto/config) and retired "
            "common/run_with_ names are absent"
        )


gate_d1()
gate_d2()
gate_d3()
gate_d4()
gate_d5()
gate_d6()
gate_d7()
gate_d8()

sys.exit(1 if failures else 0)
PY
then
    printf 'check-desktop-arch: ok\n'
else
    printf '\ncheck-desktop-arch: gate(s) failed\n' >&2
    exit 1
fi
