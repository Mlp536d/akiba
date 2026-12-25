//! Repository rules that code review alone would miss, checked on every `cargo test`.
//!
//! Each failure names the file and the line, so a broken rule is fixed where it is.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn rel(path: &Path) -> String {
    path.strip_prefix(repo_root())
        .unwrap_or(path)
        .display()
        .to_string()
        .replace('\\', "/")
}

fn read(path: &Path) -> String {
    fs::read_to_string(path).unwrap_or_else(|e| panic!("cannot read {}: {e}", rel(path)))
}

/// Files under `dir` whose name satisfies `keep`, skipping build output and hidden directories.
fn files(dir: &Path, keep: &dyn Fn(&Path) -> bool) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let Ok(entries) = fs::read_dir(dir) else {
        return out;
    };
    for entry in entries {
        let path = entry.expect("readable directory entry").path();
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if path.is_dir() {
            if name != "target" && !name.starts_with('.') {
                out.extend(files(&path, keep));
            }
        } else if keep(&path) {
            out.push(path);
        }
    }
    out.sort();
    out
}

fn has_ext(ext: &'static str) -> impl Fn(&Path) -> bool {
    move |p: &Path| p.extension().and_then(|e| e.to_str()) == Some(ext)
}

fn crate_dirs() -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = fs::read_dir(repo_root().join("crates"))
        .expect("crates directory")
        .map(|e| e.expect("crate entry").path())
        .filter(|p| p.join("Cargo.toml").is_file())
        .collect();
    dirs.sort();
    dirs
}

fn fail(violations: Vec<String>, rule: &str) {
    assert!(violations.is_empty(), "{rule}:\n{}", violations.join("\n"));
}

/// Rust line without its `//` comment (a `//` inside a string only hides the rest of the line).
fn rust_code(line: &str) -> &str {
    line.find("//").map_or(line, |i| &line[..i])
}

/// TOML line without its `#` comment, ignoring `#` inside double-quoted strings.
fn toml_code(line: &str) -> &str {
    let mut in_string = false;
    let mut escaped = false;
    for (i, c) in line.char_indices() {
        match c {
            '\\' if in_string && !escaped => {
                escaped = true;
                continue;
            }
            '"' if !escaped => in_string = !in_string,
            '#' if !in_string => return &line[..i],
            _ => {}
        }
        escaped = false;
    }
    line
}

fn is_ident_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

/// True when `word` appears in `code` as a whole Rust identifier.
fn has_word(code: &str, word: &str) -> bool {
    code.match_indices(word).any(|(i, _)| {
        let before = code[..i].chars().next_back();
        let after = code[i + word.len()..].chars().next();
        !before.is_some_and(is_ident_char) && !after.is_some_and(is_ident_char)
    })
}

/// True when the line lowers the `unsafe_code` lint below `deny` (`allow`, `expect` or `warn`).
fn relaxes_unsafe_lint(code: &str) -> bool {
    let compact: String = code.chars().filter(|c| !c.is_whitespace()).collect();
    compact.match_indices("unsafe_code").any(|(i, _)| {
        let head = &compact[..i];
        let Some(open) = head.rfind('(') else {
            return false;
        };
        let level = head[..open]
            .rsplit(|c: char| !is_ident_char(c))
            .next()
            .unwrap_or("");
        matches!(level, "allow" | "expect" | "warn")
    })
}

const GENERATED_UI_CRATE: &str = "akiba-ui-generated";

#[test]
fn no_unsafe_in_handwritten_code() {
    let root = repo_root();
    let mut violations = Vec::new();

    let mut sources = Vec::new();
    for dir in crate_dirs() {
        if dir.file_name().is_some_and(|n| n == "akiba-policy") {
            continue;
        }
        sources.extend(files(&dir.join("src"), &has_ext("rs")));
        sources.extend(files(&dir.join("tests"), &has_ext("rs")));
        let build = dir.join("build.rs");
        if build.is_file() {
            sources.push(build);
        }
    }
    sources.extend(files(&root.join("fuzz/fuzz_targets"), &has_ext("rs")));

    let generated_lib = root
        .join("crates")
        .join(GENERATED_UI_CRATE)
        .join("src/lib.rs");
    for path in sources {
        let text = read(&path);
        let is_generated_lib = path == generated_lib;
        for (n, line) in text.lines().enumerate() {
            let code = rust_code(line).trim();
            if is_generated_lib {
                let allowed = code.is_empty()
                    || code == "slint::include_modules!();"
                    || (code.starts_with("pub use ") && code.ends_with(';'));
                if !allowed {
                    violations.push(format!(
                        "{}:{}: only `slint::include_modules!();` and `pub use` lines belong here",
                        rel(&path),
                        n + 1
                    ));
                }
                continue;
            }
            if has_word(code, "unsafe") {
                violations.push(format!("{}:{}: `unsafe` needs an ADR", rel(&path), n + 1));
            }
            if relaxes_unsafe_lint(code) {
                violations.push(format!(
                    "{}:{}: the `unsafe_code` lint must not be relaxed",
                    rel(&path),
                    n + 1
                ));
            }
        }
    }

    let workspace = read(&root.join("Cargo.toml"));
    let forbids = workspace
        .lines()
        .map(|l| toml_code(l).replace(' ', ""))
        .any(|l| l == "unsafe_code=\"forbid\"");
    if !forbids {
        violations.push("Cargo.toml: workspace lint `unsafe_code = \"forbid\"` is missing".into());
    }

    for dir in crate_dirs() {
        let manifest = dir.join("Cargo.toml");
        let lines: Vec<String> = read(&manifest)
            .lines()
            .map(|l| toml_code(l).replace(' ', ""))
            .collect();
        let is_generated = dir.file_name().is_some_and(|n| n == GENERATED_UI_CRATE);
        let ok = if is_generated {
            lines.iter().any(|l| l == "[lints.rust]")
                && lines.iter().any(|l| l == "unsafe_code=\"deny\"")
        } else {
            lines
                .iter()
                .position(|l| l == "[lints]")
                .is_some_and(|i| lines.get(i + 1).is_some_and(|l| l == "workspace=true"))
        };
        if !ok {
            let expected = if is_generated {
                "`[lints.rust]` with `unsafe_code = \"deny\"`"
            } else {
                "`[lints]` followed by `workspace = true`"
            };
            violations.push(format!("{}: expected {expected}", rel(&manifest)));
        }
    }

    fail(violations, "unsafe code rules (CLAUDE.md rule 8, ADR 0013)");
}

/// RUSTSEC ids found in the code part of each line, with the line number.
fn advisory_ids(text: &str) -> Vec<(usize, String, String)> {
    let mut out = Vec::new();
    for (n, line) in text.lines().enumerate() {
        let code = toml_code(line);
        let mut rest = code;
        while let Some(i) = rest.find("RUSTSEC-") {
            let candidate: String = rest[i..].chars().take(17).collect();
            let digits = candidate.as_bytes();
            let well_formed = candidate.len() == 17
                && digits[8..12].iter().all(u8::is_ascii_digit)
                && digits[12] == b'-'
                && digits[13..17].iter().all(u8::is_ascii_digit);
            if well_formed {
                out.push((n + 1, candidate, code.to_string()));
            }
            rest = &rest[i + 8..];
        }
    }
    out
}

fn has_reason(code: &str) -> bool {
    let compact: String = code.chars().filter(|c| !c.is_whitespace()).collect();
    compact
        .find("reason=\"")
        .is_some_and(|i| !compact[i + 8..].starts_with('"'))
}

#[test]
fn advisory_ignores_match() {
    let root = repo_root();
    let deny_path = root.join("deny.toml");
    let audit_path = root.join(".cargo/audit.toml");
    let deny = advisory_ids(&read(&deny_path));
    let audit = advisory_ids(&read(&audit_path));
    let mut violations = Vec::new();

    for (line, id, code) in &deny {
        if !has_reason(code) {
            violations.push(format!("{}:{line}: {id} has no reason", rel(&deny_path)));
        }
    }
    let deny_ids: BTreeSet<&str> = deny.iter().map(|(_, id, _)| id.as_str()).collect();
    let audit_ids: BTreeSet<&str> = audit.iter().map(|(_, id, _)| id.as_str()).collect();
    for (line, id, _) in &deny {
        if !audit_ids.contains(id.as_str()) {
            violations.push(format!(
                "{}:{line}: {id} is missing from {}",
                rel(&deny_path),
                rel(&audit_path)
            ));
        }
    }
    for (line, id, _) in &audit {
        if !deny_ids.contains(id.as_str()) {
            violations.push(format!(
                "{}:{line}: {id} is missing from {}",
                rel(&audit_path),
                rel(&deny_path)
            ));
        }
    }

    fail(
        violations,
        "ignored advisories must match in deny.toml and .cargo/audit.toml",
    );
}

#[test]
fn panic_strategy_stays_unwind() {
    let root = repo_root();
    let mut manifests = vec![root.join("Cargo.toml"), root.join("fuzz/Cargo.toml")];
    manifests.extend(crate_dirs().into_iter().map(|d| d.join("Cargo.toml")));
    manifests.push(root.join(".cargo/config.toml"));
    let mut violations = Vec::new();
    for path in manifests.into_iter().filter(|p| p.is_file()) {
        for (n, line) in read(&path).lines().enumerate() {
            let compact: String = toml_code(line)
                .chars()
                .filter(|c| !c.is_whitespace())
                .collect();
            if compact.contains("panic=\"abort\"") || compact.contains("panic=abort") {
                violations.push(format!(
                    "{}:{}: panic must stay `unwind`",
                    rel(&path),
                    n + 1
                ));
            }
        }
    }
    fail(
        violations,
        "akiba-mls turns panics into errors with catch_unwind",
    );
}

/// Shipped `.slint` files. The spikes are throwaway, outside the workspace, and keep
/// deliberate test fixtures (such as `@markdown("**x**")`), so they are not scanned.
fn slint_files() -> Vec<PathBuf> {
    files(&repo_root().join("crates"), &has_ext("slint"))
}

#[test]
fn slint_never_opens_urls() {
    let mut violations = Vec::new();
    for path in slint_files() {
        for (n, line) in read(&path).lines().enumerate() {
            if line.contains("open-url") {
                violations.push(format!("{}:{}: links are not clickable", rel(&path), n + 1));
            }
        }
    }
    fail(
        violations,
        "no Platform.open-url (CLAUDE.md rule 5, docs/securite.md)",
    );
}

/// True for `"\{name}"` or `"_\{name}_"`, where name is a Slint identifier or a dotted path.
fn is_raw_interpolation(arg: &str) -> bool {
    let inner = arg
        .strip_prefix("\"_\\{")
        .and_then(|s| s.strip_suffix("}_\""))
        .or_else(|| {
            arg.strip_prefix("\"\\{")
                .and_then(|s| s.strip_suffix("}\""))
        });
    inner.is_some_and(|path| {
        !path.is_empty()
            && path.split('.').all(|part| {
                part.chars()
                    .next()
                    .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
                    && part
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
            })
    })
}

#[test]
fn slint_markdown_only_wraps_interpolations() {
    let mut violations = Vec::new();
    for path in slint_files() {
        for (n, line) in read(&path).lines().enumerate() {
            let mut rest = line;
            while let Some(i) = rest.find("@markdown(") {
                let after = &rest[i + "@markdown(".len()..];
                let arg = after.find(')').map(|j| after[..j].trim());
                if !arg.is_some_and(is_raw_interpolation) {
                    violations.push(format!(
                        "{}:{}: @markdown must only wrap \"\\{{text}}\" or \"_\\{{text}}_\"",
                        rel(&path),
                        n + 1
                    ));
                }
                rest = after;
            }
        }
    }
    fail(
        violations,
        "message text is always drawn raw (CLAUDE.md rule 5)",
    );
}

#[test]
fn docs_use_plain_hyphens() {
    let root = repo_root();
    let mut docs = Vec::new();
    for dir in ["docs", "assets", "crates"] {
        docs.extend(files(&root.join(dir), &has_ext("md")));
    }
    docs.extend(["README.md", "CLAUDE.md"].map(|f| root.join(f)));
    let mut violations = Vec::new();
    for path in docs.into_iter().filter(|p| p.is_file()) {
        for (n, line) in read(&path).lines().enumerate() {
            if line.contains(['\u{2013}', '\u{2014}']) {
                violations.push(format!("{}:{}: use \"-\"", rel(&path), n + 1));
            }
        }
    }
    fail(
        violations,
        "French documents never use en or em dashes (CLAUDE.md)",
    );
}

/// The crate that may open connections (ADR 0002, 0011).
const NETWORK_CRATE: &str = "akiba-tor";

/// Types and libraries that reach the network without going through Tor.
const NETWORK_NAMES: [&str; 9] = [
    "TcpStream",
    "TcpListener",
    "TcpSocket",
    "UdpSocket",
    "ToSocketAddrs",
    "lookup_host",
    "reqwest",
    "hyper",
    "arti_client",
];

#[test]
fn only_akiba_tor_opens_connections() {
    let root = repo_root();
    let mut violations = Vec::new();
    // This crate names them to forbid them.
    let outside: Vec<PathBuf> = crate_dirs()
        .into_iter()
        .filter(|d| {
            !d.file_name()
                .is_some_and(|n| n == NETWORK_CRATE || n == "akiba-policy")
        })
        .collect();

    let mut sources = files(&root.join("fuzz/fuzz_targets"), &has_ext("rs"));
    for dir in &outside {
        sources.extend(files(dir, &has_ext("rs")));
    }
    for path in sources {
        for (n, line) in read(&path).lines().enumerate() {
            let code = rust_code(line);
            for name in NETWORK_NAMES {
                if has_word(code, name) {
                    violations.push(format!(
                        "{}:{}: `{name}` belongs in {NETWORK_CRATE}",
                        rel(&path),
                        n + 1
                    ));
                }
            }
        }
    }

    let mut manifests = vec![root.join("fuzz/Cargo.toml")];
    manifests.extend(outside.iter().map(|d| d.join("Cargo.toml")));
    for path in manifests {
        for (n, line) in read(&path).lines().enumerate() {
            let code = toml_code(line);
            for name in ["reqwest", "hyper", "arti-client"] {
                if code.contains(name) {
                    violations.push(format!(
                        "{}:{}: `{name}` belongs in {NETWORK_CRATE}",
                        rel(&path),
                        n + 1
                    ));
                }
            }
        }
    }

    fail(
        violations,
        "only akiba-tor opens connections (CLAUDE.md rule 1)",
    );
}

#[test]
fn helpers_recognise_what_they_must() {
    assert!(has_word("unsafe { x }", "unsafe"));
    assert!(has_word("pub unsafe fn f()", "unsafe"));
    assert!(!has_word("#![forbid(unsafe_code)]", "unsafe"));
    assert!(!has_word("let not_unsafe = 1;", "unsafe"));
    assert!(relaxes_unsafe_lint("#[allow(unsafe_code)]"));
    assert!(relaxes_unsafe_lint("#![allow(dead_code, unsafe_code)]"));
    assert!(relaxes_unsafe_lint("#[expect( unsafe_code )]"));
    assert!(relaxes_unsafe_lint("#![warn(unsafe_code)]"));
    assert!(!relaxes_unsafe_lint("#![forbid(unsafe_code)]"));
    assert!(!relaxes_unsafe_lint("#![deny(unsafe_code)]"));
    assert!(is_raw_interpolation("\"\\{text}\""));
    assert!(is_raw_interpolation("\"_\\{root.text}_\""));
    assert!(!is_raw_interpolation("\"**\\{text}**\""));
    assert!(!is_raw_interpolation("\"**x**\""));
    assert!(!is_raw_interpolation("\"\\{a} \\{b}\""));
    assert_eq!(toml_code("ignore = [] # comment"), "ignore = [] ");
    assert_eq!(toml_code("reason = \"a # b\""), "reason = \"a # b\"");
    assert!(has_reason(
        "{ id = \"RUSTSEC-2023-0071\", reason = \"only verifies\" }"
    ));
    assert!(!has_reason("{ id = \"RUSTSEC-2023-0071\", reason = \"\" }"));
    assert!(!has_reason("\"RUSTSEC-2023-0071\","));
    assert_eq!(
        advisory_ids("ignore = [\"RUSTSEC-2023-0071\"] # RUSTSEC-2020-0001").len(),
        1
    );
}
