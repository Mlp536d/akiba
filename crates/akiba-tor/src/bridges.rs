//! Bridges: relays that Tor's public list does not show, for networks that block
//! Tor. lyrebird, a separate program launched by arti, disguises the traffic to
//! them.

use std::fmt;
use std::path::PathBuf;

use arti_client::config::BridgeConfigBuilder;

/// How the traffic to a bridge is disguised.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BridgeKind {
    Obfs4,
    Snowflake,
    WebTunnel,
}

impl BridgeKind {
    pub const ALL: [BridgeKind; 3] = [
        BridgeKind::Obfs4,
        BridgeKind::Snowflake,
        BridgeKind::WebTunnel,
    ];

    /// Whether reaching the bridge makes traffic outside Tor, by design: broker,
    /// STUN and WebRTC peers for Snowflake, a DNS lookup for WebTunnel. The
    /// interface must say so.
    pub fn leaves_tor(&self) -> bool {
        match self {
            BridgeKind::Obfs4 => false,
            BridgeKind::Snowflake | BridgeKind::WebTunnel => true,
        }
    }

    /// As in bridge lines and in lyrebird. Written in the profile: never change it.
    pub fn name(&self) -> &'static str {
        match self {
            BridgeKind::Obfs4 => "obfs4",
            BridgeKind::Snowflake => "snowflake",
            BridgeKind::WebTunnel => "webtunnel",
        }
    }

    pub fn from_name(name: &str) -> Option<BridgeKind> {
        BridgeKind::ALL.into_iter().find(|kind| kind.name() == name)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum BridgeError {
    /// Where it should be.
    #[error("lyrebird, the program that reaches bridges, is missing")]
    LyrebirdMissing(PathBuf),
    /// Lines are counted from 1, empty ones included.
    #[error("line {line} is not a bridge of this kind")]
    BadLine { line: usize },
    #[error("no bridge was given")]
    Empty,
}

/// Bridges of one kind: at least one, and only lines arti accepts.
#[derive(Clone, PartialEq, Eq)]
pub struct BridgeConfig {
    kind: BridgeKind,
    lines: Vec<String>,
}

/// Without the lines: a private bridge must stay so.
impl fmt::Debug for BridgeConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BridgeConfig")
            .field("kind", &self.kind)
            .field("lines", &self.lines.len())
            .finish()
    }
}

impl BridgeConfig {
    /// The public bridges that come with Akiba, if there are any of this kind.
    pub fn builtin(kind: BridgeKind) -> Option<BridgeConfig> {
        BridgeConfig::pasted(kind, &builtin(kind).join("\n")).ok()
    }

    /// One bridge per line. All must be of this kind: what the person was told
    /// about it would be wrong for another.
    pub fn pasted(kind: BridgeKind, text: &str) -> Result<BridgeConfig, BridgeError> {
        let mut lines = Vec::new();
        for (i, line) in text.lines().map(str::trim).enumerate() {
            if line.is_empty() {
                continue;
            }
            parse(kind, line).ok_or(BridgeError::BadLine { line: i + 1 })?;
            lines.push(line.to_owned());
        }
        if lines.is_empty() {
            return Err(BridgeError::Empty);
        }
        Ok(BridgeConfig { kind, lines })
    }

    pub fn kind(&self) -> BridgeKind {
        self.kind
    }

    pub fn lines(&self) -> &[String] {
        &self.lines
    }

    pub(crate) fn parsed(&self) -> impl Iterator<Item = BridgeConfigBuilder> {
        self.lines.iter().filter_map(|line| parse(self.kind, line))
    }
}

fn parse(kind: BridgeKind, line: &str) -> Option<BridgeConfigBuilder> {
    let bridge: BridgeConfigBuilder = line.parse().ok()?;
    (bridge.get_transport() == Some(kind.name())).then_some(bridge)
}

/// The public bridges of Tor Browser, to copy from the Tor Project's own list with
/// its version and date. None yet: only pasted bridges work.
pub fn builtin(kind: BridgeKind) -> &'static [&'static str] {
    match kind {
        BridgeKind::Obfs4 | BridgeKind::Snowflake | BridgeKind::WebTunnel => &[],
    }
}

/// Next to the executable, and nowhere else: a program of that name found
/// elsewhere is not ours to run.
pub fn lyrebird_path() -> PathBuf {
    let name = if cfg!(windows) {
        "lyrebird.exe"
    } else {
        "lyrebird"
    };
    // Without a directory, the path is relative and never used (see `start`).
    std::env::current_exe()
        .ok()
        .and_then(|exe| Some(exe.parent()?.join(name)))
        .unwrap_or_else(|| PathBuf::from(name))
}
