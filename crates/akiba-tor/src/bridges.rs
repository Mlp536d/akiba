//! Bridges: relays that Tor's public list does not show, for networks that block
//! Tor. lyrebird, a separate program launched by Akiba (see `lyrebird.rs`),
//! disguises the traffic to them.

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

/// The public bridges of Tor Browser, copied on 24/12/2026 from `pt_config.json` in
/// the Tor Expert Bundle 16.0.4 (Windows x86_64, signature checked). It has no
/// WebTunnel bridge: those must be pasted. To refresh with each Tor Browser
/// release that changes them.
pub fn builtin(kind: BridgeKind) -> &'static [&'static str] {
    match kind {
        BridgeKind::Obfs4 => BUILTIN_OBFS4,
        BridgeKind::Snowflake => BUILTIN_SNOWFLAKE,
        BridgeKind::WebTunnel => &[],
    }
}

const BUILTIN_OBFS4: &[&str] = &[
    "obfs4 37.218.245.14:38224 D9A82D2F9C2F65A18407B1D2B764F130847F8B5D cert=bjRaMrr1BRiAW8IE9U5z27fQaYgOhX1UCmOpg2pFpoMvo6ZgQMzLsaTzzQNTlm7hNcb+Sg iat-mode=0",
    "obfs4 209.148.46.65:443 74FAD13168806246602538555B5521A0383A1875 cert=ssH+9rP8dG2NLDN2XuFw63hIO/9MNNinLmxQDpVa+7kTOa9/m+tGWT1SmSYpQ9uTBGa6Hw iat-mode=0",
    "obfs4 146.57.248.225:22 10A6CD36A537FCE513A322361547444B393989F0 cert=K1gDtDAIcUfeLqbstggjIw2rtgIKqdIhUlHp82XRqNSq/mtAjp1BIC9vHKJ2FAEpGssTPw iat-mode=0",
    "obfs4 45.145.95.6:27015 C5B7CD6946FF10C5B3E89691A7D3F2C122D2117C cert=TD7PbUO0/0k6xYHMPW3vJxICfkMZNdkRrb63Zhl5j9dW3iRGiCx0A7mPhe5T2EDzQ35+Zw iat-mode=0",
    "obfs4 51.222.13.177:80 5EDAC3B810E12B01F6FD8050D2FD3E277B289A08 cert=2uplIpLQ0q9+0qMFrK5pkaYRDOe460LL9WHBvatgkuRr/SL31wBOEupaMMJ6koRE6Ld0ew iat-mode=0",
    "obfs4 212.83.43.95:443 BFE712113A72899AD685764B211FACD30FF52C31 cert=ayq0XzCwhpdysn5o0EyDUbmSOx3X/oTEbzDMvczHOdBJKlvIdHHLJGkZARtT4dcBFArPPg iat-mode=1",
    "obfs4 212.83.43.74:443 39562501228A4D5E27FCA4C0C81A01EE23AE3EE4 cert=PBwr+S8JTVZo6MPdHnkTwXJPILWADLqfMGoVvhZClMq/Urndyd42BwX9YFJHZnBB3H0XCw iat-mode=1",
];

// The addresses are placeholders (192.0.2.0/24): the broker, reached through the
// CDN in `url` and `fronts`, picks the real one.
const BUILTIN_SNOWFLAKE: &[&str] = &[
    "snowflake 192.0.2.3:80 2B280B23E1107BB62ABFC40DDCC8824814F80A72 fingerprint=2B280B23E1107BB62ABFC40DDCC8824814F80A72 url=https://1098762253.rsc.cdn77.org/ fronts=app.datapacket.com,www.datapacket.com ice=stun:stun.epygi.com:3478,stun:stun.uls.co.za:3478,stun:stun.voipgate.com:3478,stun:stun.mixvoip.com:3478,stun:stun.telnyx.com:3478,stun:stun.hot-chilli.net:3478,stun:stun.fitauto.ru:3478,stun:stun.m-online.net:3478 utls-imitate=hellorandomizedalpn",
    "snowflake 192.0.2.4:80 8838024498816A039FCBBAB14E6F40A0843051FA fingerprint=8838024498816A039FCBBAB14E6F40A0843051FA url=https://1098762253.rsc.cdn77.org/ fronts=app.datapacket.com,www.datapacket.com ice=stun:stun.epygi.com:3478,stun:stun.uls.co.za:3478,stun:stun.voipgate.com:3478,stun:stun.mixvoip.com:3478,stun:stun.telnyx.com:3478,stun:stun.hot-chilli.net:3478,stun:stun.fitauto.ru:3478,stun:stun.m-online.net:3478 utls-imitate=hellorandomizedalpn",
];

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
