# Akiba plan 1 - Socle : identité, messages signés, base chiffrée, éphémère 12 h

> **Pour les agents :** sous-skill requise : superpowers:subagent-driven-development ou superpowers:executing-plans, tâche par tâche. Les étapes se cochent (`- [ ]`).

**Objectif :** poser le workspace Cargo et les briques locales d'Akiba, sans réseau : identité Ed25519 et empreinte courte, message signé par son auteur, base redb chiffrée enregistrement par enregistrement, profil protégé par mot de passe, messages éphémères en mémoire purgés à 12 h, journal des messages permanents.

**Architecture :** trois crates. `akiba-proto` (types et format binaire, sans entrée-sortie), `akiba-store` (base chiffrée et profil), `akiba-messages` (horloge, éphémère, permanent). Dépendances à sens unique : `akiba-messages` → `akiba-store` → `akiba-proto`.

**Stack :** Rust 1.100.1, édition 2024, ed25519-dalek, sha2, hmac, hkdf, argon2, chacha20poly1305 (XChaCha20-Poly1305), redb, serde, postcard, zeroize, getrandom, thiserror. Tests : proptest, tempfile.

**Conception :** [2026-12-18-akiba-conception.md](../specs/2026-12-18-akiba-conception.md), sections 5.5, 5.10, 6.1, 6.4 et 6.5. ADR 0004 et 0009. [Sécurité](../../securite.md), « Profil local » et « Messages éphémères et permanents ».

## Contraintes globales

- Code, identifiants, commentaires et commits en anglais. Documents en français, sans tiret demi-cadratin ni cadratin.
- « Un message éphémère n'est jamais écrit sur disque. »
- « Aucune primitive maison. » Seulement les bibliothèques validées par ADR (0003, 0008, 0009).
- « `unsafe` : interdit sans ADR » : `unsafe_code = "forbid"` dans les lints du workspace.
- « Pas de nouvelle dépendance sans `cargo deny`, `cargo audit` et une justification » : une ligne par crate dans `docs/dependances.md`.
- « `zeroize` sur les secrets, aucun contenu de message dans les logs » : les `Debug` des secrets et des textes de message n'affichent rien de sensible.
- « Un numéro de version de protocole dans chaque message réseau » : `PROTOCOL_VERSION = 1`.
- Texte : « 4 Ko de texte au plus par message », soit 4 096 octets UTF-8.
- Éphémère : « purgé 12 h après l'envoi ». Dates refusées : « plus de 5 min dans le futur, ou plus de 12 h dans le passé ».
- Empreinte courte : « 8 caractères hexadécimaux ».
- Mode par défaut : éphémère.
- Aléa : uniquement `getrandom` (aléa du système).
- Versions des crates : la dernière version stable au moment du `cargo add`.
- Tests : pseudos inventés (kenji, lina, noor, sam, yuki), jamais le nom du porteur.

## Décisions de ce plan (mes choix, laissés au constructeur par la conception)

- **Empreinte** : les 4 premiers octets de `SHA-256("akiba/fingerprint/v1" ‖ clé publique)`, affichés en 8 caractères hexadécimaux minuscules. Les commandes acceptent un préfixe unique de 4 à 8 caractères. La conception montre `kenji#a3f9` (4 caractères) : l'affichage utilisera les 8, la saisie accepte 4.
- **Pseudo** : 1 à 24 caractères, lettres et chiffres Unicode, `_` et `-`. Interdits : espaces, `#`, `~`, `@`, caractères de contrôle.
- **Mot de passe** : 8 caractères au moins (l'indicateur de robustesse viendra avec l'interface).
- **Argon2id du profil** : 128 Mio, 3 passes, 1 fil. Paramètres enregistrés dans la base, donc modifiables plus tard.
- **Chiffrement des enregistrements** : XChaCha20-Poly1305 (nonce aléatoire de 24 octets), crate RustCrypto `chacha20poly1305`. Sous-clés par HKDF-SHA256, clés d'enregistrement par HMAC-SHA256.
- **Paliers de taille** : 256, 1 024, 4 096, 16 384 et 65 536 octets, puis multiples de 65 536. 16 Mio au plus par valeur.
- **Une seule instance par profil** : fichier verrou (`File::try_lock` de la bibliothèque standard).
- **Durée de vie de l'éphémère** : le message expire à la première de deux échéances, l'échéance monotone fixée à l'insertion (un recul de l'heure système ne la prolonge pas) et l'échéance murale `sent_at + 12 h` (l'horloge monotone ne compte pas la mise en veille sous Linux et macOS, une veille ressemble à un saut en avant de l'heure).

## Points d'attention (Review Focus)

1. **Fichier de profil tronqué ou abîmé** (disque plein, copie interrompue) : erreur « Corrupted » distincte de « WrongPassword », jamais de panique. Tests en tâche 5.
2. **Akiba lancé deux fois sur le même profil** : la deuxième instance reçoit « AlreadyOpen ». Test en tâche 5.
3. **Heure système modifiée après la réception d'un éphémère** (retour en arrière, fuseau, réglage manuel) : le message disparaît quand même 12 h après l'envoi, pas plus tard. Tests en tâche 7.
4. **Texte multi-octets à la limite** (`€`, emojis, japonais) : la limite compte les octets, un texte trop long est refusé et jamais tronqué au milieu d'un caractère. Test en tâche 3.
5. **Un `{:?}` oublié dans un futur log** : ni clé secrète ni texte de message n'apparaissent. Tests en tâches 2, 3 et 4.

## Prérequis (avant la tâche 1)

- [ ] Initialiser le dépôt et faire le premier commit de l'existant (`.superpowers/` est ignoré) :

```bash
git init -b main
git add -A
git commit -m "docs: project framing, approved design and ADRs"
```

- [ ] Créer l'espace de travail isolé avec superpowers:using-git-worktrees (branche `phase-1-socle`).
- [ ] Installer les outils : `cargo install --locked cargo-deny cargo-audit`.

---

### Task 1: Workspace, lints, CI, registre des dépendances

**Fichiers :**
- Créer : `Cargo.toml`, `rust-toolchain.toml`, `deny.toml`, `.github/workflows/ci.yml`, `docs/dependances.md`
- Créer : `crates/akiba-proto/Cargo.toml`, `crates/akiba-proto/src/lib.rs`, et de même pour `akiba-store` et `akiba-messages`
- Supprimer : `src/.gitkeep`, `tests/.gitkeep` (et les dossiers vides)

**Interfaces :**
- Produit : trois crates vides qui compilent, `akiba_proto::PROTOCOL_VERSION: u16 = 1`.

- [ ] **Étape 1 : workspace**. `Cargo.toml` : `[workspace]` avec `resolver = "3"`, `members = ["crates/*"]`. `[workspace.package]` : `edition = "2024"`, `publish = false`. `[workspace.lints.rust]` : `unsafe_code = "forbid"`. Chaque crate : `[lints] workspace = true`. `rust-toolchain.toml` : `channel = "1.100.1"`, composants `rustfmt` et `clippy`.
- [ ] **Étape 2 : vérifier que `unsafe` est refusé**. Ajouter temporairement `pub fn probe() { unsafe {} }` dans `crates/akiba-proto/src/lib.rs`.

Run : `cargo build -p akiba-proto`
Attendu : échec, « usage of an `unsafe` block ». Retirer la fonction.

- [ ] **Étape 3 : `deny.toml`**. Licences autorisées : MIT, Apache-2.0, Apache-2.0 WITH LLVM-exception, BSD-2-Clause, BSD-3-Clause, ISC, Unicode-3.0, Zlib, CC0-1.0. Crates privées ignorées (`private.ignore = true`). Avis de sécurité : refuser les vulnérabilités et les versions retirées. Sources : crates.io uniquement. Doublons de versions : avertissement.
- [ ] **Étape 4 : CI** (`.github/workflows/ci.yml`, inerte tant qu'aucun dépôt distant n'existe). Tâche `lint` sous Ubuntu : `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo deny check`, `cargo audit`. Tâche `test` sur Windows, macOS et Ubuntu : `cargo test --workspace --locked`.
- [ ] **Étape 5 : `docs/dependances.md`** : un tableau « Crate | Rôle | Justification | ADR », vide pour l'instant. Chaque tâche suivante y ajoute les crates qu'elle introduit.
- [ ] **Étape 6 : tout vérifier**

Run : `cargo build --workspace && cargo test --workspace && cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo deny check && cargo audit`
Attendu : tout passe, 0 test.

- [ ] **Étape 7 : commit**

```bash
git add Cargo.toml Cargo.lock rust-toolchain.toml deny.toml .github crates docs/dependances.md
git rm -q src/.gitkeep tests/.gitkeep
git commit -m "build: cargo workspace, lints, CI and dependency policy"
```

### Task 2: Identité, empreinte courte, pseudo

**Fichiers :**
- Créer : `crates/akiba-proto/src/identity.rs`
- Modifier : `crates/akiba-proto/src/lib.rs` (`pub mod identity;`), `docs/dependances.md`
- Test : `crates/akiba-proto/tests/identity.rs`

**Interfaces :**
- Produit :
  - `Identity::generate() -> Identity`, `Identity::from_secret_bytes(&[u8; 32]) -> Identity`, `Identity::secret_bytes(&self) -> Zeroizing<[u8; 32]>`, `Identity::public(&self) -> PublicIdentity`, `Identity::sign(&self, domain: &[u8], message: &[u8]) -> [u8; 64]`. Pas de `Clone`.
  - `PublicIdentity` (`Copy`, `Eq`, `Hash`) : `to_bytes(&self) -> [u8; 32]`, `from_bytes(&[u8; 32]) -> Result<PublicIdentity, IdentityError>`, `fingerprint(&self) -> Fingerprint`, `verify(&self, domain: &[u8], message: &[u8], signature: &[u8; 64]) -> Result<(), IdentityError>`.
  - `Fingerprint` (`Copy`, `Eq`, `Display` en 8 caractères hexadécimaux minuscules) : `matches_prefix(&self, prefix: &str) -> Result<bool, FingerprintError>`.
  - `Nick` (`Clone`, `Eq`, `Display`) : `Nick::parse(&str) -> Result<Nick, NickError>`, `as_str(&self) -> &str`.
  - `IdentityError { InvalidKey, WeakKey, BadSignature }`, `FingerprintError { BadLength, NotHex }`, `NickError { Empty, TooLong, ForbiddenChar(char) }`.

- [ ] **Étape 1 : tests**

```rust
use akiba_proto::identity::{Identity, IdentityError, Nick, PublicIdentity};
use sha2::{Digest, Sha256};

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn fingerprint_is_first_4_bytes_of_domain_separated_sha256() {
    let id = Identity::from_secret_bytes(&[7u8; 32]);
    let mut h = Sha256::new();
    h.update(b"akiba/fingerprint/v1");
    h.update(id.public().to_bytes());
    let expected = hex(&h.finalize()[..4]);
    assert_eq!(id.public().fingerprint().to_string(), expected);
    assert_eq!(expected.len(), 8);
}

#[test]
fn fingerprint_prefix_accepts_4_to_8_hex_chars() {
    let fp = Identity::from_secret_bytes(&[7u8; 32]).public().fingerprint();
    let s = fp.to_string();
    assert!(fp.matches_prefix(&s[..4]).unwrap());
    assert!(fp.matches_prefix(&s).unwrap());
    assert!(fp.matches_prefix(&s.to_uppercase()).unwrap());
    assert!(fp.matches_prefix(&s[..3]).is_err());
    assert!(fp.matches_prefix(&format!("{s}0")).is_err());
    assert!(fp.matches_prefix("zzzz").is_err());
}

#[test]
fn signature_is_bound_to_domain_and_message() {
    let id = Identity::generate();
    let sig = id.sign(b"akiba/test", b"hello");
    let pk = id.public();
    assert!(pk.verify(b"akiba/test", b"hello", &sig).is_ok());
    assert!(matches!(pk.verify(b"akiba/other", b"hello", &sig), Err(IdentityError::BadSignature)));
    assert!(matches!(pk.verify(b"akiba/test", b"hellO", &sig), Err(IdentityError::BadSignature)));
}

#[test]
fn small_order_public_key_is_rejected() {
    let mut neutral = [0u8; 32];
    neutral[0] = 1;
    assert!(matches!(PublicIdentity::from_bytes(&neutral), Err(IdentityError::WeakKey)));
}

#[test]
fn secret_bytes_roundtrip() {
    let id = Identity::generate();
    let again = Identity::from_secret_bytes(&id.secret_bytes());
    assert_eq!(id.public(), again.public());
}

#[test]
fn debug_never_prints_the_secret() {
    let id = Identity::from_secret_bytes(&[0xAB; 32]);
    let d = format!("{id:?}");
    assert!(!d.contains("abababab") && !d.contains("171, 171"));
    assert!(d.contains(&id.public().fingerprint().to_string()));
}

#[test]
fn nick_rules() {
    let longest = "a".repeat(24);
    for ok in ["kenji", "ñandú", "noor-x", "yuki_2", "大樹", longest.as_str()] {
        assert!(Nick::parse(ok).is_ok(), "{ok}");
    }
    let too_long = "a".repeat(25);
    for bad in ["", "a b", "kenji#a3f9", "@lina", "~sam", "tab\tx", too_long.as_str()] {
        assert!(Nick::parse(bad).is_err(), "{bad}");
    }
}
```

- [ ] **Étape 2 : lancer les tests**

Run : `cargo test -p akiba-proto --test identity`
Attendu : échec de compilation, module `identity` introuvable.

- [ ] **Étape 3 : implémenter `identity.rs`**. `cargo add -p akiba-proto ed25519-dalek --features zeroize`, `cargo add -p akiba-proto sha2 zeroize getrandom thiserror`. Les tests d'intégration voient déjà `sha2`.
  - `generate` tire 32 octets avec `getrandom`, puis `from_secret_bytes`.
  - Octets signés : `[domain.len() as u8] ‖ domain ‖ message` (domaine de 255 octets au plus, `assert!` sinon). Vérification avec `verify_strict`.
  - `from_bytes` : clé non décompressable → `InvalidKey`, clé d'ordre faible (`is_weak`) → `WeakKey`.
  - `Debug` d'`Identity` : `Identity(<empreinte>)`. `Debug` de `PublicIdentity` : `PublicIdentity(<empreinte>)`.
  - `Nick::parse` : longueur en caractères (`chars().count()`), puis chaque caractère `is_alphanumeric()`, `_` ou `-`.
- [ ] **Étape 4 : lancer les tests**

Run : `cargo test -p akiba-proto --test identity`
Attendu : 7 tests passent.

- [ ] **Étape 5 : registre**. Ajouter à `docs/dependances.md` : ed25519-dalek (identité et signatures, ADR 0003), sha2 (empreintes, ADR 0009 et 0012), zeroize (effacement des secrets, CLAUDE.md règle 3), getrandom (aléa du système), thiserror (types d'erreur). Lancer `cargo deny check && cargo audit`.
- [ ] **Étape 6 : commit**

```bash
git add crates/akiba-proto docs/dependances.md Cargo.lock
git commit -m "feat(proto): identity keys, short fingerprint and nick rules"
```

### Task 3: Message signé par son auteur et format binaire

**Fichiers :**
- Créer : `crates/akiba-proto/src/message.rs`, `crates/akiba-proto/src/wire.rs`
- Modifier : `crates/akiba-proto/src/lib.rs`, `crates/akiba-proto/src/identity.rs` (serde de `PublicIdentity`), `docs/dependances.md`
- Test : `crates/akiba-proto/tests/message.rs`

**Interfaces :**
- Consomme : `Identity`, `PublicIdentity` (tâche 2).
- Produit :
  - `Timestamp(pub u64)` (millisecondes depuis l'époque Unix, `Copy`, `Ord`), `RoomId(pub [u8; 32])`, `MessageId(pub [u8; 16])` avec `MessageId::random() -> MessageId`.
  - `MessageMode { Ephemeral, Permanent }`, `Default` = `Ephemeral`.
  - `Body { Text(String), Action(String) }`, effacé à la destruction (`ZeroizeOnDrop`), `Debug` sans le texte.
  - `AuthoredMessage { pub version: u16, pub room: RoomId, pub id: MessageId, pub author: PublicIdentity, pub sent_at: Timestamp, pub mode: MessageMode, pub body: Body }`.
  - `SignedMessage { pub message: AuthoredMessage, pub signature: [u8; 64] }` (`Clone`, `PartialEq`, `Debug`) :
    - `SignedMessage::sign(author: &Identity, room: RoomId, sent_at: Timestamp, mode: MessageMode, body: Body) -> Result<SignedMessage, MessageError>`
    - `SignedMessage::verify(&self) -> Result<(), MessageError>`
  - `MessageError { BodyTooLarge, UnsupportedVersion(u16), BadSignature }`, `MAX_TEXT_BYTES: usize = 4096`.
  - `wire::encode(&SignedMessage) -> Vec<u8>`, `wire::decode(&[u8]) -> Result<SignedMessage, WireError>`, `WireError { TooLarge, Malformed, TrailingBytes, UnsupportedVersion(u16) }`, `MAX_ENVELOPE_BYTES: usize = 8192`.

- [ ] **Étape 1 : tests**

```rust
use akiba_proto::identity::Identity;
use akiba_proto::message::{Body, MessageError, MessageMode, RoomId, SignedMessage, Timestamp, MAX_TEXT_BYTES};
use akiba_proto::wire::{self, WireError, MAX_ENVELOPE_BYTES};
use akiba_proto::PROTOCOL_VERSION;
use proptest::prelude::*;

const ROOM: RoomId = RoomId([9u8; 32]);
const T: Timestamp = Timestamp(1_800_000_000_000);
fn kenji() -> Identity { Identity::from_secret_bytes(&[1u8; 32]) }
fn lina() -> Identity { Identity::from_secret_bytes(&[2u8; 32]) }
fn text(mode: MessageMode, s: &str) -> Result<SignedMessage, MessageError> {
    SignedMessage::sign(&kenji(), ROOM, T, mode, Body::Text(s.into()))
}

#[test]
fn default_mode_is_ephemeral() {
    assert_eq!(MessageMode::default(), MessageMode::Ephemeral);
}

#[test]
fn signed_message_verifies() {
    let m = text(MessageMode::Ephemeral, "hello").unwrap();
    assert!(m.verify().is_ok());
    assert_eq!(m.message.author, kenji().public());
    assert_eq!(m.message.version, PROTOCOL_VERSION);
}

#[test]
fn text_limit_counts_utf8_bytes() {
    assert_eq!(MAX_TEXT_BYTES, 4096);
    assert!(text(MessageMode::Ephemeral, &"a".repeat(4096)).is_ok());
    assert!(matches!(text(MessageMode::Ephemeral, &"a".repeat(4097)), Err(MessageError::BodyTooLarge)));
    assert!(matches!(text(MessageMode::Ephemeral, &"€".repeat(1366)), Err(MessageError::BodyTooLarge)));
}

#[test]
fn relay_cannot_alter_signed_fields() {
    let m = text(MessageMode::Ephemeral, "hi").unwrap();
    let mut f = m.clone(); f.message.mode = MessageMode::Permanent;
    assert!(matches!(f.verify(), Err(MessageError::BadSignature)));
    let mut f = m.clone(); f.message.body = Body::Text("ho".into());
    assert!(matches!(f.verify(), Err(MessageError::BadSignature)));
    let mut f = m.clone(); f.message.sent_at = Timestamp(T.0 + 1);
    assert!(matches!(f.verify(), Err(MessageError::BadSignature)));
    let mut f = m.clone(); f.message.room = RoomId([8u8; 32]);
    assert!(matches!(f.verify(), Err(MessageError::BadSignature)));
    let mut f = m.clone(); f.message.author = lina().public();
    assert!(matches!(f.verify(), Err(MessageError::BadSignature)));
}

#[test]
fn wire_roundtrip_and_limits() {
    let m = text(MessageMode::Permanent, &"a".repeat(4096)).unwrap();
    let bytes = wire::encode(&m);
    assert!(bytes.len() <= MAX_ENVELOPE_BYTES);
    assert_eq!(wire::decode(&bytes).unwrap(), m);
    let mut trailing = bytes.clone(); trailing.push(0);
    assert!(matches!(wire::decode(&trailing), Err(WireError::TrailingBytes)));
    assert!(matches!(wire::decode(&vec![0u8; MAX_ENVELOPE_BYTES + 1]), Err(WireError::TooLarge)));
}

#[test]
fn unknown_version_is_rejected_on_decode() {
    let mut m = text(MessageMode::Ephemeral, "hi").unwrap();
    m.message.version = 2;
    assert!(matches!(wire::decode(&wire::encode(&m)), Err(WireError::UnsupportedVersion(2))));
}

#[test]
fn debug_hides_message_text() {
    let m = text(MessageMode::Ephemeral, "secret-text-42").unwrap();
    assert!(!format!("{m:?}").contains("secret-text-42"));
}

proptest! {
    #[test]
    fn decode_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..10_000)) {
        let _ = wire::decode(&bytes);
    }
}
```

- [ ] **Étape 2 : lancer les tests**

Run : `cargo test -p akiba-proto --test message`
Attendu : échec de compilation, modules `message` et `wire` introuvables.

- [ ] **Étape 3 : implémenter `message.rs` et `wire.rs`**. `cargo add -p akiba-proto serde --features derive`, `cargo add -p akiba-proto postcard --features alloc`, `cargo add -p akiba-proto zeroize --features zeroize_derive`, `cargo add -p akiba-proto --dev proptest`.
  - Octets signés : domaine `b"akiba/msg/v1"`, message = postcard du tuple `(version, room, id, author.to_bytes(), sent_at, mode, SHA-256(postcard(body)))`. L'empreinte du contenu est celle de la conception (section 6.4).
  - `sign` vérifie la taille du texte (`Text` et `Action`, en octets) avant de signer, et tire `MessageId::random()`.
  - `verify` contrôle dans l'ordre : version, taille du texte, signature.
  - `PublicIdentity` se sérialise en 32 octets et se désérialise par `from_bytes` (clé invalide ou faible = erreur de décodage).
  - `decode` : taille avant tout parsing (`TooLarge`), `postcard::take_from_bytes`, reste non vide (`TrailingBytes`), puis version (`UnsupportedVersion`). `decode` ne vérifie pas la signature : c'est le rôle de `verify`.
  - `Debug` de `Body` : `Text(<n> bytes)` ou `Action(<n> bytes)`.
- [ ] **Étape 4 : lancer les tests**

Run : `cargo test -p akiba-proto`
Attendu : tous les tests passent (identity et message).

- [ ] **Étape 5 : registre**. Ajouter serde et postcard (format binaire strict et borné, conception 6.1), proptest (tests, dépendance de développement). `cargo deny check && cargo audit`.
- [ ] **Étape 6 : commit**

```bash
git add crates/akiba-proto docs/dependances.md Cargo.lock
git commit -m "feat(proto): author-signed messages and bounded binary format"
```

### Task 4: Clés du profil et scellement des enregistrements

**Fichiers :**
- Créer : `crates/akiba-store/src/kdf.rs`, `crates/akiba-store/src/record.rs`
- Modifier : `crates/akiba-store/src/lib.rs`, `docs/dependances.md`, `docs/decisions/0009-stockage-redb-chiffre.md`
- Test : `crates/akiba-store/tests/record.rs`

**Interfaces :**
- Produit :
  - `KdfParams { pub m_cost_kib: u32, pub t_cost: u32, pub p_cost: u32 }` (`Copy`), `KdfParams::PROFILE_DEFAULT = { 131_072, 3, 1 }`.
  - `derive_master_key(password: &[u8], salt: &[u8; 16], params: &KdfParams) -> Result<MasterKey, KdfError>` (Argon2id, version 0x13, sortie de 32 octets).
  - `StoreKeys::from_master(&MasterKey) -> StoreKeys`. `MasterKey` et `StoreKeys` effacés à la destruction, `Debug` sans contenu.
  - `Table` (`#[repr(u8)]`) : `Check = 0, Identity = 1, Profile = 2, Contacts = 3, Messages = 4, RoomLogs = 5, MessageIndex = 6, Settings = 7, MlsState = 8`.
  - `record_key(keys: &StoreKeys, table: Table, key: &[u8]) -> [u8; 32]`
  - `pad(value: &[u8]) -> Result<Vec<u8>, RecordError>`, `unpad(padded: &[u8]) -> Result<Vec<u8>, RecordError>`
  - `seal(keys: &StoreKeys, table: Table, key: &[u8], value: &[u8]) -> Result<Vec<u8>, RecordError>`
  - `open(keys: &StoreKeys, table: Table, key: &[u8], sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, RecordError>`
  - `RecordError { TooLarge, BadPadding, Decrypt }`, `KdfError::InvalidParams`, `MAX_VALUE_BYTES: usize = 16 * 1024 * 1024`.

- [ ] **Étape 1 : tests**

```rust
use akiba_store::kdf::{derive_master_key, KdfParams, StoreKeys};
use akiba_store::record::{open, pad, record_key, seal, unpad, RecordError, Table, MAX_VALUE_BYTES};

const FAST: KdfParams = KdfParams { m_cost_kib: 8, t_cost: 1, p_cost: 1 };
fn keys(pw: &str) -> StoreKeys {
    StoreKeys::from_master(&derive_master_key(pw.as_bytes(), &[3u8; 16], &FAST).unwrap())
}

#[test]
fn padding_uses_size_buckets() {
    for (len, total) in [(0, 256), (252, 256), (253, 1024), (1020, 1024), (1021, 4096),
                         (65_532, 65_536), (65_533, 131_072)] {
        assert_eq!(pad(&vec![1u8; len]).unwrap().len(), total, "len {len}");
    }
    assert_eq!(unpad(&pad(b"kenji").unwrap()).unwrap(), b"kenji");
}

#[test]
fn padding_is_checked_strictly() {
    let mut p = pad(b"abc").unwrap();
    *p.last_mut().unwrap() = 1;
    assert!(matches!(unpad(&p), Err(RecordError::BadPadding)));
    let mut p = pad(b"abc").unwrap();
    p[..4].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(matches!(unpad(&p), Err(RecordError::BadPadding)));
    assert_eq!(MAX_VALUE_BYTES, 16 * 1024 * 1024);
    assert!(matches!(pad(&vec![0u8; MAX_VALUE_BYTES + 1]), Err(RecordError::TooLarge)));
}

#[test]
fn sealing_twice_uses_fresh_nonces() {
    let k = keys("correct horse");
    let a = seal(&k, Table::Contacts, b"kenji", b"v").unwrap();
    let b = seal(&k, Table::Contacts, b"kenji", b"v").unwrap();
    assert_ne!(a[..24], b[..24]);
    assert_eq!(&*open(&k, Table::Contacts, b"kenji", &a).unwrap(), b"v");
}

#[test]
fn swapped_records_are_rejected() {
    let k = keys("correct horse");
    let s = seal(&k, Table::Contacts, b"kenji", b"v").unwrap();
    assert!(matches!(open(&k, Table::Contacts, b"lina", &s), Err(RecordError::Decrypt)));
    assert!(matches!(open(&k, Table::Settings, b"kenji", &s), Err(RecordError::Decrypt)));
}

#[test]
fn wrong_password_cannot_open() {
    let s = seal(&keys("correct horse"), Table::Contacts, b"kenji", b"v").unwrap();
    assert!(matches!(open(&keys("wrong horse"), Table::Contacts, b"kenji", &s), Err(RecordError::Decrypt)));
}

#[test]
fn record_keys_are_opaque_and_distinct() {
    let k = keys("correct horse");
    let a = record_key(&k, Table::Contacts, b"kenji");
    assert_eq!(a, record_key(&k, Table::Contacts, b"kenji"));
    assert_ne!(a, record_key(&k, Table::Settings, b"kenji"));
    assert_ne!(a, record_key(&k, Table::Contacts, b"lina"));
    assert_ne!(a, record_key(&keys("other"), Table::Contacts, b"kenji"));
}

#[test]
fn secrets_are_not_in_debug_output() {
    let k = keys("correct horse");
    let d = format!("{k:?}");
    assert!(!d.chars().any(|c| c.is_ascii_digit()));
}

#[test]
#[ignore = "timing on the dev machine: cargo test --release -- --ignored"]
fn default_params_cost_on_this_machine() {
    let start = std::time::Instant::now();
    derive_master_key(b"correct horse", &[3u8; 16], &KdfParams::PROFILE_DEFAULT).unwrap();
    let elapsed = start.elapsed();
    println!("argon2id default: {elapsed:?}");
    assert!(elapsed < std::time::Duration::from_secs(3));
}
```

- [ ] **Étape 2 : lancer les tests**

Run : `cargo test -p akiba-store --test record`
Attendu : échec de compilation, modules `kdf` et `record` introuvables.

- [ ] **Étape 3 : implémenter `kdf.rs` et `record.rs`**. `cargo add -p akiba-store argon2 hkdf hmac sha2 chacha20poly1305 zeroize getrandom thiserror`.
  - Sous-clés : HKDF-SHA256 sans sel, `info` = `b"akiba/store/v1/aead"` et `b"akiba/store/v1/index"`.
  - `record_key` : HMAC-SHA256 avec la sous-clé d'index, sur `[table as u8] ‖ key`.
  - `pad` : `u32` petit-boutiste de la longueur, la valeur, puis des zéros jusqu'au plus petit palier qui contient `longueur + 4` (paliers 256, 1 024, 4 096, 16 384, 65 536, puis multiples de 65 536).
  - `seal` : `pad`, nonce aléatoire de 24 octets, XChaCha20-Poly1305, données associées `b"akiba/store/v1" ‖ [table as u8] ‖ key`. Sortie : `nonce ‖ chiffré`.
  - `open` : l'inverse, puis `unpad`. Toute erreur de déchiffrement donne `Decrypt`.
- [ ] **Étape 4 : lancer les tests**

Run : `cargo test -p akiba-store --test record`, puis `cargo test --release -p akiba-store --test record -- --ignored --nocapture`
Attendu : 7 tests passent. Le test ignoré affiche le temps d'Argon2id sur la machine de développement, sous 3 s.

- [ ] **Étape 5 : ADR 0009 et registre**. Passer l'ADR 0009 en « acceptée, construction fixée par le plan 1 » et y décrire : Argon2id 128 Mio / 3 passes / 1 fil (paramètres stockés dans la base), sous-clés HKDF-SHA256, clés d'enregistrement HMAC-SHA256, XChaCha20-Poly1305 de la crate RustCrypto `chacha20poly1305` (audit NCC Group de 2020 sur la version de l'époque), nonce aléatoire de 24 octets, données associées, paliers, 16 Mio au plus, enregistrement de contrôle. Ajouter les crates au registre. `cargo deny check && cargo audit`.
- [ ] **Étape 6 : commit**

```bash
git add crates/akiba-store docs/dependances.md docs/decisions/0009-stockage-redb-chiffre.md Cargo.lock
git commit -m "feat(store): profile key derivation and sealed padded records"
```

### Task 5: Base chiffrée redb et verrou d'instance

**Fichiers :**
- Créer : `crates/akiba-store/src/store.rs`, `crates/akiba-store/src/lock.rs`
- Modifier : `crates/akiba-store/src/lib.rs`, `docs/dependances.md`
- Test : `crates/akiba-store/tests/store.rs`

**Interfaces :**
- Consomme : `KdfParams`, `derive_master_key`, `StoreKeys`, `Table`, `record_key`, `seal`, `open` (tâche 4).
- Produit :
  - `EncryptedStore::create(dir: &Path, password: &[u8], params: KdfParams) -> Result<EncryptedStore, StoreError>`
  - `EncryptedStore::open(dir: &Path, password: &[u8]) -> Result<EncryptedStore, StoreError>`
  - `put(&self, table: Table, key: &[u8], value: &[u8]) -> Result<(), StoreError>`
  - `get(&self, table: Table, key: &[u8]) -> Result<Option<Zeroizing<Vec<u8>>>, StoreError>`
  - `delete(&self, table: Table, key: &[u8]) -> Result<bool, StoreError>`
  - `write_batch(&self, ops: &[WriteOp<'_>]) -> Result<(), StoreError>`, une seule transaction, avec `WriteOp::Put(Table, &[u8], &[u8])` et `WriteOp::Delete(Table, &[u8])`
  - `StoreError { NotFound, AlreadyExists, AlreadyOpen, WrongPassword, Corrupted, UnsupportedFormat(u16), Record(RecordError), Io(std::io::Error), Backend(String) }`
  - Fichiers : `dir/profile.redb` et `dir/profile.lock`.

- [ ] **Étape 1 : tests**

```rust
use akiba_store::kdf::KdfParams;
use akiba_store::record::Table;
use akiba_store::store::{EncryptedStore, StoreError, WriteOp};
use std::fs;

const FAST: KdfParams = KdfParams { m_cost_kib: 8, t_cost: 1, p_cost: 1 };
const PW: &[u8] = b"correct horse";

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

#[test]
fn create_then_reopen_keeps_data() {
    let dir = tempfile::tempdir().unwrap();
    let s = EncryptedStore::create(dir.path(), PW, FAST).unwrap();
    s.put(Table::Contacts, b"kenji", b"contact data").unwrap();
    drop(s);
    let s = EncryptedStore::open(dir.path(), PW).unwrap();
    assert_eq!(&*s.get(Table::Contacts, b"kenji").unwrap().unwrap(), b"contact data");
    assert!(s.delete(Table::Contacts, b"kenji").unwrap());
    assert!(s.get(Table::Contacts, b"kenji").unwrap().is_none());
}

#[test]
fn wrong_password_then_right_password() {
    let dir = tempfile::tempdir().unwrap();
    EncryptedStore::create(dir.path(), PW, FAST).unwrap().put(Table::Settings, b"k", b"v").unwrap();
    assert!(matches!(EncryptedStore::open(dir.path(), b"wrong horse"), Err(StoreError::WrongPassword)));
    let s = EncryptedStore::open(dir.path(), PW).unwrap();
    assert_eq!(&*s.get(Table::Settings, b"k").unwrap().unwrap(), b"v");
}

#[test]
fn create_twice_and_open_missing_fail() {
    let dir = tempfile::tempdir().unwrap();
    assert!(matches!(EncryptedStore::open(dir.path(), PW), Err(StoreError::NotFound)));
    drop(EncryptedStore::create(dir.path(), PW, FAST).unwrap());
    assert!(matches!(EncryptedStore::create(dir.path(), PW, FAST), Err(StoreError::AlreadyExists)));
}

#[test]
fn second_open_while_first_is_alive_fails() {
    let dir = tempfile::tempdir().unwrap();
    let first = EncryptedStore::create(dir.path(), PW, FAST).unwrap();
    assert!(matches!(EncryptedStore::open(dir.path(), PW), Err(StoreError::AlreadyOpen)));
    drop(first);
    assert!(EncryptedStore::open(dir.path(), PW).is_ok());
}

#[test]
fn nothing_readable_on_disk() {
    let dir = tempfile::tempdir().unwrap();
    let s = EncryptedStore::create(dir.path(), PW, FAST).unwrap();
    s.put(Table::Contacts, b"contact:kenji", b"kenji-secret-marker-1234").unwrap();
    drop(s);
    let raw = fs::read(dir.path().join("profile.redb")).unwrap();
    assert!(!contains(&raw, b"kenji"));
    assert!(!contains(&raw, b"secret-marker"));
    assert!(!contains(&raw, b"contact"));
}

#[test]
fn write_batch_applies_all_operations() {
    let dir = tempfile::tempdir().unwrap();
    let s = EncryptedStore::create(dir.path(), PW, FAST).unwrap();
    s.put(Table::Settings, b"old", b"x").unwrap();
    s.write_batch(&[WriteOp::Put(Table::Settings, b"a", b"1"), WriteOp::Put(Table::Settings, b"b", b"2"),
                    WriteOp::Delete(Table::Settings, b"old")]).unwrap();
    assert!(s.get(Table::Settings, b"a").unwrap().is_some());
    assert!(s.get(Table::Settings, b"b").unwrap().is_some());
    assert!(s.get(Table::Settings, b"old").unwrap().is_none());
}

#[test]
fn truncated_file_is_reported_as_corrupted() {
    let dir = tempfile::tempdir().unwrap();
    EncryptedStore::create(dir.path(), PW, FAST).unwrap().put(Table::Settings, b"k", b"v").unwrap();
    let path = dir.path().join("profile.redb");
    let len = fs::metadata(&path).unwrap().len();
    fs::OpenOptions::new().write(true).open(&path).unwrap().set_len(len / 2).unwrap();
    assert!(matches!(EncryptedStore::open(dir.path(), PW), Err(StoreError::Corrupted)));
}

#[test]
fn garbage_file_is_reported_as_corrupted() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("profile.redb"), vec![0x5Au8; 4096]).unwrap();
    assert!(matches!(EncryptedStore::open(dir.path(), PW), Err(StoreError::Corrupted)));
}
```

- [ ] **Étape 2 : lancer les tests**

Run : `cargo test -p akiba-store --test store`
Attendu : échec de compilation, module `store` introuvable.

- [ ] **Étape 3 : implémenter `lock.rs` et `store.rs`**. `cargo add -p akiba-store redb`, `cargo add -p akiba-store --dev tempfile`.
  - `lock.rs` : `ProfileLock::acquire(dir: &Path) -> Result<ProfileLock, StoreError>`, ouvre ou crée `profile.lock` et appelle `File::try_lock`. Fichier déjà verrouillé → `AlreadyOpen`. Le verrou est pris avant toute ouverture de la base et vit aussi longtemps que l'`EncryptedStore`.
  - Deux tables redb : `meta` (clés texte, en clair : `format` = 1 en `u16`, `salt` = 16 octets aléatoires, `kdf` = 3 `u32` petit-boutistes) et `r` (clé de 32 octets issue de `record_key`, valeur scellée).
  - `create` : refuse si `profile.redb` existe, écrit `meta`, puis l'enregistrement de contrôle (`Table::Check`, clé `b"check"`, valeur `b"akiba-check-v1"`), dans une seule transaction.
  - `open` : fichier absent → `NotFound`. Échec d'ouverture redb, `meta` absente ou illisible, ou contrôle absent → `Corrupted`. `format` différent de 1 → `UnsupportedFormat`. Contrôle présent mais `open` échoue → `WrongPassword`.
- [ ] **Étape 4 : lancer les tests**

Run : `cargo test -p akiba-store`
Attendu : tous les tests passent (record et store).

- [ ] **Étape 5 : registre** (redb : base locale, ADR 0009 ; tempfile : tests). `cargo deny check && cargo audit`.
- [ ] **Étape 6 : commit**

```bash
git add crates/akiba-store docs/dependances.md Cargo.lock
git commit -m "feat(store): encrypted redb store with single-instance lock"
```

### Task 6: Profil local

**Fichiers :**
- Créer : `crates/akiba-store/src/profile.rs`
- Modifier : `crates/akiba-store/src/lib.rs`, `crates/akiba-store/Cargo.toml` (dépendance `akiba-proto`)
- Test : `crates/akiba-store/tests/profile.rs`

**Interfaces :**
- Consomme : `Identity`, `Nick` (tâche 2), `EncryptedStore`, `KdfParams` (tâches 4 et 5).
- Produit :
  - `Profile { pub nick: Nick, pub identity: Identity }`, `MIN_PASSWORD_CHARS: usize = 8`
  - `Profile::create(dir: &Path, nick: Nick, password: &str, params: KdfParams) -> Result<(EncryptedStore, Profile), ProfileError>`
  - `Profile::unlock(dir: &Path, password: &str) -> Result<(EncryptedStore, Profile), ProfileError>`
  - `Profile::set_nick(&mut self, store: &EncryptedStore, nick: Nick) -> Result<(), ProfileError>`
  - `ProfileError { PasswordTooShort, Store(StoreError), Damaged }`

- [ ] **Étape 1 : tests**

```rust
use akiba_proto::identity::Nick;
use akiba_store::kdf::KdfParams;
use akiba_store::profile::{Profile, ProfileError};
use akiba_store::store::StoreError;

const FAST: KdfParams = KdfParams { m_cost_kib: 8, t_cost: 1, p_cost: 1 };

#[test]
fn create_then_unlock_restores_identity_and_nick() {
    let dir = tempfile::tempdir().unwrap();
    let (store, p) = Profile::create(dir.path(), Nick::parse("kenji").unwrap(), "correct horse", FAST).unwrap();
    let fp = p.identity.public().fingerprint();
    drop(store);
    let (_store, again) = Profile::unlock(dir.path(), "correct horse").unwrap();
    assert_eq!(again.identity.public().fingerprint(), fp);
    assert_eq!(again.nick.as_str(), "kenji");
}

#[test]
fn password_needs_8_characters() {
    let dir = tempfile::tempdir().unwrap();
    let nick = || Nick::parse("lina").unwrap();
    assert!(matches!(Profile::create(dir.path(), nick(), "1234567", FAST), Err(ProfileError::PasswordTooShort)));
    assert!(Profile::create(dir.path(), nick(), "éééééééé", FAST).is_ok());
}

#[test]
fn unlock_with_wrong_password_fails() {
    let dir = tempfile::tempdir().unwrap();
    drop(Profile::create(dir.path(), Nick::parse("noor").unwrap(), "correct horse", FAST).unwrap());
    assert!(matches!(Profile::unlock(dir.path(), "wrong horse!"),
                     Err(ProfileError::Store(StoreError::WrongPassword))));
}

#[test]
fn nick_change_persists() {
    let dir = tempfile::tempdir().unwrap();
    let (store, mut p) = Profile::create(dir.path(), Nick::parse("sam").unwrap(), "correct horse", FAST).unwrap();
    p.set_nick(&store, Nick::parse("yuki").unwrap()).unwrap();
    drop(store);
    assert_eq!(Profile::unlock(dir.path(), "correct horse").unwrap().1.nick.as_str(), "yuki");
}
```

- [ ] **Étape 2 : lancer les tests**

Run : `cargo test -p akiba-store --test profile`
Attendu : échec de compilation, module `profile` introuvable.

- [ ] **Étape 3 : implémenter `profile.rs`**. `cargo add -p akiba-store --path crates/akiba-proto`. Longueur du mot de passe en caractères (`chars().count()`), vérifiée avant tout accès au disque. Secret de l'identité dans `Table::Identity`, clé `b"self"`. Pseudo dans `Table::Profile`, clé `b"nick"`. Écriture des deux par `write_batch`. À l'ouverture, un enregistrement manquant ou un pseudo invalide donne `Damaged`.
- [ ] **Étape 4 : lancer les tests**

Run : `cargo test -p akiba-store`
Attendu : tous les tests passent.

- [ ] **Étape 5 : commit**

```bash
git add crates/akiba-store Cargo.lock
git commit -m "feat(store): password-protected local profile"
```

### Task 7: Horloge et messages éphémères en mémoire

**Fichiers :**
- Créer : `crates/akiba-messages/src/clock.rs`, `crates/akiba-messages/src/ephemeral.rs`
- Modifier : `crates/akiba-messages/src/lib.rs`, `crates/akiba-messages/Cargo.toml` (dépendance `akiba-proto`)
- Test : `crates/akiba-messages/tests/ephemeral.rs`

**Interfaces :**
- Consomme : `SignedMessage`, `MessageMode`, `RoomId`, `MessageId`, `Timestamp`, `MessageError` (tâche 3).
- Produit :
  - `trait Clock { fn wall(&self) -> Timestamp; fn mono(&self) -> Duration; }`
  - `SystemClock::new() -> SystemClock` (heure système et `Instant` depuis la création)
  - `ManualClock::new(wall: Timestamp) -> ManualClock` (`Clone`, état partagé entre les clones) : `advance(&self, d: Duration)` avance les deux horloges, `shift_wall(&self, delta_ms: i64)` ne change que l'heure murale.
  - `EPHEMERAL_TTL: Duration` = 12 h, `MAX_FUTURE_SKEW: Duration` = 5 min.
  - `EphemeralStore<C: Clock>` :
    - `new(clock: C) -> Self`
    - `insert(&mut self, msg: SignedMessage) -> Result<InsertOutcome, EphemeralError>`
    - `messages(&mut self, room: &RoomId) -> Vec<&SignedMessage>` (purge d'abord, puis tri par `sent_at` puis `id`)
    - `remaining(&self, id: &MessageId) -> Option<Duration>`
    - `purge_expired(&mut self) -> usize`, `len(&self) -> usize`
  - `InsertOutcome { Inserted, Duplicate }`, `EphemeralError { NotEphemeral, TooFarInFuture, Expired, Invalid(MessageError) }`

- [ ] **Étape 1 : tests**

```rust
use akiba_messages::clock::ManualClock;
use akiba_messages::ephemeral::{EphemeralError, EphemeralStore, InsertOutcome};
use akiba_proto::identity::Identity;
use akiba_proto::message::{Body, MessageMode, RoomId, SignedMessage, Timestamp};
use std::time::Duration;

const ROOM: RoomId = RoomId([9u8; 32]);
const T: Timestamp = Timestamp(1_800_000_000_000);
const MIN: Duration = Duration::from_secs(60);
const H: Duration = Duration::from_secs(3600);
const H_MS: u64 = 3_600_000;

fn msg(mode: MessageMode, sent_at: Timestamp) -> SignedMessage {
    SignedMessage::sign(&Identity::from_secret_bytes(&[1u8; 32]), ROOM, sent_at, mode, Body::Text("hi".into())).unwrap()
}
fn setup() -> (ManualClock, EphemeralStore<ManualClock>) {
    let clock = ManualClock::new(T);
    (clock.clone(), EphemeralStore::new(clock))
}

#[test]
fn purged_12h_after_sending() {
    let (clock, mut s) = setup();
    s.insert(msg(MessageMode::Ephemeral, T)).unwrap();
    clock.advance(11 * H + 59 * MIN);
    assert_eq!(s.messages(&ROOM).len(), 1);
    clock.advance(MIN);
    assert_eq!(s.messages(&ROOM).len(), 0);
}

#[test]
fn late_arrival_keeps_the_original_deadline() {
    let (clock, mut s) = setup();
    let m = msg(MessageMode::Ephemeral, Timestamp(T.0 - 6 * H_MS));
    let id = m.message.id;
    s.insert(m).unwrap();
    assert_eq!(s.remaining(&id), Some(6 * H));
    clock.advance(6 * H);
    assert_eq!(s.messages(&ROOM).len(), 0);
}

#[test]
fn timestamps_outside_the_window_are_refused() {
    let (_clock, mut s) = setup();
    assert!(s.insert(msg(MessageMode::Ephemeral, Timestamp(T.0 + 5 * 60_000))).is_ok());
    assert!(matches!(s.insert(msg(MessageMode::Ephemeral, Timestamp(T.0 + 5 * 60_000 + 1))),
                     Err(EphemeralError::TooFarInFuture)));
    assert!(matches!(s.insert(msg(MessageMode::Ephemeral, Timestamp(T.0 - 12 * H_MS))),
                     Err(EphemeralError::Expired)));
}

#[test]
fn permanent_and_duplicate_messages() {
    let (_clock, mut s) = setup();
    assert!(matches!(s.insert(msg(MessageMode::Permanent, T)), Err(EphemeralError::NotEphemeral)));
    let m = msg(MessageMode::Ephemeral, T);
    assert_eq!(s.insert(m.clone()).unwrap(), InsertOutcome::Inserted);
    assert_eq!(s.insert(m).unwrap(), InsertOutcome::Duplicate);
    assert_eq!(s.len(), 1);
}

#[test]
fn forged_message_is_refused() {
    let (_clock, mut s) = setup();
    let mut m = msg(MessageMode::Ephemeral, T);
    m.message.body = Body::Text("forged".into());
    assert!(matches!(s.insert(m), Err(EphemeralError::Invalid(_))));
}

#[test]
fn wall_clock_moved_back_does_not_extend_lifetime() {
    let (clock, mut s) = setup();
    s.insert(msg(MessageMode::Ephemeral, T)).unwrap();
    clock.shift_wall(-24 * H_MS as i64);
    clock.advance(12 * H);
    assert_eq!(s.messages(&ROOM).len(), 0);
}

#[test]
fn wall_clock_moved_forward_does_not_purge_early() {
    let (clock, mut s) = setup();
    s.insert(msg(MessageMode::Ephemeral, T)).unwrap();
    clock.shift_wall(24 * H_MS as i64);
    clock.advance(H);
    assert_eq!(s.messages(&ROOM).len(), 1);
}
```

- [ ] **Étape 2 : lancer les tests**

Run : `cargo test -p akiba-messages --test ephemeral`
Attendu : échec de compilation, modules `clock` et `ephemeral` introuvables.

- [ ] **Étape 3 : implémenter `clock.rs` et `ephemeral.rs`**. `cargo add -p akiba-messages --path crates/akiba-proto`, `cargo add -p akiba-messages thiserror`.
  - `insert`, dans l'ordre : `verify` (`Invalid`), mode (`NotEphemeral`), `sent_at > wall + 5 min` (`TooFarInFuture`), `sent_at + 12 h <= wall` (`Expired`), identifiant déjà présent (`Duplicate`).
  - Deux échéances, la première gagne : monotone `mono() + (sent_at + 12 h - wall())` et murale `sent_at + 12 h`. Purge quand `mono() >= échéance monotone` OU `wall() >= échéance murale`. `remaining` renvoie le minimum des deux durées restantes (`None` une fois expiré). Raison : sous Linux et macOS l'horloge monotone ne compte pas la veille, qui ressemble à un saut en avant de l'heure murale.
  - Aucun chemin de fichier ni accès à `akiba-store` dans ce module.
- [ ] **Étape 4 : lancer les tests**

Run : `cargo test -p akiba-messages --test ephemeral`
Attendu : 7 tests passent.

- [ ] **Étape 5 : commit**

```bash
git add crates/akiba-messages Cargo.lock
git commit -m "feat(messages): in-memory ephemeral store with 12h lifetime"
```

### Task 8: Journal des messages permanents

**Fichiers :**
- Créer : `crates/akiba-messages/src/permanent.rs`
- Modifier : `crates/akiba-messages/src/lib.rs`, `crates/akiba-messages/Cargo.toml` (dépendance `akiba-store`), `docs/plan-realisation.md`
- Test : `crates/akiba-messages/tests/permanent.rs`

**Interfaces :**
- Consomme : `EncryptedStore`, `WriteOp`, `Table::{Messages, RoomLogs, MessageIndex}` (tâches 4 et 5), `wire::encode`, `wire::decode` (tâche 3), `EphemeralStore` (tâche 7, pour le test « rien sur disque »).
- Produit :
  - `PermanentLog::new(store: &EncryptedStore) -> PermanentLog<'_>`
  - `append(&self, msg: &SignedMessage) -> Result<AppendOutcome, PermanentError>`
  - `read(&self, room: &RoomId, from_seq: u64, limit: usize) -> Result<Vec<StoredEntry>, PermanentError>`
  - `delete_for_everyone(&self, room: &RoomId, id: &MessageId) -> Result<bool, PermanentError>`
  - `AppendOutcome { Appended(u64), Duplicate(u64) }`, `StoredEntry { Message { seq: u64, message: SignedMessage }, Deleted { seq: u64, id: MessageId } }`
  - `PermanentError { NotPermanent, Invalid(MessageError), Store(StoreError), Damaged }`
  - Les droits de suppression (auteur, owner, modérateurs) relèvent du plan 3 : ici, la suppression est mécanique.

- [ ] **Étape 1 : tests**

```rust
use akiba_messages::clock::ManualClock;
use akiba_messages::ephemeral::EphemeralStore;
use akiba_messages::permanent::{AppendOutcome, PermanentError, PermanentLog, StoredEntry};
use akiba_proto::identity::Identity;
use akiba_proto::message::{Body, MessageMode, RoomId, SignedMessage, Timestamp};
use akiba_store::kdf::KdfParams;
use akiba_store::store::EncryptedStore;

const FAST: KdfParams = KdfParams { m_cost_kib: 8, t_cost: 1, p_cost: 1 };
const ROOM: RoomId = RoomId([9u8; 32]);
const OTHER: RoomId = RoomId([7u8; 32]);
const T: Timestamp = Timestamp(1_800_000_000_000);

fn say(seed: u8, room: RoomId, mode: MessageMode, text: &str) -> SignedMessage {
    SignedMessage::sign(&Identity::from_secret_bytes(&[seed; 32]), room, T, mode, Body::Text(text.into())).unwrap()
}
fn contains(hay: &[u8], needle: &[u8]) -> bool { hay.windows(needle.len()).any(|w| w == needle) }

#[test]
fn append_then_read_in_order() {
    let dir = tempfile::tempdir().unwrap();
    let store = EncryptedStore::create(dir.path(), b"correct horse", FAST).unwrap();
    let log = PermanentLog::new(&store);
    for (seed, text) in [(1, "kenji here"), (2, "lina here"), (3, "noor here")] {
        log.append(&say(seed, ROOM, MessageMode::Permanent, text)).unwrap();
    }
    let entries = log.read(&ROOM, 0, 10).unwrap();
    assert_eq!(entries.len(), 3);
    assert!(matches!(&entries[2], StoredEntry::Message { seq: 2, .. }));
    assert!(log.read(&OTHER, 0, 10).unwrap().is_empty());
    assert_eq!(log.read(&ROOM, 1, 1).unwrap().len(), 1);
}

#[test]
fn refuses_ephemeral_and_forged_messages() {
    let dir = tempfile::tempdir().unwrap();
    let store = EncryptedStore::create(dir.path(), b"correct horse", FAST).unwrap();
    let log = PermanentLog::new(&store);
    assert!(matches!(log.append(&say(1, ROOM, MessageMode::Ephemeral, "x")), Err(PermanentError::NotPermanent)));
    let mut forged = say(1, ROOM, MessageMode::Permanent, "x");
    forged.message.body = Body::Text("y".into());
    assert!(matches!(log.append(&forged), Err(PermanentError::Invalid(_))));
}

#[test]
fn duplicate_returns_the_same_sequence() {
    let dir = tempfile::tempdir().unwrap();
    let store = EncryptedStore::create(dir.path(), b"correct horse", FAST).unwrap();
    let log = PermanentLog::new(&store);
    let m = say(1, ROOM, MessageMode::Permanent, "once");
    assert_eq!(log.append(&m).unwrap(), AppendOutcome::Appended(0));
    assert_eq!(log.append(&m).unwrap(), AppendOutcome::Duplicate(0));
}

#[test]
fn delete_for_everyone_leaves_a_tombstone() {
    let dir = tempfile::tempdir().unwrap();
    let store = EncryptedStore::create(dir.path(), b"correct horse", FAST).unwrap();
    let log = PermanentLog::new(&store);
    let m = say(1, ROOM, MessageMode::Permanent, "oops");
    log.append(&m).unwrap();
    assert!(log.delete_for_everyone(&ROOM, &m.message.id).unwrap());
    assert!(matches!(log.read(&ROOM, 0, 10).unwrap()[0], StoredEntry::Deleted { seq: 0, .. }));
}

#[test]
fn log_survives_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let store = EncryptedStore::create(dir.path(), b"correct horse", FAST).unwrap();
    PermanentLog::new(&store).append(&say(1, ROOM, MessageMode::Permanent, "kept")).unwrap();
    drop(store);
    let store = EncryptedStore::open(dir.path(), b"correct horse").unwrap();
    assert_eq!(PermanentLog::new(&store).read(&ROOM, 0, 10).unwrap().len(), 1);
}

#[test]
fn ephemeral_text_never_reaches_disk() {
    let dir = tempfile::tempdir().unwrap();
    let store = EncryptedStore::create(dir.path(), b"correct horse", FAST).unwrap();
    let mut eph = EphemeralStore::new(ManualClock::new(T));
    eph.insert(say(1, ROOM, MessageMode::Ephemeral, "EPHEMERAL-MARKER-7f3a")).unwrap();
    PermanentLog::new(&store).append(&say(2, ROOM, MessageMode::Permanent, "PERMANENT-MARKER-9c1e")).unwrap();
    drop(store);
    let raw = std::fs::read(dir.path().join("profile.redb")).unwrap();
    assert!(!contains(&raw, b"EPHEMERAL-MARKER"));
    assert!(!contains(&raw, b"PERMANENT-MARKER"));
    assert_eq!(eph.len(), 1);
}
```

- [ ] **Étape 2 : lancer les tests**

Run : `cargo test -p akiba-messages --test permanent`
Attendu : échec de compilation, module `permanent` introuvable.

- [ ] **Étape 3 : implémenter `permanent.rs`**. `cargo add -p akiba-messages --path crates/akiba-store`, `cargo add -p akiba-messages postcard --features alloc`, `cargo add -p akiba-messages --dev tempfile`.
  - `Table::RoomLogs`, clé = `room` : prochain numéro (`u64` en postcard).
  - `Table::Messages`, clé = `room ‖ seq` (`u64` gros-boutiste) : valeur = étiquette d'un octet (0 message, 1 supprimé) puis `wire::encode` du message ou l'identifiant supprimé.
  - `Table::MessageIndex`, clé = `room ‖ id` : `seq`.
  - `append` : `verify`, mode, doublon par l'index, puis message, index et compteur dans un seul `write_batch`.
  - `read` : de `from_seq` à `min(from_seq + limit, prochain numéro)`. Une valeur illisible donne `Damaged`.
- [ ] **Étape 4 : tout vérifier**

Run : `cargo test --workspace && cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo deny check && cargo audit`
Attendu : tout passe.

- [ ] **Étape 5 : suivi**. Dans `docs/plan-realisation.md`, cocher les trois lignes de la phase 1 et la ligne du plan d'implémentation.
- [ ] **Étape 6 : commit**

```bash
git add crates/akiba-messages docs/plan-realisation.md Cargo.lock
git commit -m "feat(messages): encrypted permanent log with tombstones"
```
