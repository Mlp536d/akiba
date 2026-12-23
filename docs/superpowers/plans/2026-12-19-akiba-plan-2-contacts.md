# Akiba plan 2 - Contacts : transport Tor, phrase de contact, conversations privées

> **Pour les agents :** sous-skill requise : superpowers:executing-plans (exécution native, choisie par le porteur), tâche par tâche. Les étapes se cochent (`- [ ]`). Chaque tâche marquée **Revue sécurité** se termine par `/security-review` avant de passer à la suivante. Fin de phase : `/code-review high`, `/security-review`, CI verte, puis une revue finale (tâche 23). Jamais `/code-review ultra`.

**Objectif :** deux personnes deviennent contacts avec une phrase de 6 mots, sans passer par le lobby, puis discutent en conversation privée (groupe MLS de 2, suite X-Wing) par leurs services onion privés, en éphémère ou en permanent, depuis une première interface Slint.

**Architecture :** le socle du plan 1 est d'abord durci (déduplication, versions, erreurs, profil). Trois nouvelles briques indépendantes viennent ensuite, chacune derrière une frontière testable : `akiba-tor` (seule crate qui touche au réseau, trait `Transport` avec une implémentation arti et une implémentation en mémoire pour les tests), `akiba-mls` (OpenMLS et toutes les vérifications des données reçues), et `akiba-core` (phrase, échange, contacts, sessions, et le runtime tokio qui les relie). L'interface est coupée en deux crates : `akiba-ui-generated` (code généré par Slint, `unsafe_code = "deny"`) et `akiba-ui` (code écrit à la main, `forbid`, binaire `akiba`). Les protocoles sont écrits sans entrée-sortie (machines à états), puis branchés sur des flux tokio.

**Stack :** Rust 1.100.1, édition 2024. arti-client et tor-hsservice 0.49.0, tokio, tracing ; openmls et openmls_libcrux_crypto (version à l'étape 0 de la tâche 7) ; slint 1.19.1 ; argon2, hkdf, chacha20poly1305, ed25519-dalek, redb, postcard (déjà là) ; unicode-normalization. Tests : proptest, tempfile, i-slint-backend-testing, cargo-fuzz (nightly, CI Linux).

**Conception :** [2026-12-18-akiba-conception.md](../specs/2026-12-18-akiba-conception.md), sections 5.3, 5.4, 5.5, 5.9, 5.10, 6.1, 6.2, 6.4, 6.5, 6.8. ADR 0002, 0003, 0007, 0008, 0009, 0011. Rapports de spike [Tor](../../spikes/tor.md), [MLS](../../spikes/mls.md), [interface](../../spikes/interface.md). [Feuille de route](2026-12-18-akiba-feuille-de-route.md), sections « Contraintes reportées du plan 0 » et « du plan 1 ». [Sécurité](../../securite.md), « Devenir contact ». La conception l'emporte sur tout le reste.

## Contraintes globales

- Code, identifiants, commentaires, commits et interface en anglais. Documents en français, sans tiret demi-cadratin ni cadratin.
- Phrase : « une phrase de 6 mots, à usage unique, qui expire au bout d'une heure par défaut et peut être annulée ». « Une phrase déjà utilisée, expirée ou annulée est refusée. Si les codes ne correspondent pas, personne n'entre. »
- Code de vérification : « 8 chiffres dérivés de l'échange qui suit la phrase », affiché `4821 · 0736` (maquette 2).
- Argon2id : « une phrase donne la clé du service onion temporaire, la clé d'autorisation client et un secret partagé ».
- Service privé : « 150 clés autorisées au plus par service privé », comptées par l'application.
- Suite MLS : `MLS_256_XWING_CHACHA20POLY1305_SHA256_Ed25519` (0x004D). « Refuser toute clé publique HPKE qui ne fait pas 1 216 octets. »
- « Dans une conversation privée, les deux contacts ont les mêmes droits. » Départage à 2 : la plus petite empreinte (SHA-256 des octets du commit).
- « 4 Ko de texte au plus par message » : 4 096 octets UTF-8. Éphémère purgé 12 h après l'envoi, dates refusées « plus de 5 min dans le futur, ou plus de 12 h dans le passé ». Mode par défaut : éphémère.
- « Un message n'arrive que si les deux contacts sont en ligne en même temps. Un message éphémère non livré en 12 h est perdu », comme un éphémère en attente quand l'expéditeur ferme l'app.
- « Aucun appel réseau direct en dehors du module de transport » : seule `akiba-tor` dépend d'arti ou ouvre une connexion.
- « Un message éphémère n'est jamais écrit sur disque. » Contacts, clés et état des groupes : « écrits que chiffrés avec la clé du profil ». « `zeroize` sur les secrets, aucun contenu de message dans les logs. »
- Interface : « rien n'est chargé depuis le réseau, polices embarquées, texte des messages toujours affiché brut ». Liens non cliquables, `Platform.open-url` interdit. Largeur minimale 640 px, titre à 27, 36, 45, 54 px selon la largeur.
- « `unsafe` : interdit sans ADR ». « Pas de nouvelle dépendance sans `cargo deny`, `cargo audit` et une justification » (une ligne dans `docs/dependances.md`).
- Un numéro de version de protocole dans chaque message réseau. Vanguards en mode « lite » pour les utilisateurs.
- Données de test : pseudos inventés (kenji, lina, noor, sam, yuki, orin), jamais le nom du porteur.

## Décisions de ce plan (mes choix, validés par le porteur le 19/12/2026)

1. **Crates** : `akiba-tor`, `akiba-mls`, `akiba-core`, `akiba-ui-generated`, `akiba-ui` (binaire `akiba`) et `akiba-policy` (tests de règles du dépôt, sans code). Sens des dépendances : `akiba-ui` → `akiba-core` → (`akiba-tor`, `akiba-mls`, `akiba-messages`) → `akiba-store` → `akiba-proto`.
2. **Clés et arti** : magasin de clés d'arti **éphémère** (fonctionnalité `ephemeral-keystore`), rien n'est écrit en clair par arti. Les clés durables (identité du service privé, clés d'autorisation) vivent dans la base chiffrée et sont données à arti au lancement (`launch_onion_service_with_hsid`, `insert_service_discovery_key`). arti garde son état (gardes, cache) dans `<profil>/tor/`.
3. **TLS d'arti** : fonctionnalité `rustls` au lieu de `native-tls`, pour ne pas dépendre de l'OpenSSL du système sous Linux. arti embarque aussi SQLite (C, `static-sqlite`). Ce sont des écarts au « tout en Rust » imposés par arti, notés dans l'ADR 0002 ; si le fournisseur de rustls tiré par arti est aws-lc-rs (C et CMake), s'arrêter et demander au porteur.
4. **Reconnexion** : chaque essai vers un pair dans un nouveau groupe d'isolation, **20 s par essai** (valeur validée par le test réel de la tâche 12, sinon 30 puis 60 s), pause de 2 s doublée jusqu'à 30 s, abandon au bout de 3 min.
5. **Plafond** : 150 clés par service privé, **clé de la sonde comprise** (tâche 13), donc 149 contacts. Au-delà : erreur claire. La répartition sur plusieurs services est au plan 3.
6. **Joignabilité** : une sonde se connecte au propre service privé (clé d'autorisation réservée) toutes les 15 s jusqu'au premier succès, puis toutes les 5 min ; « injoignable » après 3 échecs de suite. L'état `State::Running` d'arti n'est jamais lu.
7. **Phrase** : grande liste de l'EFF (7 776 mots, environ 77,5 bits pour 6 mots). Argon2id avec les coûts du profil (128 Mio, 3 passes, 1 fil) et un sel constant `SHA-256("akiba/phrase/v1/salt")[..16]`, puis HKDF-SHA256 : `akiba/phrase/v1/onion`, `akiba/phrase/v1/client-auth`, `akiba/phrase/v1/handshake`. La phrase reste en mémoire seulement : fermer l'app l'annule.
8. **Échange par phrase** : engagement puis révélation (celui qui rejoint s'engage sur sa contribution avant de voir celle de l'émetteur), pour qu'un tiers qui connaît la phrase ne puisse pas chercher deux codes égaux. Trames chiffrées par XChaCha20-Poly1305 (crate de l'ADR 0009) sous des clés tirées du secret partagé, une par sens, numéro de trame dans les données associées. La phrase est consommée au premier `Hello`.
9. **Les deux confirment** : la maquette 2 ne donne le bouton qu'à l'émetteur. Mais quelqu'un qui a intercepté la phrase peut faire tourner le même service temporaire (son adresse vient de la phrase) et « confirmer » aussitôt : celui qui rejoint ajouterait alors l'intrus avant d'avoir comparé les codes. Donc celui qui rejoint ne garde le contact qu'après son propre « It matches ». Écart à la maquette, à valider ; même question pour la phrase de salon au plan 3.
10. **Cartes de contact** : chacun génère, pour chaque contact, sa propre clé d'autorisation pour joindre le service privé de l'autre, et n'en envoie que la partie publique. Les cartes passent dans le groupe MLS (post-quantique), pas en clair.
11. **MLS à 2** : stockage OpenMLS en mémoire (`MemoryStorage`, dont le champ `values` est public), sauvegardé en un seul enregistrement scellé par groupe ; bourrage `padding_size = 1024` ; `max_past_epochs = 1` ; renouvellement des clés toutes les 6 h quand les deux sont en ligne ; fenêtre de collecte de 5 s ; abandon d'un commit sans réponse au bout de 60 s ; reprise d'une branche divergente en **recréant le groupe à 2** (l'initiateur est celui dont la clé d'identité est la plus petite), plutôt que `fork-resolution`, jamais essayée ; changement de clé de signature refusé dans le MVP.
12. **Sessions** : authentification mutuelle par défi signé (Ed25519, domaine `akiba/session/v1`), une session par contact, 30 messages par 10 s au plus, file d'attente des messages non livrés (éphémères en mémoire, clés des permanents dans la base).
13. **Déduplication** : clé (auteur, identifiant) et empreinte du contenu signé ; même clé avec un autre contenu = équivoque, refusée.
14. **Profil** : format 2, avec une clé de données aléatoire enveloppée sous la clé du mot de passe (changer le mot de passe ou recalibrer Argon2id ne rescelle plus tout), coûts d'Argon2id liés aux données associées de l'enveloppe ; mot de passe normalisé en NFC ; dossier en 0700 sous Unix ; création atomique par un fichier `profile.redb.partial`. Aucun vrai profil n'existe encore : pas de migration du format 1.
15. **Interface** : ADR 0013 pour l'exception `unsafe_code` de Slint ; fonctionnalités par défaut de Slint désactivées (`system-tray` en moins).
16. **Tests réseau** : ceux qui demandent le vrai réseau Tor sont `#[ignore = "needs the Tor network"]`, lancés à la main et par un workflow manuel sur les 3 OS. Fuzzing : cargo-fuzz (nightly) dans un job CI Linux, et proptest « ne panique jamais » sur stable partout.
17. **Bornes** : store éphémère 50 000 messages, 5 000 par conversation ; cache des identifiants vus 200 000 entrées, gardées 12 h 5 min ; trames de 64 Kio au plus.

## Points d'attention (Review Focus)

1. **Phrase mal tapée** (majuscules, espaces en trop, retour à la ligne, mot inconnu ou mal orthographié) : elle est normalisée, et l'erreur dit quel mot est inconnu, sans révéler la phrase. Test en tâche 14.
2. **Contact jamais en ligne en même temps** : le message reste « pending », l'éphémère disparaît au bout de 12 h ou à la fermeture de l'app, et l'interface le dit. Tests en tâches 17 et 22.
3. **Échange coupé au milieu** (app fermée, Tor qui tombe, d'un côté ou de l'autre) : aucun contact à moitié créé, la phrase est consommée, l'écran propose une nouvelle phrase. Tests en tâches 15 et 22.
4. **Veille ou changement d'heure pendant l'heure de validité** de la phrase : l'expiration prend la première des échéances monotone et murale, comme l'éphémère (la fenêtre de collecte, elle, ne lit que l'horloge monotone). Test en tâche 15.
5. **Même contact ajouté deux fois** (nouvelle phrase entre deux contacts déjà liés) : le contact est mis à jour (nouvelles clés, nouveau groupe), son nom local et son historique restent. Test en tâche 16.

## Prérequis et actions du porteur

- [ ] Travailler dans le worktree de la branche `phase-2-contacts` (superpowers:using-git-worktrees).
- [ ] `cargo install --locked cargo-deny cargo-audit` (déjà fait au plan 1).

| Action du porteur | Bloque | Si elle manque |
|---|---|---|
| Choisir la version d'OpenMLS si la 0.10 n'est pas sortie en stable (épingler la RC, ou rester en 0.9.2 avec les avis justifiés et la garde contre les paniques) | Tâche 7 | S'arrêter et demander, ne rien supposer |
| Accord pour télécharger la grande liste de l'EFF (eff.org, licence CC BY 4.0, empreinte SHA-256 notée) | Tâche 14 | S'arrêter et demander |
| Capture pktmon dans un shell administrateur (spike Tor, étape 5) | Tâche 12 | Faire les tâches 13 à 18 sur le transport en mémoire, la 12 attend |
| Accord pour pousser et lancer le workflow manuel des tests réels sur Linux et macOS | Fin de la tâche 12, tâche 21 | Noter que seuls les résultats Windows existent |
| Récupérer lyrebird (obfs4, Snowflake) et les lignes de ponts officielles du Tor Project | Tâche 19 (étape 4 et tests ignorés) | Le reste de la tâche 19 se fait ; sans les lignes officielles, `builtin` reste vide et seuls les ponts collés marchent |
| Liste de vérifications Slint (`docs/spikes/interface.md`, « À vérifier par le porteur ») | Tâches 20 à 22 | Aucun écran, l'ADR 0007 reste provisoire |
| Accord pour récupérer une police libre à chasse fixe (OFL : JetBrains Mono ou DejaVu Sans Mono) | Tâche 20 | S'arrêter et demander |

## Carte des fichiers

| Crate ou dossier | Rôle |
|---|---|
| `crates/akiba-policy/tests/repo.rs` | Règles du dépôt vérifiées par des tests : pas d'`unsafe` écrit à la main, avis ignorés identiques dans `deny.toml` et `.cargo/audit.toml`, pas de `panic = "abort"`, pas d'`open-url` ni de `@markdown` détourné dans les `.slint`, pas de tiret long dans les documents |
| `crates/akiba-proto` | + plage de versions, `MessageKey`, `RoomId::direct`, `Identity::sign_mls`, messages de l'échange par phrase (`phrase.rs`), trames de session et charge utile des conversations (`session.rs`) |
| `crates/akiba-store` | + contrat d'erreurs, transaction lecture-modification-écriture (`StoreTxn`), format 2 à clé enveloppée, NFC, `Table::Onion` et `Table::Outbox` |
| `crates/akiba-messages` | + `seen.rs` (identifiants vus), déduplication par `MessageKey`, équivoques, bornes, journal permanent en une transaction |
| `fuzz/` | Cibles cargo-fuzz, hors workspace |
| `crates/akiba-mls` | `provider.rs` (fournisseur et sauvegarde scellée), `signer.rs`, `checks.rs`, `dm.rs` (`DmGroup`), `epoch.rs` (`EpochCoordinator`), `guard.rs` |
| `crates/akiba-tor` | `keys.rs`, `transport.rs` (trait), `retry.rs`, `mem.rs` (réseau en mémoire), `arti.rs`, `problems.rs` (couche `tracing`), `authz.rs`, `reach.rs`, `bridges.rs` |
| `crates/akiba-core` | `phrase.rs` + `data/eff_large_wordlist.txt`, `framing.rs`, `handshake.rs`, `contacts.rs`, `session.rs`, `outbox.rs`, `runtime.rs` |
| `crates/akiba-ui-generated` | `build.rs`, `ui/*.slint`, `src/lib.rs` (seulement `slint::include_modules!()`) |
| `crates/akiba-ui` | `src/main.rs` (binaire `akiba`), `src/bridge.rs` (événements du cœur vers l'interface), tests avec le backend de test de Slint |
| `docs/decisions/0013-exception-unsafe-code-interface.md` | Nouvel ADR |

---

## Partie A - Socle durci

### Task 1: Règles du dépôt vérifiées par des tests

**Fichiers :**
- Créer : `crates/akiba-policy/Cargo.toml`, `crates/akiba-policy/src/lib.rs` (une ligne de doc), `crates/akiba-policy/tests/repo.rs`, `.cargo/audit.toml`
- Modifier : `deny.toml` (section `[advisories]` : `ignore = []` commentée), `docs/dependances.md` (aucune crate, une phrase sur `akiba-policy`)

**Interfaces :**
- Produit : six tests que toutes les tâches suivantes doivent garder verts. Aucune dépendance (lecture de fichiers avec la bibliothèque standard, racine du dépôt = `env!("CARGO_MANIFEST_DIR")/../..`).

- [ ] **Étape 1 : tests**

```rust
// Every .rs file of crates/<crate>/{src,tests}, crates/<crate>/build.rs and fuzz/fuzz_targets,
// except crates/akiba-policy itself: no `unsafe` token and no `allow(unsafe_code` outside `//`
// comments. Only exception: crates/akiba-ui-generated/src/lib.rs, whose non-comment lines must all
// be `slint::include_modules!();` or `pub use ...;`. Also: every crates/<crate>/Cargo.toml has
// `[lints] workspace = true`, except akiba-ui-generated, which has `unsafe_code = "deny"`.
#[test] fn no_unsafe_in_handwritten_code()
// Set of RUSTSEC-YYYY-NNNN ids in deny.toml == set in .cargo/audit.toml; every deny.toml entry has a reason.
#[test] fn advisory_ignores_match()
// No `panic = "abort"` in any Cargo.toml (catch_unwind in akiba-mls needs unwinding).
#[test] fn panic_strategy_stays_unwind()
// No `open-url` in any .slint file.
#[test] fn slint_never_opens_urls()
// Every `@markdown(` argument is exactly "\{ident}" or "_\{ident}_".
#[test] fn slint_markdown_only_wraps_interpolations()
// No U+2013 or U+2014 in the .md files of docs/, assets/, crates/, README.md and CLAUDE.md.
#[test] fn docs_use_plain_hyphens()
```

- [ ] **Étape 2 : vérifier que chaque test attrape une faute.** Planter tour à tour `unsafe {}` dans `crates/akiba-proto/src/lib.rs`, un identifiant `RUSTSEC-2023-0071` dans `deny.toml` seulement, un tiret long dans `README.md`.

Run : `cargo test -p akiba-policy`
Attendu : le test concerné échoue à chaque fois avec le fichier et la ligne. Retirer chaque faute.

- [ ] **Étape 3 : tout vérifier**

Run : `cargo test --workspace && cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo deny check && cargo audit`
Attendu : tout passe.

- [ ] **Étape 4 : commit**

```bash
git add crates/akiba-policy .cargo/audit.toml deny.toml docs/dependances.md Cargo.lock
git commit -m "test(policy): repository rules checked by tests"
```

### Task 2: Protocole - plage de versions, clé de déduplication, vecteurs fixes

**Fichiers :**
- Modifier : `crates/akiba-proto/src/lib.rs`, `src/message.rs`, `src/wire.rs`
- Test : `crates/akiba-proto/tests/vectors.rs`, `tests/message.rs`

**Interfaces :**
- Consomme : `SignedMessage`, `AuthoredMessage`, `RoomId` (plan 1).
- Produit :
  - `pub const SUPPORTED_VERSIONS: RangeInclusive<u16> = 1..=1;` ; `decode` et `verify` acceptent toute version de la plage, `UnsupportedVersion(v)` sinon.
  - `wire::peek_version(bytes: &[u8]) -> Result<u16, WireError>` : lit l'entier de version en tête (varint postcard) sans analyser le reste ; `decode` l'appelle d'abord.
  - `MessageKey { pub author: PublicIdentity, pub id: MessageId }` (`Copy`, `Eq`, `Hash`, `Debug`) ; `SignedMessage::key(&self) -> MessageKey`.
  - `AuthoredMessage::signing_bytes(&self) -> Vec<u8>` devient public ; `AuthoredMessage::content_hash(&self) -> [u8; 32]` = SHA-256 de `signing_bytes`.
  - `RoomId::direct(a: &PublicIdentity, b: &PublicIdentity) -> RoomId` = `SHA-256("akiba/dm/v1" ‖ min(a, b) ‖ max(a, b))`, clés comparées en octets.

- [ ] **Étape 1 : tests**

```rust
#[test] fn peek_version_reads_the_leading_varint() // v1 message -> 1; [0x02, 0xFF] -> 2; [] -> Malformed
#[test] fn future_version_is_refused_before_full_parse() // varint 2 + garbage -> UnsupportedVersion(2), not Malformed
#[test] fn content_hash_changes_with_every_signed_field() // room, id, author, sent_at, mode, Text("x") vs Action("x")
#[test] fn message_key_is_author_and_id()
#[test] fn signing_bytes_vector_is_stable() {
    // secret [1; 32], room [9; 32], id [3; 16], sent_at 1_800_000_000_000, Ephemeral, Text("hello"):
    // expected bytes rebuilt by hand: 0x01 (version), 32 x 0x09, 16 x 0x03, the 32-byte public key,
    // varint(1_800_000_000_000), 0x00 (mode), SHA-256(postcard(Body::Text("hello"))).
    // The Ed25519 signature (deterministic, RFC 8032) is then frozen as a hex constant.
}
#[test] fn tampering_is_detected() // id changed, Text<->Action swap, each bit of signature[0], author swapped: BadSignature
#[test] fn direct_room_is_symmetric_and_distinct() // direct(a,b)==direct(b,a), != direct(a,c), != RoomId of any public room
```

- [ ] **Étape 2 : lancer** `cargo test -p akiba-proto`. Attendu : échec de compilation (`MessageKey` introuvable).
- [ ] **Étape 3 : implémenter.** La signature figée de `signing_bytes_vector_is_stable` se relève au premier passage (`cargo test ... -- --nocapture`), puis est collée dans le test : la changer plus tard est une rupture du protocole.
- [ ] **Étape 4 : lancer** `cargo test -p akiba-proto`. Attendu : tout passe, anciens tests compris.
- [ ] **Étape 5 : commit** `git commit -m "feat(proto): supported version range, message key and fixed signing vector"`

### Task 3: Messages - déduplication, équivoques, identifiants vus, bornes, journal atomique

**Fichiers :**
- Modifier : `crates/akiba-store/src/store.rs` (transaction), `crates/akiba-messages/src/{lib.rs, ephemeral.rs, permanent.rs}`
- Créer : `crates/akiba-messages/src/seen.rs`
- Test : `crates/akiba-store/tests/txn.rs`, `crates/akiba-messages/tests/{seen.rs, ephemeral.rs, permanent.rs}`

**Interfaces :**
- Consomme : `MessageKey`, `content_hash` (tâche 2).
- Produit :
  - `EncryptedStore::update<T, E: From<StoreError>>(&self, f: impl FnOnce(&mut StoreTxn<'_>) -> Result<T, E>) -> Result<T, E>` : une transaction d'écriture redb, validée si `Ok`, abandonnée si `Err`. `StoreTxn::{get, put, delete}` ont les signatures des méthodes de `EncryptedStore`.
  - `SEEN_RETENTION: Duration` = `EPHEMERAL_TTL + MAX_FUTURE_SKEW` (12 h 5 min). `SeenCache<C: Clock>::new(clock, capacity)`, `check_and_insert(&mut self, key: MessageKey, hash: [u8; 32]) -> Result<SeenOutcome, SeenFull>` avec `SeenOutcome { New, Same, Conflict }` (`SeenFull` quand il est plein). Une entrée expire à la première des échéances monotone et murale.
  - `EphemeralLimits { max_total: 50_000, max_per_room: 5_000, seen_capacity: 200_000 }` (`DEFAULT`), `EphemeralStore::with_limits(clock, limits)` ; `new` prend `DEFAULT`. `EphemeralError` gagne `Equivocation` et `Full`. Index par `MessageKey` ; `remaining(&self, key: &MessageKey)`.
  - `PermanentLog` : index `room ‖ author ‖ id` → (`seq`, `content_hash`) ; `append` en un seul `update` ; `PermanentError::Equivocation` ; `delete_for_everyone(&self, room: &RoomId, key: &MessageKey) -> Result<bool, PermanentError>` ; `get(&self, room: &RoomId, key: &MessageKey) -> Result<Option<StoredEntry>, PermanentError>`.

- [ ] **Étape 1 : tests**

```rust
// akiba-store/tests/txn.rs
#[test] fn update_reads_its_own_writes()
#[test] fn update_aborts_on_error() // nothing written is visible afterwards
#[test] fn concurrent_updates_do_not_lose_writes() // 2 threads x 100 increments of one counter -> 200
// akiba-messages/tests/seen.rs, ephemeral.rs
#[test] fn purged_message_cannot_be_replayed_after_wall_clock_moves_back() {
    // insert, shift_wall(-3_600_000), advance until purged, insert the same message again:
    // Ok(Duplicate) and len() == 0
}
#[test] fn seen_entries_expire_after_12h05()
#[test] fn same_author_and_id_with_other_content_is_equivocation()
#[test] fn same_id_from_two_authors_are_two_messages()
#[test] fn store_refuses_beyond_limits() // with_limits(max_per_room: 2) -> third is Err(Full)
#[test] fn noncanonical_reencoding_is_never_a_new_message() {
    // rewrite the sent_at varint of a wire message in an overlong form:
    // decode fails (Malformed) or gives the same message, which inserts as Duplicate
}
// akiba-messages/tests/permanent.rs
#[test] fn equivocation_is_refused_and_original_kept()
#[test] fn same_id_different_authors_both_logged()
#[test] fn concurrent_appends_get_distinct_sequences() // 2 threads x 50 -> seqs 0..100, read returns 100
#[test] fn get_and_delete_take_a_message_key()
```

- [ ] **Étape 2 : lancer** `cargo test -p akiba-store --test txn && cargo test -p akiba-messages`. Attendu : échec de compilation.
- [ ] **Étape 3 : implémenter.** `PermanentLog` lit le compteur, l'index et écrit dans la même `StoreTxn`, ce qui lève le contrat « un seul écrivain » du plan 1 (retirer ce commentaire). Aucun cache ni index n'est calculé sur les octets bruts de l'enveloppe.
- [ ] **Étape 4 : tout vérifier** : `cargo test --workspace && cargo clippy --all-targets -- -D warnings`.
- [ ] **Étape 5 : commit** `git commit -m "feat(messages): dedup by author and id, equivocation, seen cache, atomic log"`

### Task 4: Store - contrat d'erreurs

**Fichiers :**
- Modifier : `crates/akiba-store/src/{record.rs, kdf.rs, store.rs, profile.rs}`, `crates/akiba-messages/src/permanent.rs`
- Test : `crates/akiba-store/tests/{store.rs, profile.rs}`, `crates/akiba-messages/tests/permanent.rs`, test unitaire dans `record.rs`

**Interfaces :**
- Produit :
  - `RecordError::Rng` : échec de l'aléa du système, distinct de `Decrypt`. `seal` passe par `pub(crate) fn seal_with(fill: impl FnOnce(&mut [u8]) -> Result<(), getrandom::Error>, ...)`.
  - `KdfError::OutOfMemory` ; `impl From<KdfError> for StoreError` : `OutOfMemory` → `Io(ErrorKind::OutOfMemory)`, `InvalidParams` → `InvalidKdfParams`. Un manque de mémoire à l'ouverture n'est plus `Corrupted`.
  - Après déverrouillage, un enregistrement qui ne s'authentifie pas donne `ProfileError::Damaged` et `PermanentError::Damaged`, jamais `Store(Record(..))`.
  - `open` vérifie que la table `r` existe (`Corrupted` sinon) ; `try_exists` au lieu de `exists` (erreur de droits → `Io`).
  - `create` : `AlreadyExists`, `AlreadyOpen` et `Io` distincts ; les erreurs de `Database::create` passent par la même correspondance que `open`.

- [ ] **Étape 1 : tests**

```rust
#[test] fn rng_failure_is_not_a_decrypt_failure() // in record.rs: seal_with(|_| Err(..)) -> RecordError::Rng
#[test] fn out_of_memory_maps_to_io() // StoreError::from(KdfError::OutOfMemory) is Io(OutOfMemory)
#[test] fn swapped_records_after_unlock_are_damaged() // swap two sealed values with redb directly -> Damaged
#[test] fn permanent_log_reports_swapped_records_as_damaged()
#[test] fn missing_records_table_is_corrupted() // meta written with redb, no "r" table
#[test] fn create_errors_are_distinct() // existing -> AlreadyExists; locked -> AlreadyOpen; dir is a file -> Io
#[cfg(unix)] #[test] fn unreadable_dir_is_io_not_not_found() // chmod 000
```

- [ ] **Étape 2 : lancer** `cargo test -p akiba-store -p akiba-messages`. Attendu : les nouveaux tests échouent.
- [ ] **Étape 3 : implémenter.**
- [ ] **Étape 4 : tout vérifier** : `cargo test --workspace && cargo clippy --all-targets -- -D warnings`.
- [ ] **Étape 5 : commit** `git commit -m "fix(store): distinct, documented error contract"`

### Task 5: Profil - NFC, droits, création atomique, clé de données enveloppée

**Revue sécurité.**

**Fichiers :**
- Modifier : `crates/akiba-store/src/{store.rs, profile.rs, kdf.rs}`, `docs/decisions/0009-stockage-redb-chiffre.md`, `docs/dependances.md`
- Test : `crates/akiba-store/tests/{store.rs, profile.rs}`

**Interfaces :**
- Consomme : `StoreTxn` (tâche 3), contrat d'erreurs (tâche 4).
- Produit :
  - `FORMAT_VERSION = 2`. Table `meta` : `format`, `salt`, `kdf`, `wrap` (72 octets : nonce 24, clé de données chiffrée 32, étiquette 16), `check`. Clé d'enveloppe = Argon2id(mot de passe NFC) ; clé de données = 32 octets aléatoires ; `wrap` = XChaCha20-Poly1305, données associées `"akiba/store/v2/wrap" ‖ salt ‖ kdf`. Les sous-clés viennent de la clé de données (`StoreKeys::from_master`).
  - `kdf::argon2id_32(password: &[u8], salt: &[u8; 16], params: &KdfParams) -> Result<Zeroizing<[u8; 32]>, KdfError>` (utilisé aussi par la phrase, tâche 14).
  - `EncryptedStore::create_with(dir, password, params, initial: &[WriteOp<'_>]) -> Result<EncryptedStore, StoreError>` : tout s'écrit dans `profile.redb.partial`, renommé en `profile.redb` à la fin ; en cas d'échec, le fichier partiel est supprimé. `create` = `create_with(.., &[])`.
  - `EncryptedStore::change_password(&self, old: &[u8], new: &[u8], params: KdfParams) -> Result<(), StoreError>` : seul `wrap` (et `salt`, `kdf`) change.
  - `Profile::create` écrit l'identité et le pseudo par `create_with` ; mots de passe normalisés en NFC avant comptage et dérivation ; `Profile::change_password(&self, store, old: &str, new: &str)`.
  - Sous Unix, le dossier du profil est créé ou remis en 0700.

- [ ] **Étape 1 : tests**

```rust
#[test] fn nfc_and_nfd_passwords_open_the_same_profile() // "caf\u{e9}" vs "cafe\u{301}"
#[test] fn password_length_counts_nfc_characters()
#[cfg(unix)] #[test] fn profile_dir_is_private() // mode & 0o777 == 0o700
#[test] fn failed_create_leaves_no_file() // initial value > MAX_VALUE_BYTES: Err, no .redb nor .partial
#[test] fn leftover_partial_file_is_ignored() // .partial present: open -> NotFound, create -> Ok
#[test] fn change_password_rewraps_without_resealing() // old -> WrongPassword, new -> Ok, sealed bytes of a record unchanged
#[test] fn tampered_kdf_costs_are_refused() // lower m_cost in meta -> WrongPassword (the costs are in the wrap's associated data)
#[test] fn format_1_profile_is_refused() // UnsupportedFormat(1)
#[test] fn tampered_check_with_valid_wrap_is_corrupted()
```

- [ ] **Étape 2 : lancer** `cargo test -p akiba-store`. Attendu : échecs.
- [ ] **Étape 3 : implémenter.** `cargo add -p akiba-store unicode-normalization` ; ligne dans `docs/dependances.md` (normalisation NFC du mot de passe) ; `cargo deny check && cargo audit`.
- [ ] **Étape 4 : ADR 0009** : format 2, clé de données enveloppée, coûts liés à l'enveloppe, NFC, 0700, création atomique ; retirer « la décision ... est à prendre avant le premier vrai profil ».
- [ ] **Étape 5 : tout vérifier** : `cargo test --workspace && cargo clippy --all-targets -- -D warnings`.
- [ ] **Étape 6 : commit** `git commit -m "feat(store): wrapped data key, NFC passwords, atomic and private profile creation"`
- [ ] **Étape 7 : `/security-review`.**

### Task 6: Fuzzing des parseurs

**Fichiers :**
- Créer : `fuzz/Cargo.toml` (hors workspace : `[workspace]` vide, comme les spikes), `fuzz/fuzz_targets/wire_decode.rs`
- Modifier : `Cargo.toml` (`exclude = ["fuzz"]`), `.github/workflows/ci.yml` (job `fuzz`), `docs/dependances.md` (libfuzzer-sys, développement seulement)

**Interfaces :**
- Produit : convention `fuzz/fuzz_targets/<parseur>.rs`, une cible par parseur réseau. Les tâches 9, 15 et 17 en ajoutent (`mls_open`, `phrase_frame`, `session_frame`, `dm_payload`). Chaque parseur a aussi un test proptest « ne panique jamais » sur stable.

- [ ] **Étape 1 : cible** `wire_decode` : `akiba_proto::wire::decode(data)`, puis `verify` si le décodage réussit.
- [ ] **Étape 2 : job CI** `fuzz` sous Ubuntu : `rustup toolchain install nightly`, `cargo install --locked cargo-fuzz`, puis pour chaque cible de `cargo +nightly fuzz list` : `cargo +nightly fuzz run <cible> -- -max_total_time=60`. Un plantage fait échouer le job et garde l'entrée en artefact.
- [ ] **Étape 3 : vérifier** : sous Linux, macOS ou WSL, `cd fuzz && cargo +nightly fuzz run wire_decode -- -max_total_time=60` ; sous Windows, au moins `cargo +nightly fuzz build` ; sinon le job CI fait foi. `cargo deny check` et `cargo audit` dans `fuzz/`.
- [ ] **Étape 4 : commit** `git commit -m "test(fuzz): cargo-fuzz target for the message decoder and CI job"`

## Partie B - MLS à deux

### Task 7: akiba-mls - version, fournisseur, signataire, sauvegarde scellée

**Revue sécurité.**

**Fichiers :**
- Créer : `crates/akiba-mls/{Cargo.toml, src/lib.rs, src/provider.rs, src/signer.rs, src/guard.rs}`
- Modifier : `crates/akiba-proto/src/identity.rs`, `docs/dependances.md`, `deny.toml` et `.cargo/audit.toml` si la 0.9.2 est retenue
- Test : `crates/akiba-mls/tests/{signer.rs, provider.rs}`, `crates/akiba-proto/tests/identity.rs`

**Interfaces :**
- Consomme : `Identity`, `PublicIdentity`, `EncryptedStore`, `StoreTxn`, `Table::MlsState`.
- Produit :
  - `Identity::sign_mls(&self, payload: &[u8]) -> Result<[u8; 64], IdentityError>` : signature Ed25519 brute, **seulement** si `payload[0]` est compris entre 8 et 63 et `payload[1..9] == b"MLS 1.0 "` (libellé `SignContent` de MLS, longueur en varint d'un octet) ; sinon `IdentityError::NotMlsPayload`. Les signatures du socle commencent par `[len] ‖ "akiba/"` : les deux domaines ne se recouvrent pas.
  - `pub const CIPHERSUITE: Ciphersuite = MLS_256_XWING_CHACHA20POLY1305_SHA256_Ed25519;`, `pub const XWING_PUBLIC_KEY_LEN: usize = 1216;`
  - `IdentitySigner<'a>::new(&'a Identity)` implémente `openmls_traits::signatures::Signer` (`SignatureScheme::ED25519`) ; il n'en garde qu'une référence, aucune copie du secret ; `Debug` = empreinte.
  - `credential(identity: &PublicIdentity) -> CredentialWithKey` : `BasicCredential` des 32 octets de la clé publique, `signature_key` = ces mêmes octets.
  - `snapshot(provider: &Provider) -> Zeroizing<Vec<u8>>` (postcard des entrées de `MemoryStorage::values`, triées) ; `restore(bytes: &[u8]) -> Result<Provider, MlsError>` ; `save_group(txn: &mut StoreTxn<'_>, key: &[u8; 32], provider: &Provider) -> Result<(), MlsError>` et `load_group(store: &EncryptedStore, key: &[u8; 32]) -> Result<Option<Provider>, MlsError>` (table `MlsState`).
  - `MlsError { OpenMls(String), Store(StoreError), Damaged, Internal, Broken }` (la tâche 8 ajoute `Refused(Refusal)`) : `OpenMls` ne porte que le nom de l'erreur, jamais de contenu.
  - `guard<T>(f: impl FnOnce() -> Result<T, MlsError>) -> Result<T, MlsError>` : `catch_unwind`, une panique devient `Internal`.
  - Lints de la crate : `#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used, clippy::panic))]` (pas de `expect` comme le `resolve_epoch` du spike).

- [ ] **Étape 0 : version d'OpenMLS.** `cargo search openmls --limit 3`. Si `openmls` 0.10.x et `openmls_libcrux_crypto` 0.5.x sont sortis en stable : les prendre (fonctionnalité `draft-ietf-mls-pq-ciphersuites`). Sinon : **s'arrêter et demander au porteur** (ADR 0008) : épingler `=0.10.0-rc.N`, ou rester en 0.9.2 avec RUSTSEC-2026-0331, -0330 et -0329 justifiés dans `deny.toml` et `.cargo/audit.toml`.
- [ ] **Étape 1 : tests**

```rust
#[test] fn sign_mls_refuses_non_mls_payloads() // [12] ++ b"akiba/msg/v1" ++ x -> NotMlsPayload; [] -> NotMlsPayload
#[test] fn adapter_signature_verifies_with_libcrux() // OpenMlsCrypto::verify_signature(ED25519, ..) on a SignContent payload
#[test] fn adapter_debug_shows_fingerprint_only()
#[test] fn two_member_group_works_with_the_adapter() // kenji creates, adds lina, one message each way
#[test] fn snapshot_roundtrip_restores_group() // snapshot, drop provider, restore, read the next message
#[test] fn saved_group_is_sealed_on_disk() // lina's 32-byte identity key (present in the tree) absent from raw profile.redb
#[test] fn guard_turns_a_panic_into_internal()
```

- [ ] **Étape 2 : lancer** `cargo test -p akiba-mls -p akiba-proto`. Attendu : échec de compilation.
- [ ] **Étape 3 : implémenter.** Dépendances : `openmls`, `openmls_libcrux_crypto`, `openmls_traits` (pas `openmls_basic_credential`, ADR 0008). Lignes dans `docs/dependances.md` ; `cargo deny check && cargo audit`.
- [ ] **Étape 4 : tout vérifier** : `cargo test --workspace && cargo clippy --all-targets -- -D warnings && cargo deny check && cargo audit`.
- [ ] **Étape 5 : commit** `git commit -m "feat(mls): X-Wing provider, identity signer adapter and sealed group storage"`
- [ ] **Étape 6 : `/security-review`.**

### Task 8: akiba-mls - vérifications de tout ce qui est reçu

**Revue sécurité.**

**Fichiers :**
- Créer : `crates/akiba-mls/src/checks.rs`
- Test : `crates/akiba-mls/tests/checks.rs` (et un module `forge` réservé aux tests : KeyPackage à clé courte, credential renommé, comme l'étape 7 du spike)

**Interfaces :**
- Produit :
  - `Refusal { ShortHpkeKey { len: usize }, CredentialMismatch, BadIdentityKey, IdentityChanged, DuplicateIdentity, UnexpectedMember, WrongMemberCount(usize), ExternalSender, Unsupported(ProposalKind) }` ; nouvelle variante `MlsError::Refused(Refusal)`.
  - `ProposalKind { Add, Remove, Update, PreSharedKey, ReInit, ExternalInit, GroupContextExtensions, SelfRemove, AppAck, Custom, Unknown }` ; `kind_of(&Proposal) -> ProposalKind` (`Unknown` pour toute variante future).
  - `check_hpke_key(key: &[u8]) -> Result<(), Refusal>` : 1 216 octets exactement.
  - `leaf_identity(leaf: &LeafNode) -> Result<PublicIdentity, Refusal>` : credential `Basic` égal à `signature_key`, clé valide et non faible ; l'identité est la `signature_key`.
  - `check_key_package(kp: &KeyPackage) -> Result<PublicIdentity, Refusal>` : clé d'initialisation et clé de feuille, puis `leaf_identity`.
  - `TreeView` : pour chaque nœud non vide, sa clé de chiffrement, et pour chaque feuille son identité ; `TreeView::from_tree(&RatchetTree) -> Result<TreeView, MlsError>` (API publique d'OpenMLS, à défaut décodage TLS de l'arbre exporté, RFC 9420 section 12.4.3.3) ; `check_tree(&TreeView) -> Result<Vec<PublicIdentity>, Refusal>` (toutes les clés à 1 216 octets, identités sans doublon).
  - `DmPair { me: PublicIdentity, peer: PublicIdentity }` ; `check_dm_members(identities: &[PublicIdentity], pair: &DmPair) -> Result<(), Refusal>` : exactement 2 feuilles, `me` et `peer`.
  - `check_dm_commit(staged: &StagedCommit, committer: PublicIdentity, pair: &DmPair) -> Result<(), Refusal>` : propositions autorisées = aucune, ou `Update` du seul auteur ; chaque credential de `credentials_to_verify()` et la feuille de `update_path_leaf_node()` gardent l'identité de l'auteur ; puis `check_tree(TreeView::from_tree(&staged.export_ratchet_tree(..)))` et `check_dm_members`. Toute autre proposition : `Unsupported(kind)`. Un expéditeur qui n'est pas membre (`Sender::External`, `NewMemberProposal`, `NewMemberCommit`) : `ExternalSender`.
  - `check_dm_proposal(proposal: &QueuedProposal, sender: PublicIdentity, pair: &DmPair) -> Result<(), Refusal>` (proposition isolée, avant `store_pending_proposal`).

- [ ] **Étape 1 : tests**

```rust
#[test] fn short_init_key_in_key_package_is_refused_without_panic() // ShortHpkeKey { len: 32 }, inside catch_unwind
#[test] fn short_leaf_key_in_key_package_is_refused()
#[test] fn credential_other_than_signature_key_is_refused() // CredentialMismatch
#[test] fn weak_identity_key_is_refused()
#[test] fn update_changing_identity_is_refused()
#[test] fn commit_path_changing_identity_is_refused()
#[test] fn signature_key_rotation_is_refused() // self_update_with_new_signer -> IdentityChanged
#[test] fn check_tree_refuses_any_short_node_key() // TreeView with one 32-byte parent key
#[test] fn check_tree_refuses_duplicate_identities()
#[test] fn dm_members_must_be_me_and_expected_peer() // 3 leaves -> WrongMemberCount(3); other peer -> UnexpectedMember
#[test] fn every_unsupported_proposal_kind_is_refused() {
    // unit level, every ProposalKind except Update; end to end where OpenMLS can produce it:
    // Add, Remove, SelfRemove, PreSharedKey, GroupContextExtensions, ExternalInit (external commit)
}
#[test] fn external_and_new_member_senders_are_refused() // external commit, proposal from an external sender: ExternalSender
#[test] fn honest_self_updates_pass() // either member
```

- [ ] **Étape 2 : lancer** `cargo test -p akiba-mls --test checks`. Attendu : échec de compilation.
- [ ] **Étape 3 : implémenter.** Aucun `match` à joker silencieux : toute variante inconnue d'OpenMLS donne `Unknown`, donc un refus.
- [ ] **Étape 4 : tout vérifier** : `cargo test -p akiba-mls && cargo clippy --all-targets -- -D warnings`.
- [ ] **Étape 5 : commit** `git commit -m "feat(mls): refuse short HPKE keys, identity changes and unsupported proposals"`
- [ ] **Étape 6 : `/security-review`.**

### Task 9: akiba-mls - groupe de conversation à deux

**Revue sécurité.**

**Fichiers :**
- Créer : `crates/akiba-mls/src/dm.rs`, `fuzz/fuzz_targets/mls_open.rs`
- Test : `crates/akiba-mls/tests/dm.rs`

**Interfaces :**
- Consomme : tâches 7 et 8.
- Produit :
  - `PADDING_SIZE: usize = 1024`, `MAX_PAST_EPOCHS: usize = 1`. Configuration : `CIPHERSUITE`, `PURE_CIPHERTEXT_WIRE_FORMAT_POLICY`, arbre dans le Welcome, identifiant de groupe aléatoire de 32 octets.
  - `DmGroup` (ni `Clone` ni contenu dans `Debug`) :
    - `DmGroup::start_join(me: &Identity) -> Result<(PendingJoin, Vec<u8>), MlsError>` : KeyPackage (octets TLS) ; `PendingJoin` reste en mémoire.
    - `DmGroup::create(me: &Identity, peer_key_package: &[u8], expected_peer: Option<PublicIdentity>) -> Result<(DmGroup, Vec<u8>), MlsError>` : vérifie la KeyPackage (tâche 8) **avant** `add_members`, rend le Welcome. `None` dans l'échange par phrase (l'identité vient de la KeyPackage, et le code la confirme), `Some(contact)` quand on recrée le groupe d'un contact connu (tâche 10).
    - `PendingJoin::finish(self, me: &Identity, welcome: &[u8], expected_peer: PublicIdentity) -> Result<DmGroup, MlsError>` : `check_tree` et `check_dm_members` sur l'arbre reçu avant que le groupe ne soit gardé ou sauvegardé.
    - `seal(&mut self, me: &Identity, payload: &[u8]) -> Result<Vec<u8>, MlsError>` ; `open(&mut self, bytes: &[u8]) -> Result<Opened, MlsError>` avec `Opened::Application { sender: PublicIdentity, payload: Zeroizing<Vec<u8>> }` ou `Opened::Commit(IncomingCommit)` (déjà vérifié par `check_dm_commit`, non appliqué ; donne `epoch()` et `hash()` = SHA-256 des octets reçus).
    - `self_update(&mut self, me: &Identity) -> Result<OwnCommit, MlsError>` (`OwnCommit { epoch, bytes, hash }`), `merge_own(&mut self)`, `merge_incoming(&mut self, c: IncomingCommit)`, `clear_own(&mut self)`.
    - `epoch() -> u64`, `last_commit_hash() -> Option<[u8; 32]>`, `peer() -> PublicIdentity`, `key() -> [u8; 32]` (clé d'enregistrement : `RoomId::direct`), `save(&self, txn)`, `DmGroup::load(store, key)`.
    - Chaque méthode publique passe par `guard` ; après une panique, le groupe est `Broken` et refuse tout (la tâche 10 le recrée).

- [ ] **Étape 1 : tests**

```rust
#[test] fn dm_uses_xwing_and_1216_byte_keys()
#[test] fn messages_flow_both_ways_and_survive_reload() // save, reopen the EncryptedStore, load, continue
#[test] fn ciphertext_length_hides_text_length() // len(seal(1 B)) == len(seal(900 B)); len(seal(1100 B)) - len(seal(1 B)) is a positive multiple of 1024
#[test] fn forged_key_package_never_reaches_add_members()
#[test] fn welcome_from_unexpected_issuer_is_refused_and_nothing_is_saved()
#[test] fn opened_sender_is_the_peer_identity()
#[test] fn late_copy_of_an_old_commit_is_refused_without_side_effect()
#[test] fn panicking_group_becomes_broken() // test-only hook makes the next call panic
proptest! { #[test] fn open_never_panics(bytes in vec(any::<u8>(), 0..4096)) }
```

- [ ] **Étape 2 : lancer** `cargo test -p akiba-mls --test dm`. Attendu : échec de compilation.
- [ ] **Étape 3 : implémenter**, puis la cible `mls_open` (un groupe fixe, `open` sur l'entrée).
- [ ] **Étape 4 : tout vérifier** : `cargo test -p akiba-mls && cargo clippy --all-targets -- -D warnings`.
- [ ] **Étape 5 : commit** `git commit -m "feat(mls): two-member conversation group with padding and panic guard"`
- [ ] **Étape 6 : `/security-review`.**

### Task 10: akiba-mls - fenêtre de collecte, départage, reprise

**Revue sécurité.**

**Fichiers :**
- Créer : `crates/akiba-mls/src/epoch.rs`
- Test : `crates/akiba-mls/tests/epoch.rs`

**Interfaces :**
- Consomme : `OwnCommit`, `IncomingCommit` (tâche 9) ; horloge monotone en `Duration` passée par l'appelant.
- Produit (machine à états sans entrée-sortie) :
  - `COLLECTION_WINDOW = 5 s`, `ABANDON_AFTER = 60 s`, `RENEW_AFTER = 6 h`.
  - `EpochCoordinator::new(pair: DmPair)` ; `on_own_commit(&mut self, epoch: u64, hash: [u8; 32], now: Duration)` ; `on_peer_commit(&mut self, epoch: u64, hash: [u8; 32], now: Duration) -> Result<(), EpochError>` (`WrongEpoch` pour une copie en retard) ; `on_peer_ack(&mut self, epoch: u64, hash: [u8; 32])` ; `on_tick(&mut self, now: Duration) -> Vec<EpochAction>` ; `local_sync(&self, group: &DmGroup) -> SyncState` ; `on_peer_sync(&mut self, mine: SyncState, theirs: SyncState) -> Vec<EpochAction>`.
  - `SyncState { group: [u8; 32], epoch: u64, last_hash: Option<[u8; 32]>, pending: Option<[u8; 32]> }`.
  - `EpochAction { MergeOwn, MergePeer { hash: [u8; 32] }, SendAck { epoch: u64, hash: [u8; 32] }, ClearOwn, RetryRenewal, Recreate { initiator: bool }, CloseSession }`.
  - `renewal_due(last_change: Timestamp, now: Timestamp) -> bool` (6 h).
- Règles :
  - au premier commit vu pour une époque (le sien compris), la fenêtre s'ouvre ; à `first_seen + 5 s`, le gagnant est le plus petit SHA-256 parmi les candidats. Gagnant propre : `MergeOwn`, `SendAck`. Gagnant de l'autre : `MergePeer`, `SendAck`, puis `RetryRenewal` si l'on avait un commit ;
  - commit propre sans commit ni accusé de l'autre pendant 60 s : `CloseSession` (on tranche au prochain `Sync`) ;
  - `Sync` : l'autre à `e + 1` avec `last_hash` = mon commit en attente → `MergeOwn` ; l'autre à `e` sans commit en attente → `ClearOwn`, `RetryRenewal` ; les deux en attente à `e` → `ClearOwn` des deux côtés, seul celui dont la clé d'identité est la plus petite fait `RetryRenewal` ; même époque mais `last_hash` différents, écart de plus d'une époque, ou `e + 1` avec un autre hash → `Recreate { initiator: me < peer }` (comparaison des octets des clés).

- [ ] **Étape 1 : tests**

```rust
#[test] fn simultaneous_commits_resolve_identically_whatever_the_order() {
    // kenji sees (kenji, lina), lina sees (lina, kenji): both merge the smallest hash; the loser gets RetryRenewal
}
#[test] fn nothing_is_merged_before_the_window() // tick at 4_999 ms: no action
#[test] fn single_commit_is_merged_after_the_window_and_acked()
#[test] fn lost_ack_is_recovered_by_sync()
#[test] fn peer_that_never_received_the_commit_clears_and_retries()
#[test] fn both_pending_after_reconnect_retry_on_one_side_only()
#[test] fn diverged_branches_recreate_with_exactly_one_initiator()
#[test] fn own_commit_without_answer_closes_the_session_after_60s()
#[test] fn late_copy_of_losing_commit_is_ignored() // WrongEpoch, no action
#[test] fn renewal_is_due_after_6h()
```

- [ ] **Étape 2 : lancer** `cargo test -p akiba-mls --test epoch`. Attendu : échec de compilation.
- [ ] **Étape 3 : implémenter.** Ni `unwrap` ni `expect` (lints de la crate).
- [ ] **Étape 4 : tout vérifier** : `cargo test -p akiba-mls && cargo clippy --all-targets -- -D warnings`.
- [ ] **Étape 5 : ADR 0003** : valeurs retenues (5 s, 60 s, 6 h, `max_past_epochs = 1`, bourrage 1 024), reprise par recréation du groupe à 2, refus du changement de clé de signature.
- [ ] **Étape 6 : commit** `git commit -m "feat(mls): commit collection window, smallest-hash tie-break and recovery"`
- [ ] **Étape 7 : `/security-review`.**

## Partie C - Transport Tor

### Task 11: akiba-tor - clés, trait, essais isolés, réseau en mémoire

**Fichiers :**
- Créer : `crates/akiba-tor/{Cargo.toml, src/lib.rs, src/keys.rs, src/transport.rs, src/retry.rs, src/mem.rs}`
- Modifier : `deny.toml`, `.cargo/audit.toml` (RUSTSEC-2023-0071, `rsa` d'arti, raison : arti ne fait que vérifier des signatures RSA de relais, l'attaque vise le déchiffrement), `docs/dependances.md`
- Test : `crates/akiba-tor/tests/{keys.rs, retry.rs, mem.rs}`

**Interfaces :**
- Produit :
  - `OnionIdentity::from_seed(seed: &[u8; 32]) -> OnionIdentity`, `generate()`, `seed(&self) -> Zeroizing<[u8; 32]>`, `address(&self) -> OnionAddress` (dérivation d'arti : `tor-llcrypto`, `tor-hscrypto`) ; ni `Clone` ni secret dans `Debug`.
  - `OnionAddress` (`Copy`, `Eq`, `Hash`) : `parse(&str)`, `Display` = adresse complète `<56 caractères>.onion`, `Debug` = 8 premiers caractères (l'adresse d'un contact fait partie du graphe social), `to_bytes() -> [u8; 32]`, `from_bytes`.
  - `ClientAuthSecret::{generate(), from_bytes(&[u8; 32]), to_bytes() -> Zeroizing<[u8; 32]>, public() -> ClientAuthPublic}` ; `ClientAuthPublic` (`Copy`, `Eq`, `[u8; 32]`).
  - `IsolationToken::fresh() -> IsolationToken` (compteur global, jamais deux fois le même).
  - `trait Transport: Send + Sync + 'static` : `type Stream: tokio::io::AsyncRead + AsyncWrite + Unpin + Send + 'static` ; `type Service: OnionService<Stream = Self::Stream>` ; `fn connect_once(&self, to: &OnionAddress, isolation: IsolationToken, timeout: Duration) -> impl Future<Output = Result<Self::Stream, ConnectError>> + Send` ; `fn launch(&self, id: &OnionIdentity, authorized: Option<&[ClientAuthPublic]>) -> Result<Self::Service, TransportError>` (`None` = sans restriction) ; `fn set_client_key(&self, to: &OnionAddress, key: Option<&ClientAuthSecret>) -> Result<(), TransportError>`.
  - `trait OnionService: Send + 'static` : `address()`, `set_authorized(&self, keys: Option<&[ClientAuthPublic]>) -> Result<(), TransportError>`, `fn accept(&mut self) -> impl Future<Output = Option<Self::Stream>> + Send`. Le détruire arrête le service.
  - `ConnectError { Timeout, AuthRequired, NotFound, Other(String) }`, `TransportError { Bootstrap(String), Launch(String), Config(String) }`.
  - `RetryPolicy { attempt_timeout: Duration, first_pause: Duration, max_pause: Duration, deadline: Duration }`, `RetryPolicy::PEER` = 20 s, 2 s, 30 s, 3 min ; `connect_with_retry<T: Transport>(t: &T, to: &OnionAddress, policy: &RetryPolicy) -> Result<T::Stream, ConnectError>` : chaque essai a un `IsolationToken::fresh()`.
  - `mem::MemNetwork::new()`, `MemNetwork::transport(&self) -> MemTransport` (`Clone`), modes de test par adresse : `set_down(addr, bool)`, `set_hanging(addr, bool)`, et `attempts(&self, addr) -> Vec<IsolationToken>`. Le service en mémoire refuse un client sans clé autorisée (`AuthRequired`). Flux : `tokio::io::DuplexStream` de 64 Kio.

- [ ] **Étape 1 : tests**

```rust
#[test] fn onion_address_matches_arti() // from_seed([7; 32]).address() == arti's HsId for the same keypair
#[test] fn debug_hides_secrets_and_full_addresses()
#[tokio::test(start_paused = true)] async fn every_attempt_uses_a_fresh_isolation_group() // down for 3 attempts: 4 distinct tokens
#[tokio::test(start_paused = true)] async fn hanging_attempt_is_cut_at_20s()
#[tokio::test(start_paused = true)] async fn retry_gives_up_at_the_deadline()
#[tokio::test] async fn restricted_service_refuses_unauthorized_clients()
#[tokio::test] async fn dropping_the_service_stops_it()
```

- [ ] **Étape 2 : lancer** `cargo test -p akiba-tor`. Attendu : échec de compilation.
- [ ] **Étape 3 : implémenter.** Dépendances : `tokio`, `tor-llcrypto`, `tor-hscrypto`, `zeroize`, `thiserror`, `getrandom`. Lignes dans `docs/dependances.md`, avis `rsa` justifié dans les deux fichiers (le test `advisory_ignores_match` le vérifie) ; `cargo deny check && cargo audit`.
- [ ] **Étape 4 : tout vérifier** : `cargo test --workspace && cargo clippy --all-targets -- -D warnings`.
- [ ] **Étape 5 : commit** `git commit -m "feat(tor): transport trait, isolated retries and in-memory network"`

### Task 12: akiba-tor - transport arti

**Revue sécurité.** **Prérequis porteur : capture pktmon.**

**Fichiers :**
- Créer : `crates/akiba-tor/src/{arti.rs, problems.rs}`, `crates/akiba-tor/tests/{arti.rs, problems.rs}`, `.github/workflows/tor.yml`
- Modifier : `docs/dependances.md`, `docs/decisions/0002-transport-tor-arti.md`

**Interfaces :**
- Consomme : tâche 11.
- Produit :
  - `ArtiTransport::start(dir: &Path) -> impl Future<Output = Result<ArtiTransport, TransportError>>` (la tâche 19 ajoute le paramètre des ponts) ; état et cache dans `dir/tor/{state,cache}` ; magasin de clés `Ephemeral` ; vanguards `Lite` explicites ; `allow_onion_addrs(true)`.
  - `ArtiTransport::progress(&self) -> watch::Receiver<BootstrapProgress>` ; `BootstrapProgress { percent: u8, blocked: Option<String> }`.
  - `impl Transport for ArtiTransport` : `launch` passe par `launch_onion_service_with_hsid` (surnom de service tiré de l'adresse), « restricted discovery » en `static_keys` (surnoms `c000` à `c149`) ; `set_authorized` passe par `RunningOnionService::reconfigure` ; `connect_once` met un nouveau groupe d'isolation à chaque appel ; `set_client_key` passe par `insert_service_discovery_key` et `remove_service_discovery_key`.
  - `problems::TorProblems` (`Clone`) : `descriptor_too_large() -> bool`, `hsdir_rejects() -> u32` ; `problems::layer() -> (impl tracing_subscriber::Layer<S>, TorProblems)`, qui reconnaît les événements d'arti « HsDesc was too large » et « Invalid HS descriptor. Rejected. » (textes d'arti 0.49, revérifiés à chaque montée de version).
  - Fonctionnalités d'arti-client : `tokio`, `rustls`, `compression`, `static-sqlite`, `onion-service-client`, `onion-service-service`, `experimental-api`, `restricted-discovery`, `vanguards`, `ephemeral-keystore` (`pt-client` et `bridge-client` en tâche 19).

- [ ] **Étape 1 : tests**

```rust
// tests/problems.rs (no network)
#[test] fn too_large_descriptor_event_is_surfaced() // synthetic tracing event -> descriptor_too_large()
#[test] fn hsdir_rejects_are_counted()
// tests/arti.rs
#[tokio::test] async fn keys_never_reach_the_disk() {
    // launch a restricted service with seed S and authorized key K, set a client key C;
    // walk dir/tor: no file contains S, the expanded secret, K or C; no "keystore" directory.
    // #[ignore] only if launching needs a bootstrapped client.
}
#[tokio::test] #[ignore = "needs the Tor network"] async fn host_and_connect_roundtrip()
#[tokio::test] #[ignore = "needs the Tor network"] async fn restricted_service_refuses_without_key_and_accepts_with_key()
#[tokio::test] #[ignore = "needs the Tor network"] async fn authorized_keys_change_on_a_running_service() // add -> ok; remove -> new connection refused
#[tokio::test] #[ignore = "needs the Tor network"] async fn ten_restarts_of_a_restricted_service_reconnect() {
    // restart = drop the host ArtiTransport, wait 5 s, start a new one on the same dir and relaunch;
    // client uses connect_with_retry(PEER): at least 9 of 10 reachable within 120 s; print times
}
#[tokio::test] #[ignore = "needs the Tor network"] async fn descriptor_with_150_keys_is_published() // reachable with a key, refused without; print hsdir_rejects()
#[tokio::test] #[ignore = "needs the Tor network"] async fn oversized_descriptor_is_reported() // 375 keys via a test-only bypass of the cap: descriptor_too_large() within 3 min
```

- [ ] **Étape 2 : lancer** `cargo test -p akiba-tor`. Attendu : échec de compilation.
- [ ] **Étape 3 : implémenter.** Vérifier quel fournisseur crypto `rustls` tire (`cargo tree -p akiba-tor -i ring` ou `-i aws-lc-rs`) : aws-lc-rs → s'arrêter et demander (décision 3). Dépendances : `arti-client`, `tor-hsservice`, `tor-rtcompat`, `tracing`, `tracing-subscriber`, `futures`. Lignes dans `docs/dependances.md` ; `cargo deny check && cargo audit`.
- [ ] **Étape 4 : tests réels sous Windows** : `cargo test -p akiba-tor --test arti -- --ignored --test-threads 1 --nocapture`. Si `ten_restarts...` donne moins de 9 sur 10 à 20 s, refaire à 30 s puis 60 s et garder la première valeur qui passe. Noter les temps, la valeur retenue et le nombre de refus HTTP 400 dans l'ADR 0002.
- [ ] **Étape 5 : workflow manuel** `.github/workflows/tor.yml` (`workflow_dispatch`, Windows, macOS, Ubuntu) qui lance la commande de l'étape 4. Le pousser et le lancer seulement avec l'accord du porteur ; sinon noter « Linux et macOS non vérifiés » dans l'ADR 0002.
- [ ] **Étape 6 : ADR 0002** : magasin de clés éphémère, `rustls` et SQLite embarqués (écarts au « tout en Rust »), délai par essai retenu, joignabilité par sonde (tâche 13).
- [ ] **Étape 7 : commit** `git commit -m "feat(tor): arti transport with ephemeral keystore and descriptor problem layer"`
- [ ] **Étape 8 : `/security-review`.**

### Task 13: akiba-tor - plafond des clés autorisées et joignabilité

**Revue sécurité.**

**Fichiers :**
- Créer : `crates/akiba-tor/src/{authz.rs, reach.rs}`
- Test : `crates/akiba-tor/tests/{authz.rs, reach.rs}`

**Interfaces :**
- Consomme : `Transport`, `OnionService`, `MemNetwork`, `connect_with_retry` (tâche 11).
- Produit :
  - `MAX_AUTHORIZED_CLIENTS: usize = 150`. `ClientLabel([u8; 32])` (identité du contact). `AuthorizedClients::new(probe: ClientAuthPublic)` (la clé de la sonde compte) ; `add(&mut self, label: ClientLabel, key: ClientAuthPublic) -> Result<(), AuthzError>` avec `AuthzError::Full { max: 150 }` ; `remove(&mut self, label: &ClientLabel) -> bool` ; `keys(&self) -> Vec<ClientAuthPublic>` ; `len()` ; `remaining()`.
  - `Reachability { Unknown, Reachable { since: Duration }, Unreachable { since: Duration } }` ; `ReachabilityProbe::new()`, `on_result(&mut self, ok: bool, now: Duration) -> Reachability`, `next_delay(&self) -> Duration` (15 s jusqu'au premier succès et après un passage à `Unreachable`, 5 min sinon ; `Unreachable` après 3 échecs de suite).
  - `probe_once<T: Transport>(t: &T, own: &OnionAddress) -> bool` : un essai isolé de 20 s ; le flux ouvert est fermé aussitôt (le côté serveur jette un flux fermé avant le `Hello`, tâche 17).

- [ ] **Étape 1 : tests**

```rust
#[test] fn cap_counts_the_probe_key() // 149 adds ok, the 150th -> Full { max: 150 }
#[tokio::test] async fn full_list_never_reaches_the_transport() // MemTransport records set_authorized sizes <= 150
#[test] fn probe_schedule() // 15 s until success, then 5 min; 3 failures -> Unreachable, back to 15 s
#[tokio::test] async fn reachability_comes_from_the_probe_only() // mem service up: Reachable after one probe; down: Unreachable after 3
#[tokio::test] #[ignore = "needs the Tor network"] async fn reachable_is_reported_before_arti_says_running() // print both times
```

- [ ] **Étape 2 : lancer** `cargo test -p akiba-tor`. Attendu : échecs.
- [ ] **Étape 3 : implémenter.** `reach.rs` ne lit jamais `status().state()` d'arti.
- [ ] **Étape 4 : tout vérifier** : `cargo test --workspace && cargo clippy --all-targets -- -D warnings`.
- [ ] **Étape 5 : ADR 0011** : 150 clés sonde comprise, refus au-delà, couche `problems` contre l'échec silencieux, joignabilité par sonde.
- [ ] **Étape 6 : commit** `git commit -m "feat(tor): authorized-client cap counted by the app and reachability probe"`
- [ ] **Étape 7 : `/security-review`.**

## Partie D - Contacts et conversations

### Task 14: akiba-core - phrase, clés dérivées, code de vérification

**Revue sécurité.** **Prérequis porteur : accord pour la liste de l'EFF.**

**Fichiers :**
- Créer : `crates/akiba-core/{Cargo.toml, src/lib.rs, src/phrase.rs, data/eff_large_wordlist.txt, data/README.md}` (source, date, licence CC BY 4.0, SHA-256)
- Test : `crates/akiba-core/tests/phrase.rs`

**Interfaces :**
- Consomme : `kdf::argon2id_32` (tâche 5), `OnionIdentity`, `ClientAuthSecret` (tâche 11).
- Produit :
  - `WORDS: &[&str]` (7 776 mots, deuxième colonne du fichier, lu tel quel par `include_str!`).
  - `Phrase` (indices `[u16; 6]` effacés à la destruction ; `Display` = mots séparés par une espace ; `Debug` = `Phrase(..)`) ; `Phrase::generate() -> Phrase` ; `Phrase::parse(&str) -> Result<Phrase, PhraseError>` : minuscules ASCII, séparateurs = blancs seulement (vérifier dans le fichier si des mots contiennent un trait d'union) ; `PhraseError { WordCount { found: usize }, UnknownWord { position: usize } }` (position de 1 à 6, jamais le mot).
  - `PHRASE_KDF: KdfParams = KdfParams::PROFILE_DEFAULT`, `PHRASE_TTL = 1 h`.
  - `PhraseKeys::derive(p: &Phrase) -> Result<PhraseKeys, KdfError>` et `derive_with(p, params)` pour les tests ; `onion(&self) -> OnionIdentity`, `client_auth(&self) -> ClientAuthSecret`, `handshake_key(&self) -> &[u8; 32]` ; effacées à la destruction.
  - `VerificationCode(u32)` : `derive(handshake_key: &[u8; 32], transcript: &[u8; 32]) -> VerificationCode` ; `Display` = `"{:04} · {:04}"`.
- Algorithmes que les tests ne fixent pas :

```text
generate: for each of the 6 words, draw u16 from getrandom until v < 62_208 (8 x 7_776); index = v % 7_776
derive:   seed = Argon2id(password = canonical "w1 w2 w3 w4 w5 w6", salt = SHA-256("akiba/phrase/v1/salt")[..16], PHRASE_KDF)
          onion_seed  = HKDF-SHA256(ikm = seed, info = "akiba/phrase/v1/onion", 32)
          client_auth = HKDF-SHA256(ikm = seed, info = "akiba/phrase/v1/client-auth", 32)
          handshake   = HKDF-SHA256(ikm = seed, info = "akiba/phrase/v1/handshake", 32)
code:     prk = HKDF-Extract(salt = "akiba/phrase/v1/code", ikm = handshake)
          n = u64::from_be_bytes(HKDF-Expand(prk, info = transcript, 8)) % 100_000_000
```

- [ ] **Étape 0 : liste.** Avec l'accord du porteur, télécharger `eff_large_wordlist.txt` depuis eff.org dans un dossier neuf, noter l'URL, la date et le SHA-256 dans `data/README.md`, puis le copier dans `crates/akiba-core/data/`.
- [ ] **Étape 1 : tests**

```rust
#[test] fn wordlist_has_7776_unique_lowercase_words()
#[test] fn wordlist_file_matches_pinned_sha256()
#[test] fn generated_phrases_use_the_list() // 10_000 phrases: indices < 7_776, no repeat
#[test] fn parse_normalizes_case_and_whitespace() // "  Orbit\tVELVET\n..." == canonical
#[test] fn parse_reports_the_unknown_word_position() // UnknownWord { position: 3 }; message has no word
#[test] fn parse_refuses_5_or_7_words()
#[test] fn derivation_vector_is_stable() // WORDS[0..6] with FAST params: onion address and code frozen at first run
#[test] fn same_phrase_same_keys_other_phrase_other_keys()
#[test] fn phrase_kdf_is_the_profile_cost()
#[test] fn code_is_two_groups_of_four_digits() // VerificationCode(48_210_736) -> "4821 · 0736"; 7 -> "0000 · 0007"
#[test] fn code_depends_on_the_transcript()
#[test] fn debug_never_prints_words_or_keys()
```

- [ ] **Étape 2 : lancer** `cargo test -p akiba-core --test phrase`. Attendu : échec de compilation.
- [ ] **Étape 3 : implémenter.** Ligne « liste de mots de l'EFF » dans `docs/dependances.md` (donnée, pas une crate ; attribution dans la fenêtre About, tâche 20).
- [ ] **Étape 4 : tout vérifier** : `cargo test -p akiba-core && cargo clippy --all-targets -- -D warnings`.
- [ ] **Étape 5 : commit** `git commit -m "feat(core): six-word passphrase, derived keys and verification code"`
- [ ] **Étape 6 : `/security-review`.**

### Task 15: Échange par phrase

**Revue sécurité.**

**Fichiers :**
- Créer : `crates/akiba-proto/src/phrase.rs`, `crates/akiba-core/src/{framing.rs, handshake.rs}`, `fuzz/fuzz_targets/phrase_frame.rs`
- Test : `crates/akiba-proto/tests/phrase.rs`, `crates/akiba-core/tests/handshake.rs`

**Interfaces :**
- Consomme : `PhraseKeys`, `VerificationCode` (tâche 14), `DmGroup`, `PendingJoin` (tâche 9), `ClientAuthSecret`, `OnionAddress` (tâche 11), `ManualClock`.
- Produit :
  - Protocole (`akiba-proto`) : `PhraseMsg { Hello { commitment: [u8; 32] }, Offer { issuer: PublicIdentity, nick: Nick, nonce: [u8; 32] }, Reveal { nonce: [u8; 32], key_package: Vec<u8>, nick: Nick }, Welcome { welcome: Vec<u8> }, Sealed { mls: Vec<u8> }, Confirmed, Abort { reason: AbortReason } }`, `AbortReason { CodeMismatch, Cancelled, Expired, Used, Invalid }`. `ContactCard { onion: [u8; 32], client_key: [u8; 32] }` (adresse de mon service privé et clé publique que j'utiliserai pour joindre le tien) : charge utile des `Sealed`. `PhraseFrame { version: u16, seq: u32, nonce: [u8; 24], ciphertext: Vec<u8> }`. Champs d'octets bornés : KeyPackage 16 Kio, Welcome et `Sealed` 60 Kio (une trame chiffrée tient en 64 Kio) ; `decode` strict (pas d'octets en trop, version lue d'abord).
  - Engagement et transcription :

```text
commitment = SHA-256(postcard(("akiba/phrase/v1/commit", joiner_nonce, key_package, joiner_nick)))
transcript = SHA-256(postcard(("akiba/phrase/v1/transcript", commitment, issuer, issuer_nick,
                               issuer_nonce, joiner_nonce, key_package, joiner_nick)))
frame keys = HKDF-SHA256(ikm = handshake_key, info = "akiba/phrase/v1/i2j" | "akiba/phrase/v1/j2i", 32)
frame AEAD = XChaCha20-Poly1305, random 24-byte nonce, AD = "akiba/phrase/v1/frame" || version (u16 BE) || seq (u32 BE);
             seq starts at 0 and must be exactly previous + 1 in each direction
```

  - `framing::{write_frame, read_frame}` sur `tokio::io::AsyncRead + AsyncWrite` : longueur sur 4 octets gros-boutiste, 64 Kio + 64 au plus, sinon erreur sans lecture du reste.
  - `PhraseInvites` (côté émetteur) : `InviteId(u64)` ; `issue(&mut self, wall: Timestamp, mono: Duration) -> (InviteId, Phrase)`, `cancel(&mut self, id)`, `admit(&mut self, id, wall, mono) -> Result<(), AbortReason>` : le premier `admit` consomme l'invitation ; ensuite `Used` ; expiration à la première des échéances monotone et murale ; `Cancelled`.
  - `IssuerHandshake::new(keys: &PhraseKeys, me: PublicIdentity, nick: Nick, card: ContactCard)` ; `on_msg(&mut self, me: &Identity, msg: PhraseMsg) -> Result<IssuerStep, HandshakeError>` ; `confirm(&mut self, me: &Identity) -> Result<Vec<PhraseMsg>, HandshakeError>` (crée le `DmGroup`, envoie `Welcome` puis `Sealed(card)`) ; `reject(&mut self) -> PhraseMsg` ; `IssuerStep { Send(Vec<PhraseMsg>), ShowCode(VerificationCode), Done(NewContact), Aborted(AbortReason) }`. Le contact n'existe qu'après `Sealed(carte)` **et** `Confirmed` de l'autre.
  - `JoinerHandshake::new(keys: &PhraseKeys, me: &Identity, nick: Nick, card: ContactCard) -> (JoinerHandshake, PhraseMsg /* Hello */)` ; `on_msg` ; `confirm` ; `reject` ; même `JoinerStep`. Un `Welcome` reçu avant `confirm` est gardé en mémoire et traité seulement après ; le groupe est rejoint avec `expected_peer = Offer.issuer`.
  - `NewContact { identity: PublicIdentity, nick: Nick, onion: OnionAddress, their_key: ClientAuthPublic, reach_key: ClientAuthSecret, group: DmGroup }`.

- [ ] **Étape 1 : tests**

```rust
#[test] fn kenji_and_lina_become_contacts_with_a_phrase() // both confirm; NewContact on both sides, cards crossed, group usable
#[test] fn second_use_is_refused() // Used; no contact
#[test] fn expired_phrase_is_refused() // advance 1 h; also shift_wall(-2 h) does not extend it
#[test] fn cancelled_phrase_is_refused()
#[test] fn code_mismatch_lets_nobody_in() // issuer rejects; or joiner rejects after issuer confirmed: no contact on either side
#[test] fn joiner_keeps_nothing_before_its_own_confirmation()
#[test] fn man_in_the_middle_with_the_phrase_shows_different_codes() // orin relays between kenji and lina
#[test] fn bad_commitment_aborts()
#[test] fn welcome_from_another_identity_than_the_offer_is_refused()
#[test] fn frames_are_bound_to_direction_and_order() // replay, reorder, swapped direction key: error
#[test] fn interrupted_exchange_leaves_no_half_contact() // drop after Offer: invite Used, nothing stored
proptest! { #[test] fn phrase_frame_decode_never_panics(bytes in vec(any::<u8>(), 0..70_000)) }
```

- [ ] **Étape 2 : lancer** `cargo test -p akiba-proto --test phrase && cargo test -p akiba-core --test handshake`. Attendu : échec de compilation.
- [ ] **Étape 3 : implémenter**, puis la cible `phrase_frame`.
- [ ] **Étape 4 : tout vérifier** : `cargo test --workspace && cargo clippy --all-targets -- -D warnings`.
- [ ] **Étape 5 : `docs/securite.md`**, « Devenir contact » : engagement puis révélation, trames chiffrées, confirmation des deux côtés.
- [ ] **Étape 6 : commit** `git commit -m "feat(core): passphrase exchange with commitment, verification code and double confirmation"`
- [ ] **Étape 7 : `/security-review`.**

### Task 16: Carnet de contacts et autorisations du service privé

**Revue sécurité.**

**Fichiers :**
- Créer : `crates/akiba-core/src/contacts.rs`
- Modifier : `crates/akiba-store/src/record.rs` (`Table::Onion = 9`, `Table::Outbox = 10`)
- Test : `crates/akiba-core/tests/contacts.rs`

**Interfaces :**
- Consomme : `NewContact` (tâche 15), `AuthorizedClients` (tâche 13), `DmGroup::save` (tâche 9), `StoreTxn` (tâche 3).
- Produit :
  - `Contact { identity, local_name: Nick, nick_at_add: Nick, onion: OnionAddress, reach_key: ClientAuthSecret, their_key: ClientAuthPublic, room: RoomId, added_at: Timestamp }` ; `Debug` = empreinte et nom local.
  - `ContactBook::load(store: &EncryptedStore) -> Result<ContactBook, ContactError>` ; `upsert(&mut self, store, c: NewContact, now: Timestamp) -> Result<Upsert, ContactError>` avec `Upsert { Added, Updated }` (même identité : nom local et salon gardés, clés, adresse et groupe remplacés) ; `remove(&mut self, store, id: &PublicIdentity) -> Result<bool, ContactError>` ; `rename(&mut self, store, id, name: Nick)` ; `get`, `iter`, `len` ; `can_add(&self) -> bool` (moins de 149 contacts). Enregistrements : table `Contacts`, clé `b"index"` = liste des identités, clé = 32 octets de l'identité ; contact, index et groupe écrits dans une seule `update`.
  - `ContactError::Full { max_contacts: 149 }`, levée **avant** l'échange (au début d'une phrase des deux côtés) et rechargée à `upsert`.
  - `OnionKeys::load_or_create(store) -> Result<OnionKeys, ContactError>` : identité du service privé et clé de la sonde (table `Onion`), créées une fois.
  - `ContactBook::authorized(&self, probe: ClientAuthPublic) -> Result<AuthorizedClients, AuthzError>`.

- [ ] **Étape 1 : tests**

```rust
#[test] fn contacts_survive_reopen_and_are_sealed_on_disk() // raw profile.redb lacks the onion bytes, nicks and keys
#[test] fn re_adding_a_contact_updates_it_and_keeps_its_local_name()
#[test] fn removing_a_contact_revokes_its_key()
#[test] fn the_150th_authorized_key_is_refused_before_any_exchange() // 149 contacts + probe = 150
#[test] fn onion_keys_are_created_once_and_reused() // same address after reopen
#[test] fn failed_write_leaves_index_and_records_consistent()
```

- [ ] **Étape 2 : lancer** `cargo test -p akiba-core --test contacts`. Attendu : échec de compilation.
- [ ] **Étape 3 : implémenter.**
- [ ] **Étape 4 : tout vérifier** : `cargo test --workspace && cargo clippy --all-targets -- -D warnings`.
- [ ] **Étape 5 : commit** `git commit -m "feat(core): sealed contact book and private service authorizations"`
- [ ] **Étape 6 : `/security-review`.**

### Task 17: Sessions de conversation

**Revue sécurité.**

**Fichiers :**
- Créer : `crates/akiba-proto/src/session.rs`, `crates/akiba-core/src/{session.rs, outbox.rs}`, `fuzz/fuzz_targets/{session_frame.rs, dm_payload.rs}`
- Test : `crates/akiba-proto/tests/session.rs`, `crates/akiba-core/tests/session.rs`

**Interfaces :**
- Consomme : `DmGroup`, `EpochCoordinator` (tâches 9 et 10), `ContactBook` (tâche 16), `EphemeralStore`, `PermanentLog` (tâche 3), `framing` (tâche 15).
- Produit :
  - Protocole (`akiba-proto`, qui ne dépend pas d'`akiba-mls`) : `SessionFrame { version: u16, body: SessionBody }`, `SessionBody { Hello { nonce: [u8; 32], identity: PublicIdentity }, Proof { signature: [u8; 64] }, Mls(Vec<u8>), Sync { group: [u8; 32], epoch: u64, last_hash: Option<[u8; 32]>, pending: Option<[u8; 32]> }, Ack { epoch: u64, hash: [u8; 32] }, KeyPackageRequest, KeyPackage(Vec<u8>), Welcome(Vec<u8>), Close }` (champs d'octets : 60 Kio au plus ; `akiba-core` convertit `Sync` en `SyncState`) ; `DmPayload { Message(SignedMessage), Delivered(MessageKey) }` (8 Kio au plus), chiffrée dans `Mls`.
  - Preuve : `identity.sign(b"akiba/session/v1", postcard((role: u8, server_onion: [u8; 32], client_nonce, server_nonce, client_id, server_id)))`, rôle 0 pour le client, 1 pour le serveur. Le serveur refuse une identité qui n'est pas un contact ; le client refuse un serveur dont l'identité n'est pas celle du contact appelé.
  - Authentification séparée de la conversation : `ClientAuth::new(me, &Contact) -> (ClientAuth, SessionFrame)`, `ServerAuth::new(onion)`, `on_frame(..) -> Result<AuthStep { send, peer }, CloseReason>`. Puis `DmSession::new(env, &Contact, group)`, `on_frame(env, frame)`, `flush(env)` (envoie la file d'attente) et `on_tick(env)`, qui rendent tous `Result<Vec<SessionOut>, SessionError>` ; `Env { me, store, ephemeral, outbox, clock }` est emprunté le temps d'un appel ; `into_group()` pour la session qui remplace. `SessionOut { Send(SessionFrame), Deliver(SignedMessage), Delivered(MessageKey), GroupRecreated, Close(CloseReason) }`. Le groupe est enregistré avant que les trames produites ne soient rendues. Aucun message applicatif n'est envoyé tant que le `Sync` n'est pas tranché.
  - Message reçu gardé seulement si : signature valide, version dans la plage, auteur = identité du contact, salon = `RoomId::direct(me, contact)`. Éphémère → `EphemeralStore`, permanent → `PermanentLog`, puis `Delivered`.
  - `RATE_LIMIT = 30 messages par 10 s` : au-delà, `Close(RateLimited)`.
  - `Outbox` : éphémères en mémoire (perdus à la fermeture et après 12 h) ; permanents : clés dans la table `Outbox` (clé = identité du contact), messages relus dans `PermanentLog::get` ; vidée à l'ouverture d'une session, entrée retirée sur `Delivered`.
  - `SessionRegistry::admit(&mut self, contact: &PublicIdentity, client: PublicIdentity) -> Admission { Keep, ReplaceExisting, RejectNew }` : si les deux sens s'ouvrent, on garde la session dont le client a la plus petite clé d'identité.

- [ ] **Étape 1 : tests**

```rust
#[test] fn mutual_proofs_authenticate_both_sides()
#[test] fn unknown_client_is_rejected()
#[test] fn server_with_the_wrong_identity_is_rejected()
#[test] fn proof_for_another_onion_or_nonce_is_rejected()
#[test] fn message_signed_by_someone_else_is_dropped()
#[test] fn message_for_another_room_is_dropped()
#[test] fn ephemeral_goes_to_memory_permanent_to_the_log() // ephemeral marker absent from raw profile.redb
#[test] fn pending_messages_are_delivered_when_the_session_opens()
#[test] fn delivered_ack_clears_the_outbox()
#[test] fn permanent_outbox_survives_restart()
#[test] fn ephemeral_outbox_is_lost_on_restart_and_after_12h()
#[test] fn flood_closes_the_session()
#[test] fn duplicate_sessions_keep_the_same_one_on_both_sides()
#[test] fn key_renewal_during_a_session_converges() // both renew at once, same epoch, messages still flow
#[test] fn diverged_group_is_recreated_and_the_room_is_unchanged()
proptest! { #[test] fn session_frame_decode_never_panics(..) }
proptest! { #[test] fn dm_payload_decode_never_panics(..) }
```

- [ ] **Étape 2 : lancer** `cargo test -p akiba-proto --test session && cargo test -p akiba-core --test session`. Attendu : échec de compilation.
- [ ] **Étape 3 : implémenter**, puis les cibles `session_frame` et `dm_payload`.
- [ ] **Étape 4 : tout vérifier** : `cargo test --workspace && cargo clippy --all-targets -- -D warnings`.
- [ ] **Étape 5 : commit** `git commit -m "feat(core): authenticated conversation sessions, outbox and key renewal"`
- [ ] **Étape 6 : `/security-review`.**

### Task 18: Runtime

**Revue sécurité.**

**Fichiers :**
- Créer : `crates/akiba-core/src/runtime.rs`, `crates/akiba-core/src/events.rs`
- Test : `crates/akiba-core/tests/runtime.rs`

**Interfaces :**
- Consomme : tout ce qui précède ; `Transport` générique (`MemTransport` en test, `ArtiTransport` dans l'app).
- Produit :
  - `Runtime::create_profile(dir: &Path, nick: Nick, password: &str) -> Result<(), UserError>` ; `Runtime::start<T: Transport>(dir: &Path, password: &str, transport: T, clock: impl Clock + Clone + Send + 'static) -> Result<RuntimeHandle, UserError>`.
  - `RuntimeHandle { commands: mpsc::Sender<Command>, events: mpsc::Receiver<Event> }` (non générique, utilisé par l'interface).
  - `Command { CreatePhrase, CancelPhrase(InviteId), JoinWithPhrase(PhraseText), ConfirmCode(ExchangeId), RejectCode(ExchangeId), Send { to: PublicIdentity, mode: MessageMode, body: Body }, SetNick(Nick), RenameContact(PublicIdentity, Nick), RemoveContact(PublicIdentity), Quit }`.
  - `Event { TorProgress(BootstrapProgress), Reachability(Reachability), PhraseCreated { id: InviteId, phrase: PhraseText, expires_at: Timestamp }, ExchangeCode { id: ExchangeId, code: VerificationCode, peer: PublicIdentity, nick: Nick }, ExchangeEnded { id: ExchangeId, outcome: ExchangeOutcome }, Contacts(Vec<ContactView>), ContactOnline { id: PublicIdentity, online: bool }, Message(MessageView), Delivered(MessageKey), Expired(MessageKey), Error(UserError) }`. `UserError` : un cas par message affiché (mot de passe faux, profil déjà ouvert, profil endommagé, phrase refusée, contacts pleins, Tor bloqué, etc.).
  - Types des événements : `ExchangeId(u64)` ; `ExchangeOutcome { Added(ContactView), Refused(AbortReason), Interrupted }` ; `ContactView { identity: PublicIdentity, local_name: Nick, fingerprint: Fingerprint, online: bool }` ; `MessageView { key: MessageKey, room: RoomId, author: PublicIdentity, sent_at: Timestamp, mode: MessageMode, body: Body, state: MessageState }` avec `MessageState { Pending, Delivered, Received }`.
  - Minuteurs : purge de l'éphémère toutes les 60 s (`Expired`), renouvellement vérifié toutes les 10 min, sonde de joignabilité (tâche 13), reconnexion aux contacts (au démarrage, puis toutes les 2 min si la file d'attente n'est pas vide, sinon toutes les 10 min ; 4 connexions à la fois au plus, `connect_with_retry`).
  - Côté serveur : `accept` sur le service privé, puis `Hello` attendu en 20 s, sinon fermeture (cas de la sonde) ; service temporaire de phrase lancé avec `PhraseKeys::onion()` et la seule clé `client_auth().public()`, arrêté à la fin de l'échange, à l'annulation ou à l'expiration.
  - Journaux : aucun texte de message, aucune phrase, aucune adresse onion complète.
  - Écarts décidés pendant la tâche (23/12/2026) : `PhraseText` (effacé à la destruction, masqué dans `Debug`) remplace `Zeroizing<String>` ; au démarrage, les 200 derniers messages permanents de chaque contact arrivent en `Event::Message`, et un `Message` dont la clé est déjà affichée la met à jour ; `Transport::progress()` et `BootstrapProgress` sont dans le trait (la tâche 12 les branche sur arti), et `OnionService::accept` doit supporter l'annulation ; sessions et délais vérifiés toutes les secondes.

- [ ] **Étape 1 : tests** (`MemNetwork`, coûts d'Argon2id réduits par un constructeur réservé aux tests)

```rust
#[tokio::test] async fn two_people_become_contacts_by_phrase_without_lobby() // cadrage: "Devenir contact avec une phrase code, sans passer par le lobby"
#[tokio::test] async fn ephemeral_and_permanent_messages_reach_the_contact()
#[tokio::test] async fn permanent_survives_restart_ephemeral_does_not_and_never_hits_disk() // scan every file of both profile dirs
#[tokio::test] async fn purge_timer_expires_ephemeral_after_12h() // ManualClock
#[tokio::test] async fn message_to_offline_contact_is_delivered_when_both_are_online()
#[tokio::test] async fn no_message_text_or_phrase_in_logs() // capture tracing output with marker strings
#[tokio::test] #[ignore = "needs the Tor network"] async fn two_runtimes_over_real_tor() // phrase, then one message each way
```

- [ ] **Étape 2 : lancer** `cargo test -p akiba-core --test runtime`. Attendu : échec de compilation.
- [ ] **Étape 3 : implémenter.**
- [ ] **Étape 4 : tout vérifier** : `cargo test --workspace && cargo clippy --all-targets -- -D warnings`. Si la tâche 12 est faite : `cargo test -p akiba-core --test runtime -- --ignored`, et l'ajouter au workflow `tor.yml`.
- [ ] **Étape 5 : commit** `git commit -m "feat(core): runtime wiring transport, contacts, sessions and timers"`
- [ ] **Étape 6 : `/security-review`.**

### Task 19: Ponts

**Revue sécurité.** **Prérequis porteur : lyrebird et lignes de ponts officielles.**

**Fichiers :**
- Créer : `crates/akiba-tor/src/bridges.rs`, `crates/akiba-tor/tests/bridges.rs`
- Modifier : `crates/akiba-tor/src/arti.rs`, `crates/akiba-core/src/runtime.rs`, `docs/spikes/tor.md` (étape 4 terminée), `docs/decisions/0002-transport-tor-arti.md`

**Interfaces :**
- Consomme : `ArtiTransport::start` (tâche 12).
- Produit :
  - `BridgeKind { Obfs4, Snowflake, WebTunnel }` ; `BridgeKind::leaves_tor(&self) -> bool` (vrai pour Snowflake et WebTunnel : l'interface prévient).
  - `BridgeConfig { kind: BridgeKind, lines: Vec<String> }` ; `bridges::builtin(kind) -> &'static [&'static str]` (lignes recopiées de la source officielle du Tor Project, version et date notées en commentaire) ; `BridgeConfig::pasted(kind, text: &str) -> Result<BridgeConfig, BridgeError>`.
  - `lyrebird_path() -> PathBuf` : à côté de l'exécutable (`lyrebird.exe` sous Windows) ; `BridgeError { LyrebirdMissing(PathBuf), BadLine { line: usize }, Empty }`.
  - `ArtiTransport::start(dir: &Path, bridges: Option<&BridgeConfig>)` : nouveau paramètre ; vérifie lyrebird avant de lancer arti.
  - Fonctionnalités d'arti-client en plus : `pt-client`, `bridge-client`.

- [ ] **Étape 1 : tests**

```rust
#[test] fn missing_lyrebird_is_a_clear_error_not_a_stuck_bootstrap()
#[test] fn builtin_lines_parse()
#[test] fn pasted_lines_are_validated() // BadLine { line: 2 }
#[test] fn snowflake_and_webtunnel_are_flagged_as_leaving_tor()
#[tokio::test] #[ignore = "needs lyrebird and the network"] async fn bootstrap_through_obfs4()
#[tokio::test] #[ignore = "needs lyrebird and the network"] async fn bootstrap_through_snowflake()
```

- [ ] **Étape 2 : lancer** `cargo test -p akiba-tor --test bridges`. Attendu : échec de compilation.
- [ ] **Étape 3 : implémenter.** `cargo deny check && cargo audit` (fonctionnalités ajoutées).
- [ ] **Étape 4 : mesure réelle** avec lyrebird posé à côté du binaire de test et `spikes/tor-onion/scripts/watch-conns.ps1` en route : obfs4 ne joint que les adresses IP des ponts ; Snowflake : destinations notées. Résultats dans `docs/spikes/tor.md` (étape 4) et l'ADR 0002.
- [ ] **Étape 5 : commit** `git commit -m "feat(tor): obfs4, Snowflake and WebTunnel bridges through lyrebird"`
- [ ] **Étape 6 : `/security-review`.**

## Partie E - Interface

### Task 20: Crates d'interface, ADR 0013, polices, licences

**Revue sécurité.** **Prérequis porteur : liste de vérifications Slint, accord pour la police.**

**Fichiers :**
- Créer : `docs/decisions/0013-exception-unsafe-code-interface.md`, `crates/akiba-ui-generated/{Cargo.toml, build.rs, src/lib.rs, ui/theme.slint, ui/about.slint, ui/app.slint}`, `crates/akiba-ui/{Cargo.toml, src/lib.rs, src/main.rs, tests/ui.rs}`, `assets/fonts/<police>/` (fichier et licence OFL)
- Modifier : `deny.toml`, `.cargo/audit.toml`, `docs/dependances.md`, `docs/decisions/0007-interface-native-slint.md`, `CLAUDE.md` (règle 8 : renvoi vers l'ADR 0013)

**Interfaces :**
- Produit :
  - `akiba-ui-generated` : `[lints.rust] unsafe_code = "deny"` (sa propre table, pas `workspace = true`), `src/lib.rs` = `slint::include_modules!();` et des `pub use` ; `build.rs` copie BM Biscuit sous un nom en minuscules et compile `ui/app.slint` (style `fluent-dark`).
  - `akiba-ui` : `[lints] workspace = true` (`forbid`) ; binaire `akiba` ; réexporte et utilise les types générés, dont `AppWindow` (fenêtre principale, vide à ce stade). Si les types générés ne s'utilisent pas depuis une autre crate, garder une seule crate en `deny` et s'appuyer sur `no_unsafe_in_handwritten_code` ; le noter dans l'ADR 0013.
  - slint 1.19.1 avec `default-features = false` et `std`, `backend-winit`, `renderer-femtovg`, `renderer-software`, `accessibility`, `compat-1-2`.
  - Composants Slint de base : `Theme` (couleurs de la maquette 2, police à chasse fixe embarquée par défaut), `AboutWindow` (BM Biscuit, crédits de la police du titre, de la police à chasse fixe et de la liste de l'EFF, `AboutSlint` sous une `TouchArea`), `MessageText` (`StyledText`, `selectable: true`, `@markdown("\{text}")`) et `ActionText` (`@markdown("_\{text}_")`).
  - ADR 0013 : contexte (code généré marqué `#[allow(unsafe_code)]`, `forbid` impossible), décision (deux crates, test de règles de la tâche 1), conséquences (à revérifier à chaque montée de Slint).

- [ ] **Étape 0 : prérequis.** Le porteur a passé la liste « À vérifier par le porteur » de `docs/spikes/interface.md` : noter le résultat dans l'ADR 0007 (statut confirmé, ou point bloquant : s'arrêter). Avec son accord, récupérer la police OFL dans un dossier neuf, noter source, version et SHA-256.
- [ ] **Étape 1 : tests**

```rust
#[test] fn generated_types_are_usable_from_the_forbid_crate() // AppWindow::new() through akiba-ui under the testing backend
#[test] fn about_click_never_opens_a_url() // port of the spike's step8 test, every element of AboutWindow
#[test] fn message_text_is_drawn_raw() // "<b>x</b>", "**x**", "[a](b)", "_y_": same ink width as a plain Text
#[test] fn action_text_is_drawn_raw_in_italics() // "*x*" and "_x_" stay literal inside "_\{text}_"
#[test] fn ui_uses_the_embedded_mono_font() // default font family is the embedded one; width("MMMM") == 4 * width("M")
#[test] fn title_size_follows_breakpoints_and_scale() // port of the spike's step2 and step3 tests
#[test] fn about_credits_the_fonts_and_the_wordlist()
```

- [ ] **Étape 2 : vérifier le garde-fou.** Planter `#[allow(unsafe_code)] fn x() { unsafe {} }` dans `crates/akiba-ui/src/lib.rs` : `cargo build -p akiba-ui` échoue (`forbid`) et `cargo test -p akiba-policy` aussi. Le retirer.
- [ ] **Étape 3 : lancer** `cargo test -p akiba-ui`. Attendu : échec, puis implémenter jusqu'au vert (profil debug, informations de débogage nécessaires au backend de test).
- [ ] **Étape 4 : licences.** `cargo deny check` : autoriser seulement ce qu'il réclame parmi `LicenseRef-Slint-Royalty-free-2.0`, `BSL-1.0`, `Unlicense` ; avis « non maintenu » (`chrono` RUSTSEC-2026-0543, `pin-utils` RUSTSEC-2026-0441) justifiés dans `deny.toml` et `.cargo/audit.toml` s'ils sont encore compilés ; `cargo audit`.
- [ ] **Étape 5 : tout vérifier** : `cargo test --workspace && cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo deny check && cargo audit`.
- [ ] **Étape 6 : commit** `git commit -m "feat(ui): split generated Slint code from forbid-unsafe UI crate, ADR 0013"`
- [ ] **Étape 7 : `/security-review`.**

### Task 21: Premiers écrans - profil, déverrouillage, Tor, ponts

**Fichiers :**
- Modifier : `crates/akiba-ui-generated/ui/{app.slint, profile.slint, tor.slint}`, `crates/akiba-ui/src/{bridge.rs, main.rs}`
- Test : `crates/akiba-ui/tests/ui.rs`

**Interfaces :**
- Consomme : `Runtime::create_profile`, `Runtime::start`, `UserError`, `Event::TorProgress`, `BridgeKind` (tâches 18 et 19).
- Produit :
  - `CreateProfileScreen` : pseudo (règles du plan 1), mot de passe et confirmation, indicateur de robustesse en texte (« weak », « fair », « strong », jamais par la couleur seule ; 8 caractères au moins après NFC).
  - `UnlockScreen` : un message distinct par `UserError` (« Wrong password », « Akiba is already open with this profile », « This profile is damaged »...).
  - `TorScreen` : barre et pourcentage ; après 60 s sans progrès ou si `blocked`, « Tor seems blocked on this network. Use a bridge? » avec obfs4, Snowflake, WebTunnel et « Paste bridges », et l'avertissement « Snowflake and WebTunnel reach the bridge outside Tor » pour ces deux-là.
  - `bridge::apply(event: &Event, ui: &AppWindow)` : seul point qui convertit les événements du cœur en propriétés Slint ; textes de messages passés tels quels aux composants de la tâche 20.

- [ ] **Étape 1 : tests**

```rust
#[test] fn profile_screen_tab_order_and_labels()
#[test] fn strength_meter_is_text_not_color_only()
#[test] fn each_unlock_error_has_its_own_message()
#[test] fn bridges_are_offered_when_tor_is_stuck() // fake progress stuck at 0 % for 60 s
#[test] fn snowflake_shows_the_outside_tor_warning()
```

- [ ] **Étape 2 : lancer** `cargo test -p akiba-ui`. Attendu : échecs.
- [ ] **Étape 3 : implémenter.** `main.rs` : création ou déverrouillage, puis `ArtiTransport::start` dans `<profil>/tor`, puis `Runtime::start`. Dossier du profil : `--profile <dossier>` s'il est donné (deux profils sur un même PC, tâche 22), sinon `%APPDATA%\Akiba` sous Windows, `~/Library/Application Support/Akiba` sous macOS, `$XDG_DATA_HOME/akiba` ou `~/.local/share/akiba` sous Linux, lus par `std::env` sans nouvelle dépendance.
- [ ] **Étape 4 : regarder** : `cargo run -p akiba-ui --release` ; comparer à la maquette 4 aux quatre paliers.
- [ ] **Étape 5 : tout vérifier** : `cargo test --workspace && cargo clippy --all-targets -- -D warnings`.
- [ ] **Étape 6 : commit** `git commit -m "feat(ui): profile creation, unlock and Tor bootstrap screens with bridges"`

### Task 22: Fenêtre principale - contacts par phrase et conversations

**Fichiers :**
- Modifier : `crates/akiba-ui-generated/ui/{app.slint, phrase.slint, conversation.slint, status.slint}`, `crates/akiba-ui/src/{bridge.rs, commands.rs}`
- Test : `crates/akiba-ui/tests/ui.rs`

**Interfaces :**
- Consomme : `Command`, `Event` (tâche 18).
- Produit :
  - Colonne de gauche : titre, section « Direct » (nom local et marque de contact ; un pseudo partagé par deux contacts s'affiche `nick#a3f9c2e1`), bouton « Add a contact » ; les autres sections apparaîtront aux plans 3 et 5.
  - Phrase, côté émetteur (maquette 2 adaptée) : « Add a contact », « Passphrase · single use · expires in 59:12 », les 6 mots, « Give it in person or through another channel. Never post it in a room. », « Copy », « Cancel ». Puis « Someone used this passphrase. Compare this code with them, out loud or on a call: », le code, « It matches, add them » et « It doesn't match ».
  - Phrase, côté invité : champ de saisie, « Connecting through Tor... », le code, « It matches » et « It doesn't match », puis « Waiting for kenji to confirm... » ; fin : « kenji is now one of your contacts. »
  - Conversation : marge « EPH 11h59 » ou « PERM » encadré, heure, pseudo, texte brut (`MessageText`, `ActionText` pour `/me`) ; bouton de mode (« Ephemeral · 12h ▾ » ou « Permanent ▾ ») ; état « pending » d'un message non livré, avec l'explication : « Delivered only when you are both online. Ephemeral messages are lost after 12 h or when you close Akiba. »
  - En-tête de la conversation : nom local, empreinte, « Rename » (nom local) et « Remove contact » (avec confirmation).
  - `commands::parse(input: &str) -> ParsedInput` avec `ParsedInput { Text(String), Action(String), Msg { to: String, text: String }, Nick(String), SetMode(MessageMode), NotAvailableYet(String), Unknown(String) }` : `/msg pseudo texte`, `/me action`, `/nick pseudo`, `/eph`, `/perm` ; les commandes de salon de la conception (5.11) donnent `NotAvailableYet` (« Not available yet ») ; un texte sans `/` est un message.
  - Barre d'état : « Tor: connected » ou le pourcentage, « Onion service: reachable » ou « not reachable yet » (depuis `Reachability`), « Peers: n » (sessions ouvertes), « Profile: unlocked ». La capacité arrivera au plan 7.
  - Accessibilité : conversation courante exposée comme sélectionnée, liste dans un `FocusScope`, bouton de mode en région vivante, tout au clavier.

- [ ] **Étape 1 : tests**

```rust
#[test] fn issuer_flow_shows_phrase_countdown_and_code() // "4821 · 0736"
#[test] fn joiner_must_confirm_too()
#[test] fn mismatch_shows_that_nobody_was_added()
#[test] fn interrupted_exchange_offers_a_new_phrase()
#[test] fn eph_and_perm_margins_differ_without_color()
#[test] fn pending_message_explains_the_delivery_limit()
#[test] fn commands_are_parsed() // "/msg lina hi", "/me waves", "/eph", "/perm", "/nick sam", "/join #x" -> NotAvailableYet
#[test] fn status_bar_reachability_comes_from_the_probe()
#[test] fn duplicate_nicks_show_fingerprints()
#[test] fn current_conversation_is_exposed_as_selected()
#[test] fn keyboard_reaches_every_control_once()
```

- [ ] **Étape 2 : lancer** `cargo test -p akiba-ui`. Attendu : échecs.
- [ ] **Étape 3 : implémenter.**
- [ ] **Étape 4 : essai réel** (si la tâche 12 est faite) : deux profils sur le même PC (deux dossiers), phrase, code, messages EPH et PERM, fermeture et réouverture.
- [ ] **Étape 5 : tout vérifier** : `cargo test --workspace && cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo deny check && cargo audit`.
- [ ] **Étape 6 : commit** `git commit -m "feat(ui): main window, passphrase dialogs and direct conversations"`

## Partie F - Fin de phase

### Task 23: Documents, CI, revues

**Fichiers :**
- Modifier : `docs/plan-realisation.md` (phase 2 cochée, ce qui reste noté), `docs/superpowers/plans/2026-12-18-akiba-feuille-de-route.md` (état du plan 2 ; nouvelles contraintes pour le plan 3 : double confirmation de la phrase de salon, répartition des clés sur plusieurs services privés, deux moitiés du contrôle d'unicité à l'ajout à tester séparément, suppression pour tous d'un message permanent, conversations comprises), `docs/securite.md`, `README.md`, ADR touchés et non encore mis à jour

- [ ] **Étape 1 : documents.** Vérifier que chaque contrainte « Plan 2 » des deux sections reportées de la feuille de route renvoie à la tâche et au test qui la couvrent (tableau en fin de ce plan) ; ce qui n'est pas fait est reporté, avec son plan.
- [ ] **Étape 2 : CI.** Pousser seulement avec l'accord du porteur. Jobs `lint`, `test` (3 OS), `fuzz` verts ; workflow `tor.yml` lancé à la main si le porteur l'accepte.
- [ ] **Étape 3 : revues.** `/code-review high`, puis `/security-review`, puis la revue finale (superpowers:requesting-code-review, sur le modèle le plus capable). Corriger, revérifier (superpowers:verification-before-completion).
- [ ] **Étape 4 : commit** `git commit -m "docs: close phase 2, carry remaining constraints to plan 3"`
- [ ] **Étape 5 :** superpowers:finishing-a-development-branch. Ni fusion dans `main` ni poussée sans le oui du porteur.

---

## Correspondance des contraintes reportées

| Contrainte (feuille de route) | Tâche | Test |
|---|---|---|
| Nouveau groupe d'isolation par essai, délai par essai | 11, 12 | `every_attempt_uses_a_fresh_isolation_group`, `hanging_attempt_is_cut_at_20s`, `ten_restarts_of_a_restricted_service_reconnect` |
| 150 clés comptées par l'app, échec silencieux au-delà de 365 | 13, 12, 16 | `cap_counts_the_probe_key`, `full_list_never_reaches_the_transport`, `oversized_descriptor_is_reported`, `the_150th_authorized_key_is_refused_before_any_exchange` |
| Joignabilité sans `State::Running` | 13, 12 | `reachability_comes_from_the_probe_only`, `reachable_is_reported_by_the_probe` (nom changé en tâche 12 : l'ordre d'arti varie, il n'est pas testé) |
| Ajout et retrait de clés sur un service en marche, redémarrages face à un service restreint | 12 | `authorized_keys_change_on_a_running_service`, `ten_restarts_of_a_restricted_service_reconnect` |
| Refus HTTP 400 des HSDirs à 150 clés | 12 | `descriptor_with_150_keys_is_published`, `hsdir_rejects_are_counted` |
| Avis `rsa` d'arti | 11 | `advisory_ignores_match` |
| Identité MLS = `signature_key` | 8 | `credential_other_than_signature_key_is_refused`, `signature_key_rotation_is_refused` |
| Longueur des clés HPKE (KeyPackage, `Update`, chemin, arbre du commit préparé, Welcome) | 8, 9 | `short_init_key_in_key_package_is_refused_without_panic`, `short_leaf_key_in_key_package_is_refused`, `check_tree_refuses_any_short_node_key`, `welcome_from_unexpected_issuer_is_refused_and_nothing_is_saved` |
| Identité en double à l'entrée par un Welcome | 8, 9 | `check_tree_refuses_duplicate_identities`, `dm_members_must_be_me_and_expected_peer` |
| Fenêtre de collecte et plus petite empreinte à 2 | 10, 17 | `simultaneous_commits_resolve_identically_whatever_the_order`, `key_renewal_during_a_session_converges` |
| Délai d'abandon, reprise d'une mauvaise branche | 10, 17 | `own_commit_without_answer_closes_the_session_after_60s`, `diverged_group_is_recreated_and_the_room_is_unchanged` |
| Bourrage des messages | 9 | `ciphertext_length_hides_text_length` |
| `Signer` sur la clé du socle | 7 | `adapter_signature_verifies_with_libcrux`, `sign_mls_refuses_non_mls_payloads` |
| Aides du spike : pas d'`expect`, `Unsupported` et expéditeurs externes testés, ordre différent selon les membres | 7, 8, 10 | lints de `akiba-mls`, `every_unsupported_proposal_kind_is_refused`, `external_and_new_member_senders_are_refused`, `simultaneous_commits_resolve_identically_whatever_the_order` |
| Garde-fou `unsafe_code` de l'interface, ADR | 1, 20 | `no_unsafe_in_handwritten_code`, `generated_types_are_usable_from_the_forbid_crate` |
| Pas de `Platform.open-url`, `TouchArea` sur `AboutSlint` | 1, 20 | `slint_never_opens_urls`, `about_click_never_opens_a_url` |
| `deny.toml` et `.cargo/audit.toml` | 1, 11, 20 | `advisory_ignores_match`, `cargo deny check` réel |
| Tests d'interface avec la police embarquée | 20 | `ui_uses_the_embedded_mono_font` |
| Texte brut en italique (`_\{text}_`) | 1, 20 | `slint_markdown_only_wraps_interpolations`, `action_text_is_drawn_raw_in_italics` |
| Liste de vérifications Slint avant le premier écran | 20 | étape 0 |
| Clé de déduplication (auteur, identifiant), équivoque | 2, 3 | `same_author_and_id_with_other_content_is_equivocation`, `equivocation_is_refused_and_original_kept` |
| Plage de versions, version lue d'abord | 2 | `future_version_is_refused_before_full_parse` |
| Jamais d'index sur les octets bruts | 3 | `noncanonical_reencoding_is_never_a_new_message` |
| Journal permanent en une transaction | 3 | `concurrent_appends_get_distinct_sequences` |
| Identifiants vus 12 h + 5 min, bornes, minuteur de purge | 3, 18 | `purged_message_cannot_be_replayed_after_wall_clock_moves_back`, `store_refuses_beyond_limits`, `purge_timer_expires_ephemeral_after_12h` |
| cargo-fuzz, vecteurs fixes, falsifications | 2, 6, 9, 15, 17 | `signing_bytes_vector_is_stable`, `tampering_is_detected`, cibles `fuzz/` |
| Contrat d'erreurs avant l'interface | 4 | tests de la tâche 4 |
| NFC, 0700, création abîmée, clé enveloppée | 5 | tests de la tâche 5 |
