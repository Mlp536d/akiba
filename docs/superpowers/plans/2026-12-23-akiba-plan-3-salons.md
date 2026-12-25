# Akiba plan 3 - Salons privés : rôles, invitations, sanctions, ordre des changements

> **Pour les agents :** sous-skill requise : superpowers:executing-plans (exécution native, choisie par le porteur), tâche par tâche. Les étapes se cochent (`- [ ]`). Chaque tâche marquée **Revue sécurité** se termine par `/security-review` avant de passer à la suivante. Une session = 2 ou 3 tâches (`CLAUDE.md`, « Sessions »). Fin de phase : `/code-review high`, `/security-review`, CI verte, puis une revue finale (tâche 20).

**Objectif :** des proches créent un salon privé, y font entrer quelqu'un par invitation ou par phrase, y discutent en éphémère ou en permanent, avec un owner, des modérateurs et des sanctions, sans que personne d'autre ne sache que le salon existe.

**Architecture :** les conversations sont d'abord complétées (place disque, effacement, version 2 du protocole). Les règles d'un salon sont une fonction pure (`RoomState::apply`), dont l'état est rangé dans le contexte du groupe MLS : tous les membres d'une même époque ont donc la même table des rôles. Chaque changement est un commit accompagné d'un certificat signé ; la chaîne des certificats permet de choisir la même branche partout quand le salon s'est scindé, et le membre qui s'est trompé de branche revient par un commit externe. Chaque salon a son propre service onion privé et ses propres liaisons, chiffrées en hybride ; les conversations à deux gardent les leurs.

**Stack :** Rust 1.100.1, édition 2024, dépendances du plan 2. Une seule nouvelle dépendance : `unicode-security` 0.1.3 (tâche 6) ; `unicode-normalization`, déjà utilisée par `akiba-store`, sert aussi à `akiba-proto`.

**Conception :** [2026-12-18-akiba-conception.md](../specs/2026-12-18-akiba-conception.md), sections 5.1 à 5.5, 5.9 à 5.11, 6.2 à 6.5, 6.8 et 7. ADR 0003, 0004, 0005, 0010, 0011. [Sécurité](../../securite.md). [Feuille de route](2026-12-18-akiba-feuille-de-route.md), « Contraintes reportées » des plans 0 et 2. La conception l'emporte sur tout le reste.

## Contraintes globales

- Code, identifiants, commentaires, commits et interface en anglais. Documents en français, sans tiret demi-cadratin ni cadratin.
- « Un salon privé n'existe pas pour les non-membres : ni dans l'annuaire, ni dans le lobby, ni dans le trafic qu'ils relaient. »
- Rôles (5.2) : seul le owner fait `/op`, `/deop`, `/owner` et change les réglages ; owner et modérateurs font `/invite`, `/kick`, `/ban`, `/unban`, `/topic`. Cible des sanctions : « n'importe qui sauf le owner, y compris un modérateur ». « Un modérateur banni perd son rôle. »
- Owner qui part : « `/owner pseudo` transmet le salon. Sinon, le modérateur nommé le plus tôt devient owner. S'il n'y a aucun modérateur, l'app prévient avant `/part` que le salon restera sans owner. » Profil perdu : « pas de reprise automatique après un délai ».
- Ordre (6.4) : « tous les nœuds gardent celle du owner, puis celle du modérateur nommé le plus tôt, puis, entre simples membres, celle dont l'empreinte est la plus petite. L'auteur de la validation écartée la propose à nouveau. » Empreinte : SHA-256 des octets du commit.
- « N'importe quel membre peut valider » un départ ou le renouvellement de ses propres clés. Personne n'ajoute ni n'exclut quelqu'un d'autre sans être owner ou modérateur.
- Phrase : 6 mots, usage unique, une heure, annulable. **Les deux personnes confirment le code** (décision du porteur, 23/12/2026). « Une phrase déjà utilisée, expirée ou annulée est refusée. Si les codes ne correspondent pas, personne n'entre. »
- Réglages, « tous deux désactivés par défaut » : « Ephemeral only » (« L'activer n'efface pas les messages permanents déjà écrits ») et « History for new members » (« Désactivé, il ne voit que ce qui est écrit après »).
- Suppression d'un message permanent pour tous : par l'auteur, ou par le owner et les modérateurs dans leur salon.
- Suite MLS 0x004D ; toute clé HPKE reçue fait 1 216 octets ; bourrage 1 024 ; toute confidentialité en hybride X25519 + ML-KEM.
- Éphémère jamais écrit sur disque ; le reste chiffré avec la clé du profil. `zeroize` sur les secrets. Aucun message, phrase, adresse complète, nom de salon ni identité dans les journaux.
- Seule `akiba-tor` ouvre une connexion. 150 clés autorisées au plus par service, sonde comprise.
- Tout ce qui est reçu : taille bornée, analyse stricte, cible de fuzzing, test proptest « ne panique jamais ».
- Clippy : ni `unwrap`, ni `expect`, ni `panic` hors tests dans `akiba-mls` et `akiba-core`.
- Pas de nouvelle dépendance sans `cargo deny check`, `cargo audit` et une ligne dans `docs/dependances.md`.
- Pseudos inventés dans les tests : kenji (owner), lina et noor (modérateurs ou membres), sam, yuki, orin.

## Décisions du porteur (23/12/2026)

1. **Place disque** : une limite de 200 Mo de messages permanents par contact, et une commande « effacer la conversation », locale.
2. **Tor** : au premier lancement, l'application demande avant toute connexion : direct ou pont.
3. **Phrase de salon** : les deux personnes confirment. Conception 5.3, ADR 0005 et maquette 2 corrigés avec ce plan.

## Décisions de ce plan (validées par le porteur le 23/12/2026)

Les points 2, 4, 5 et 8 ont été essayés avec OpenMLS 0.10.0-rc.3 et la suite X-Wing le 23/12/2026 (programme jetable, 4 membres) : ils fonctionnent.

1. **État du salon** (`RoomState`) : nom, sujet, owner, modérateurs dans l'ordre de nomination, membres et date d'arrivée, anciens membres, bannis, réglages. Une seule fonction dit ce qui est permis : `RoomState::apply(author, op)`.
2. **Rôles liés à l'époque** : l'état vit dans une extension du contexte de groupe (type `0xF1A0`), avec `RequiredCapabilities` qui l'impose à tous (OpenMLS refuse l'extension sans cela). Tout changement est un commit qui porte une proposition `GroupContextExtensions` ; il est refusé si le nouvel état n'est pas exactement `ancien.apply(auteur, op)`. L'ADR 0003 est assoupli sur ce seul point.
3. **Départ et retrait** : un membre qui sort quitte aussi la table des rôles. Rajouté plus tard, il revient simple membre. Un ancien owner aussi.
4. **Départ** (`/part`) : une proposition `Remove` de sa propre feuille, que n'importe quel membre valide. C'est la seule proposition isolée admise (la conception, 6.4, permettait aussi de valider « une proposition déjà autorisée » d'un autre : plus aucun cas ne le demande) : un owner ou un modérateur valide toujours lui-même ce qu'il demande.
5. **Salon scindé** : deux groupes de membres qui ne se sont pas croisés peuvent appliquer deux commits à la même époque. Chaque commit porte un certificat signé par son auteur (époque, commit précédent, empreinte). À la rencontre, la branche gagnante est celle qui contient le commit du rang le plus haut depuis la séparation (owner, puis modérateur le plus ancien, puis plus petite empreinte du premier commit différent). Pour un seul commit de chaque côté, c'est la règle de la conception. Le perdant revient par un **commit externe qui remplace sa propre feuille**, et refait ses changements s'ils sont encore valides. Ce commit externe n'ajoute personne : il n'est accepté que d'une identité déjà membre. `fork-resolution` d'OpenMLS n'est pas retenu : il demande qu'un autre membre nous rajoute, donc un owner ou un modérateur en ligne.
6. **Fenêtre de collecte** : 10 s dans un salon (5 s à deux). Un renouvellement n'est appliqué qu'après l'accusé d'au moins un autre membre, sinon abandonné au bout de 60 s ; un changement demandé par une personne est appliqué à la fin de la fenêtre même si personne d'autre n'est en ligne, sinon on ne pourrait inviter personne quand les autres dorment.
7. **Renouvellement des clés** : chaque membre toutes les `max(6 h, membres x 15 min)`, décalé d'une heure au plus selon son identité. Si l'époque n'a pas changé depuis 6 h, le membre en ligne à la plus petite identité renouvelle. À 100 membres : un commit toutes les 15 min environ au lieu de 400 par jour.
8. **Carte de membre** (pseudo, adresse onion, clé d'accès) : dans une extension de la feuille MLS (type `0xF1A1`). Un nouveau venu connaît donc tous les autres dès le Welcome, et changer de pseudo est un renouvellement.
9. **Un service onion privé par salon**, avec ses propres clés. C'est ainsi que les clés sont réparties : 99 co-membres et la sonde tiennent dans un service de 150 clés, les contacts gardent le leur, rien n'est à déplacer. Quitter un salon éteint son adresse, et deux salons n'ont pas d'adresse commune. Coût : un service arti par salon, à mesurer (tâche 12). 20 salons au plus.
10. **Liaisons de salon** : une connexion par salon et par couple de membres, avec tous les membres en ligne. Chiffrée de bout en bout par une clé hybride propre à la connexion (HPKE X-Wing, puis les trames de `framing.rs`), parce que les certificats, l'état du groupe et l'historique ne peuvent pas passer par le groupe MLS : un membre en retard ne les lirait pas, et un long rattrapage épuiserait le cliquet de l'expéditeur chez les autres.
11. **Rattrapage par résumés dès cette phase**, entre deux membres liés : l'historique des nouveaux venus et les membres absents en ont besoin. La phase 4 garde le gossip à 6 voisins, le relais des messages en direct et le banc simulé. Pas de file d'attente par membre : ce qui manque est redemandé.
12. **Phrase** : une fois les codes confirmés, la connexion de la phrase devient la session des deux nouveaux contacts, sans attendre la publication du service (2 min aujourd'hui). La phrase de salon est la phrase de contact, suivie d'une invitation acceptée d'office.
13. **Protocole version 2** : les messages signés en version 1 restent lisibles ; une session exige la version 2 des deux côtés et l'écran le dit.
14. **Bornes** : 100 membres, 32 modérateurs, 128 bannis, 256 anciens membres, sujet de 200 caractères, état de 64 Kio, envoi en morceaux de 512 Kio au plus. Messages permanents d'un salon : 500 Mo, et 100 Mo par auteur. Certificats gardés pour toujours (environ 250 octets), octets des commits 30 jours ou 64 Mio par salon.
15. **Personne exclue pendant son absence** : son accès au service du salon reste 7 jours, uniquement pour recevoir le commit qui l'exclut. Elle voit qu'elle a été retirée, au lieu d'un salon muet.
16. **Ancien owner** après `/owner` : modérateur, dernier dans l'ordre.

## Points d'attention (Review Focus)

1. **Deux moitiés du salon ont vécu séparément**, avec un `/kick` d'un côté et un renouvellement de l'autre : à la rencontre, un seul salon, le `/kick` tient, aucun message n'est perdu. Test en tâche 16.
2. **Application fermée au mauvais moment** : entre « accepter » et l'entrée dans le salon, ou juste après `/part` alors que personne n'est en ligne. Au redémarrage, l'entrée ou le départ se termine seul. Tests en tâches 15 et 17.
3. **Un contact a encore l'ancienne version** : ni silence ni « contact injoignable », l'écran dit qu'il doit mettre Akiba à jour. Test en tâche 2.
4. **Horloge fausse** chez celui qui invite ou chez un membre : l'éphémère refusé est signalé, l'arrivée reste possible, l'historique d'avant n'est pas montré. Test en tâche 14.
5. **Deux salons du même nom, ou deux membres aux pseudos qui se ressemblent** : l'écran les distingue, et une commande ambiguë demande lequel. Tests en tâches 6 et 18.

## Prérequis et actions du porteur

- [ ] Travailler dans `C:/Dev/akiba-phase-3`, branche `phase-3-salons`.
- [ ] Lire `C:/Dev/akiba-phase-2/.superpowers/phase-2-rulings.md` en cas de doute sur un choix de la phase 2.

| Action du porteur | Bloque | Si elle manque |
|---|---|---|
| Accord pour la dépendance `unicode-security` (MIT ou Apache-2.0) : **donné le 23/12/2026** | Tâche 6 | - |
| Accord pour pousser la branche | CI de la tâche 20 | Résultats Windows seulement, le noter |
| Essai à deux ou trois personnes, sur des PC différents | Fin de la tâche 20 | Trois profils sur le même PC |

## Carte des fichiers

| Fichier | Rôle |
|---|---|
| `crates/akiba-proto/src/room.rs` | `RoomName`, `Topic`, `RoomState`, `RoomOp`, `apply`, rangs. Aucune entrée-sortie |
| `crates/akiba-proto/src/chain.rs` | `CommitCert` : certificat signé d'un commit |
| `crates/akiba-proto/src/room_link.rs` | Trames d'une liaison de salon, morceaux |
| `crates/akiba-proto/src/deletion.rs` | `SignedDeletion` |
| `crates/akiba-messages/src/{permanent,digest}.rs` | Volume, effacement, suppression signée ; résumés par période |
| `crates/akiba-mls/src/{room,room_checks,card}.rs` | Groupe d'un salon, contrôle de tout commit reçu, carte de membre |
| `crates/akiba-mls/src/{branch,room_epoch}.rs` | Chaîne et choix de branche ; fenêtre de collecte à plusieurs |
| `crates/akiba-mls/src/hpke.rs` | Secret d'une liaison, par HPKE X-Wing |
| `crates/akiba-core/src/rooms.rs` | `RoomBook` : salons, clés et chaîne dans la base |
| `crates/akiba-core/src/{room_link,room_session,catch_up,invites}.rs` | Liaison, session, rattrapage, invitations |
| `crates/akiba-core/src/runtime/` | `runtime.rs` (1 621 lignes) coupé en `mod.rs`, `contacts.rs`, `phrases.rs`, `rooms.rs` (tâche 16) |
| `crates/akiba-ui/src/{rooms,room_panel}.rs`, `ui/{members,room}.slint` | Écrans des salons |
| `docs/decisions/0014-etat-et-branches-des-salons.md` | Décisions 2, 4 à 8 et 10 |

Nouvelles tables (`akiba_store::record::Table`) : `Rooms = 11`, `RoomChain = 12`, `Digests = 13`, `Usage = 14`.

---

## Partie A - Compléter les conversations

### Task 1: Demander avant la première connexion à Tor

**Fichiers :**
- Modifier : `crates/akiba-core/src/{settings,runtime}.rs`, `crates/akiba-ui/src/{flow,lib}.rs`, `crates/akiba-ui-generated/ui/{app,tor}.slint`, `docs/securite.md`, ADR 0002
- Test : `crates/akiba-core/src/settings.rs`, `crates/akiba-ui/tests/{flow,ui}.rs`

**Interfaces :**
- Produit :
  - `Connection { Direct, Bridges(BridgeConfig) }` ; `OpenProfile::connection() -> Result<Option<Connection>, UserError>` (`None` : jamais demandé) et `OpenProfile::set_connection(&Connection) -> Result<(), UserError>` remplacent `bridges` et `set_bridges`. Un enregistrement de ponts du plan 2 se lit `Bridges`.
  - `Screen::Connection` et `Request::Connect(Connection)`. `StartTor::start` n'est jamais appelé avant une réponse.
- Textes de l'écran : titre `How should Akiba reach Tor?`, boutons `Connect directly` et `Use a bridge`, explication `Your internet provider can see that you use Tor, not what you do with it. A bridge hides it.` Aucun bouton présélectionné.
- Un profil déjà créé n'a pas de réponse enregistrée : la question lui est posée une fois.

- [x] **Étape 1 : tests**

```rust
#[tokio::test] async fn nothing_starts_before_the_first_choice() // StartTor fake: 0 call until Request::Connect
#[tokio::test] async fn the_choice_is_asked_once() // second unlock: started with the saved choice, no Screen::Connection
#[tokio::test] async fn choosing_a_bridge_first_never_connects_directly() // every start() call has Some(bridges)
#[test] fn an_unreadable_choice_is_an_error_not_direct()
#[test] fn bridges_saved_by_plan_2_are_read()
#[test] fn the_connection_screen_works_with_the_keyboard()
```

- [x] **Étape 2 : lancer** `cargo test -q --locked -p akiba-core settings; cargo test -q --locked -p akiba-ui --test flow`. Attendu : échec de compilation.
- [x] **Étape 3 : implémenter.** Retirer la « Limite connue » correspondante de `docs/securite.md`.
- [x] **Étape 4 : vérifier** les deux crates, `cargo clippy -q --all-targets --locked -- -D warnings`, `cargo fmt --check`.
- [x] **Étape 5 : commit** `git commit -m "feat(ui): ask before the first Tor connection"`
- **Écarts à l'exécution (23/12/2026)** :
  - `Request::Connect(Connection)` remplace `Request::UseBridges` partout (premier choix, nouvel essai, changement en marche) ; côté cœur, `Command::UseBridges` reste.
  - La réponse vit dans l'enregistrement `bridges` du plan 2 : `direct`, ou les ponts comme avant. Un seul enregistrement, donc un changement d'un coup ; son absence veut dire « jamais demandé ».
  - Tests en plus : `a_refused_first_choice_stays_unanswered`, `closing_before_the_choice_starts_nothing_and_asks_again`.

### Task 2: Protocole version 2, session morte remarquée

**Fichiers :**
- Modifier : `crates/akiba-proto/src/{lib,session,phrase,wire}.rs`, `crates/akiba-core/src/{session,runtime,events}.rs`, `fuzz/`
- Test : `crates/akiba-proto/tests/{session,vectors}.rs`, `crates/akiba-core/tests/{session,runtime}.rs`

**Interfaces :**
- Produit :
  - `PROTOCOL_VERSION = 2`, `SUPPORTED_VERSIONS = 1..=2` (messages signés), `SESSION_VERSIONS: RangeInclusive<u16> = 2..=2` (trames de session et de phrase). `WireError::UnsupportedVersion(1)` à l'ouverture donne `UserError::OldVersion { name: Option<Nick> }`, une fois par contact et par lancement : `{name} uses an older version of Akiba: both must update`.
  - `SessionBody::{Ping, Pong}`, ajoutés en fin d'énumération. `PING_AFTER = 60 s` sans trame reçue, session fermée 30 s après un `Ping` sans aucune trame. Remplace `is_silent`.

- [x] **Étape 1 : tests**

```rust
#[test] fn version_1_messages_are_still_read_and_verified() // frozen v1 vector of tests/vectors.rs unchanged
#[test] fn a_version_1_session_is_refused()
#[tokio::test] async fn an_older_contact_is_named_once()
#[tokio::test] async fn an_idle_dead_session_goes_offline_within_90s() // MemNetwork::set_hanging, no message waiting
#[tokio::test] async fn an_idle_live_session_stays_open_for_a_day()
```

- [x] **Étape 2 : lancer** `cargo test -q --locked -p akiba-proto`, puis `-p akiba-core`. Attendu : échecs.
- [x] **Étape 3 : implémenter.** Le vecteur figé de la version 1 reste, un vecteur de la version 2 s'ajoute.
- [x] **Étape 4 : vérifier** les deux crates, clippy, fmt.
- [x] **Étape 5 : commit** `git commit -m "feat(proto): protocol version 2, pings and older version notice"`
- **Écarts à l'exécution (23/12/2026)** :
  - Pour nommer le contact, `session::claimed_identity` lit l'identité annoncée par un `Hello` d'une autre version (même disposition en version 1). Elle ne prouve rien : seul un contact déjà connu est nommé, un inconnu ne donne aucun avis.
  - Une trame de phrase en version 1 donne `OldVersion { name: None }`, affiché « The other person uses... ». Dans l'avis, le pseudo garde sa casse (pas de majuscule ajoutée).
  - `Ping` et `Pong` passent par `DmSession`, donc par sa limite de trames ; le runtime suit le silence (`PING_AFTER`, `PONG_WITHIN`).
  - Le test `a_contact_that_lost_the_session_can_open_another` lit désormais le `Ping` envoyé après 61 s de silence.

### Task 3: La connexion de la phrase devient la session

**Revue sécurité.**

**Fichiers :**
- Modifier : `crates/akiba-core/src/{runtime,session,link,framing,outbox,contacts}.rs`, `crates/akiba-ui/src/{phrase_panel,conversations}.rs`
- Test : `crates/akiba-core/tests/runtime.rs`, `crates/akiba-ui/tests/ui.rs`

**Interfaces :**
- Produit :
  - Après `Event::Done`, la connexion passe de `Stage::Exchange` à `Stage::Session` : les `SessionFrame` voyagent dans le `FrameSealer` et le `FrameOpener` de l'échange, sans nouveau `Hello` (l'échange a déjà prouvé les deux identités). Le client est celui qui a tapé la phrase. Le groupe vient de la base, comme pour toute session.
  - Le service temporaire vit jusqu'à la fin de cette connexion mais n'accepte plus personne. Si elle tombe, les appels habituels prennent la suite.
  - `ContactBook::ensure_can_add` reste contrôlé avant l'échange quand la liste est pleine, sauf que l'échange est permis et tranché à la fin : un contact déjà connu passe, un inconnu reçoit `ContactsFull`.
  - `ExchangeOutcome::Interrupted { known: bool }` : `known` ajoute `You may need a new passphrase to reach {name} again.`
- Corrections de la même zone : une phrase est retirée de l'écran dès la première échéance, monotone ou murale ; `Outbox::delivered` n'ouvre une écriture que si la clé attend ; `Conversations::add` ne remplace jamais le texte d'un message déjà affiché, seulement son état.

- [x] **Étape 1 : tests**

```rust
#[tokio::test] async fn first_messages_arrive_within_seconds_of_the_exchange() // private services set_down: message delivered < 5 s
#[tokio::test] async fn the_session_survives_the_end_of_the_phrase_hour()
#[tokio::test] async fn nobody_else_enters_the_temporary_service_after_the_exchange()
#[tokio::test] async fn a_lost_phrase_connection_falls_back_to_calls()
#[tokio::test] async fn a_known_contact_can_exchange_again_when_the_list_is_full()
#[test] fn an_expired_phrase_leaves_the_screen_when_the_clock_goes_back()
#[test] fn a_shown_message_never_changes_its_text()
#[test] fn acknowledging_an_unknown_message_writes_nothing()
```

- [x] **Étape 2 : lancer** `cargo test -q --locked -p akiba-core --test runtime`. Attendu : échecs.
- [x] **Étape 3 : implémenter.**
- [x] **Étape 4 : vérifier** `akiba-core`, `akiba-ui`, clippy, fmt. Mettre à jour « Devenir contact » dans `docs/securite.md`.
- [x] **Étape 5 : commit** `git commit -m "feat(core): keep the passphrase connection as the first session"`
- [x] **Étape 6 : `/security-review`.** Fait le 23/12/2026 : aucune faille retenue (aucune à confiance 8 ou plus). Une phrase ajoutée à « Devenir contact » : face à qui connaît la phrase, la session repose sur Tor et MLS.
- **Écarts à l'exécution (23/12/2026)** :
  - Les trames de session passent dans `FrameSealer::seal_bytes` et `FrameOpener::open_bytes`, à la suite des numéros de l'échange ; c'est le `Link` qui scelle et ouvre, une fois `Link::seal` appelé. Aucun nouveau message de phrase.
  - Liste pleine : `create_phrase` et `join` ne refusent plus d'avance ; `ContactBook::upsert`, qui refusait déjà un inconnu, tranche à la fin. Le test `a_full_contact_book_neither_issues_nor_types_a_phrase` est remplacé par `a_known_contact_can_exchange_again_when_the_list_is_full`.
  - `a_lost_phrase_connection_falls_back_to_calls` : la connexion tombe avec le runtime de lina (sortie, puis redémarrage). Le réseau en mémoire ne sait pas couper un seul flux.
  - La fin de `a_phrase_serves_once_even_during_the_exchange` change : le service temporaire vit encore (il porte la session), mais n'admet plus personne.
  - Le nom de « You may need a new passphrase to reach {name} again » est celui que la personne a donné au contact, pas le pseudo annoncé.
  - `Conversations::add` garde aussi la place (le salon) d'un message déjà affiché. Test en plus : `an_exchange_interrupted_with_a_contact_says_a_new_phrase_may_be_needed`.

### Task 4: Journal permanent - volume, effacement, suppression signée

**Fichiers :**
- Créer : `crates/akiba-proto/src/deletion.rs`, `fuzz/fuzz_targets/deletion.rs`
- Modifier : `crates/akiba-messages/src/{permanent,ephemeral}.rs`, `crates/akiba-store/src/{record,store}.rs`
- Test : `crates/akiba-messages/tests/permanent.rs`, `crates/akiba-proto/tests/deletion.rs`, `crates/akiba-store/tests/store.rs`

**Interfaces :**
- Produit :
  - `SignedDeletion { version: u16, room: RoomId, target: MessageKey, by: PublicIdentity, at: Timestamp, signature: [u8; 64] }`, `sign(..)`, `verify()`, domaine `akiba/delete/v1`. Ne dit pas si `by` en a le droit : l'appelant le vérifie.
  - `Quota { room: Option<u64>, author: Option<u64> }` en octets scellés (après bourrage), avec `Quota::CONTACT = { room: None, author: Some(200_000_000) }` appliqué aux messages du contact, jamais aux nôtres, et `Quota::ROOM = { room: Some(500_000_000), author: Some(100_000_000) }`.
  - `append_in(txn, msg, &Quota) -> Result<AppendOutcome, PermanentError>` ; nouvelle erreur `QuotaReached { author: bool }`. Un doublon n'est jamais refusé pour la place.
  - `delete_for_everyone(&self, &SignedDeletion) -> Result<bool, PermanentError>` : garde la suppression entière dans l'entrée (étiquette 2, l'étiquette 1 du plan 2 reste lue) et rend la place. Une suppression reçue avant son message est gardée, et le message est refusé ensuite.
  - `erase(&self, room: &RoomId, now: Timestamp) -> Result<(), PermanentError>` : par lots de 1 000 entrées, reprise possible, puis `erased_until(room) -> Option<Timestamp>`. `usage(room, author) -> u64`.
  - `read_before(&self, room, before_seq: Option<u64>, limit) -> Result<(Vec<StoredEntry>, bool), PermanentError>` (le booléen dit s'il en reste).
  - `RoomLogs` passe à `(first, next, erased_until)` ; l'ancien compteur seul se lit `(0, n, None)`.
  - `EphemeralStore::remove_room(&mut self, room: &RoomId) -> Vec<MessageKey>`.
  - `EncryptedStore::request_compaction()` : note la demande, exécutée par `Database::compact` à l'ouverture suivante, avant toute lecture. Un échec est ignoré et retenté.

- [x] **Étape 1 : tests**

```rust
#[test] fn a_contact_past_its_quota_is_refused_and_ours_still_pass()
#[test] fn usage_counts_sealed_bytes_and_goes_back_to_zero_after_erase()
#[test] fn a_duplicate_is_never_refused_for_space()
#[test] fn erase_removes_every_record_of_the_room_and_no_other()
#[test] fn an_interrupted_erase_can_be_finished() // drop the store between two batches
#[test] fn a_deletion_replaces_the_message_and_survives_restart()
#[test] fn a_deletion_received_first_blocks_the_message()
#[test] fn a_tampered_deletion_is_refused() // room, target, by, at, signature
#[test] fn plan_2_counters_and_tombstones_are_still_read()
#[test] fn reading_backwards_gives_every_entry_once()
#[test] fn compaction_shrinks_the_file_after_an_erase()
proptest! { #[test] fn deletion_decode_never_panics(..) }
```

- [x] **Étape 2 : lancer** `cargo test -q --locked -p akiba-messages`. Attendu : échec de compilation.
- [x] **Étape 3 : implémenter.**
- [x] **Étape 4 : vérifier** `akiba-proto`, `akiba-store`, `akiba-messages`, clippy, fmt, et la cible `deletion` 60 s.
- [x] **Étape 5 : commit** `git commit -m "feat(messages): quotas, erasable conversations and signed deletions"`
- **Écarts à l'exécution (23/12/2026)** :
  - `append(msg)` reste, sans limite (`Quota::NONE`, ajouté) : ce sont nos propres messages. La limite passe par `append_with(msg, &Quota)` et `append_in(txn, msg, &Quota)`. Le `Outbox` appelle `append_in` avec `Quota::NONE`. Dans `akiba-core/src/events.rs`, `QuotaReached` et `InvalidDeletion` donnent pour l'instant `UserError::Internal` (la tâche 5 les traite).
  - `delete_for_everyone(&SignedDeletion)` prend le salon dans la suppression et rend `true` si la suppression est nouvelle (message remplacé, ou gardée en attendant le message), `false` s'il était déjà supprimé. Une suppression mal signée donne `PermanentError::InvalidDeletion`.
  - Une suppression gardée avant son message prend de la place, comptée pour l'auteur du message visé : sinon un contact pourrait remplir le disque de suppressions. `delete_with(&SignedDeletion, &Quota)` la refuse au-delà de la limite ; remplacer un message présent n'est jamais refusé. Test en plus : `a_deletion_kept_ahead_takes_space_and_can_be_refused`.
  - `StoredEntry::Deleted` gagne `deletion: Option<SignedDeletion>` (`None` pour une marque du plan 2). Un message supprimé qui revient avec un autre contenu est un doublon, plus une équivoque.
  - Effacement : le premier lot note la fin visée et la date dans `RoomLogs`, sous la clé `salon || "erase"`. `erase_step` (un lot, rend `true` à la fin) et `pending_erase(room)` sont publics, pour que la tâche 5 reprenne un effacement interrompu au démarrage. Un effacement repris garde sa date d'origine, et les messages arrivés après son début restent.
  - Les messages du plan 2 n'ont jamais été comptés : leur place compte pour zéro, et la rendre ne fait jamais passer un compteur sous zéro.
  - `akiba_store::record::sealed_len(len)` donne la taille scellée ; `EncryptedStore::compaction_pending()` dit si une compaction attend. La compaction (`CompactionMode::Maximum`) a lieu après la vérification du mot de passe : un mauvais mot de passe ne touche pas au fichier.
  - `SignedDeletion` : versions 2 à `PROTOCOL_VERSION`, 256 octets au plus (environ 190), erreurs de lecture `WireError`.
  - Tests en plus : `quota_constants_follow_the_owner_decision`, `a_compaction_request_is_carried_out_at_the_next_open`, `sealed_len_is_the_size_written`, `remove_room_forgets_only_that_room`, `a_signed_deletion_verifies_and_round_trips`, `decode_is_strict`.

### Task 5: Limite, effacement, suppression et historique dans les conversations

**Fichiers :**
- Modifier : `crates/akiba-proto/src/session.rs`, `crates/akiba-core/src/{session,outbox,contacts,events,runtime}.rs`, `crates/akiba-ui/src/{main_screen,conversations}.rs`, `crates/akiba-ui-generated/ui/{conversation,message}.slint`, `docs/securite.md`
- Test : `crates/akiba-core/tests/{session,runtime}.rs`, `crates/akiba-ui/tests/ui.rs`

**Interfaces :**
- Consomme : tâche 4.
- Produit :
  - `DmPayload::Full(MessageKey)` : pas de place pour ce message permanent. L'expéditeur le garde en attente, n'envoie plus de permanent dans cette session, réessaie à la suivante. `DmPayload::Delete(SignedDeletion)` et `DmPayload::Deleted(MessageKey)` (accusé) ; `Outbox` garde les suppressions non accusées.
  - Une suppression reçue d'un contact ne vaut que pour ses propres messages (`by == target.author == contact`).
  - `Command::{EraseConversation(RoomId), DeleteMessage { room: RoomId, key: MessageKey }, ReadOlder { room: RoomId }}` ; `Command::RemoveContact { id: PublicIdentity, erase: bool }`, qui vide aussi ses éphémères de la mémoire.
  - `Event::{History { room, messages: Vec<MessageView>, more: bool }, Erased(RoomId), Deleted { room, key }, StorageFull { room, theirs: bool }}`. Pages de 200.
- Textes : `Erase this conversation?` / `Your copy is erased on this computer. {name} keeps theirs.` ; `Delete for everyone` / `Akiba removes it on both sides. A modified app could keep it.` ; `{name} has no room left for your permanent messages.` ; `This conversation reached 200 MB. Erase it to receive permanent messages again.`
- `/clear` ouvre la question d'effacement. Effacer retire aussi les messages en attente, la question le dit s'il y en a.

- [x] **Étape 1 : tests**

```rust
#[tokio::test] async fn a_full_quota_is_told_to_both_and_messages_arrive_after_an_erase()
#[tokio::test] async fn ephemeral_messages_still_pass_when_the_quota_is_full()
#[tokio::test] async fn erasing_keeps_the_contact_and_the_other_copy()
#[tokio::test] async fn a_message_deleted_while_the_contact_is_away_disappears_there_later()
#[tokio::test] async fn a_contact_cannot_delete_my_message()
#[tokio::test] async fn older_messages_come_by_pages_of_200()
#[tokio::test] async fn removing_a_contact_forgets_its_ephemeral_messages()
#[test] fn erase_and_delete_ask_first_and_say_what_stays()
```

- [x] **Étape 2 : lancer** `cargo test -q --locked -p akiba-core`. Attendu : échecs.
- [x] **Étape 3 : implémenter.** Remplacer les limites correspondantes de `docs/securite.md`.
- [x] **Étape 4 : vérifier** `akiba-proto`, `akiba-core`, `akiba-ui`, clippy, fmt.
- [x] **Étape 5 : commit** `git commit -m "feat: contact storage limit, erase, delete for everyone, older messages"`
- **Écarts à l'exécution (23/12/2026)** :
  - La limite d'un contact se règle : `Env::quota` (la session) et `OpenProfile::set_contact_quota` (pour les tests, `Quota::CONTACT` sinon). Remplir 200 Mo dans un test prendrait trop longtemps.
  - « Réessaie à la suivante » : après un effacement, si la session en cours a refusé un message faute de place, le runtime la ferme. Les deux côtés rappellent comme après toute session perdue, et les messages en attente repartent.
  - `DmPayload::Full(clé)` répond aussi à une suppression gardée avant son message et refusée faute de place. Les suppressions comptent dans le rythme d'envoi et dans la limite de débit de celui qui les reçoit.
  - `Outbox::next` prend un booléen `permanent`. Suppressions en attente : `push_deletion`, `deletions`, `deletion_acked`, 1 000 au plus par contact (`MAX_DELETIONS`). `forget(contact)` retire les messages en attente, pas les suppressions : elles visent la copie du contact.
  - Supprimer pour tous : la suppression est mise en attente avant d'être appliquée ici, pour qu'un arrêt entre les deux ne la perde pas. Seuls nos messages permanents : sinon `UserError::CannotDelete`.
  - Erreurs : `QuotaReached` donne `UserError::ConversationFull`, `InvalidDeletion` donne `UserError::CannotDelete`. Nouvelle erreur `TooManyDeletions`.
  - `RemoveContact { erase: true }` efface avant de retirer le contact : si l'application s'arrête au milieu, le contact reste et l'effacement se termine au démarrage suivant. Retirer un contact envoie `Event::Expired` pour chacun de ses éphémères oubliés.
  - Interface : un message se choisit par un clic sur son heure ou son nom, par les flèches, ou par l'action par défaut de sa ligne ; « Delete for everyone » s'affiche alors sous la liste (touche Suppr aussi), puis la question. Boutons « Erase » (en tête), « Erase the conversation » / « Keep the conversation », « Delete it » / « Keep the message », « Remove {name} and erase the messages », « Show older messages ». `message.slint` n'a pas eu à changer.
  - `a_contact_cannot_delete_my_message` est un test de session (`tests/session.rs`) : il faut forger la suppression. Tests en plus : `only_my_own_messages_can_be_deleted_here`, `removing_a_contact_can_erase_the_conversation`, `an_interrupted_erase_ends_at_the_next_start` (runtime), `a_deletion_waits_until_the_contact_acknowledges_it` (session), `a_full_conversation_says_what_to_do`, `older_messages_are_shown_on_demand` (interface), et les nouvelles variantes dans `payloads_roundtrip_within_8_kib`.

### Task 6: Pseudos trompeurs

**Fichiers :**
- Modifier : `crates/akiba-proto/src/identity.rs`, `crates/akiba-core/src/contacts.rs`, `crates/akiba-store/src/profile.rs`, `crates/akiba-ui/src/conversations.rs`, `docs/dependances.md`
- Test : `crates/akiba-proto/tests/identity.rs`, `crates/akiba-core/tests/contacts.rs`, `crates/akiba-ui/tests/ui.rs`

**Interfaces :**
- Produit :
  - `Nick::parse` : normalise en NFC, puis refuse en plus `NickError::Misleading` : caractère invisible ou déconseillé (`GeneralSecurityProfile::identifier_allowed` faux) ou mélange d'alphabets (`MixedScript::is_single_script` faux).
  - `Nick::from_saved(&str) -> Result<Nick, NickError>` : anciennes règles, réservé à la relecture de la base. Un contact ou un profil du plan 2 ne devient jamais illisible.
  - `Nick::looks_like(&self, other: &Nick) -> bool` : égalité des squelettes (`confusable_detection::skeleton`) en minuscules. Remplace `alike` dans l'interface : tous les porteurs d'un pseudo ressemblant s'affichent avec leur empreinte.

- [x] **Étape 1 : tests**

```rust
#[test] fn invisible_and_mixed_script_nicks_are_refused() // U+3164 alone, "k\u{0435}nji"
#[test] fn accents_and_whole_other_alphabets_are_accepted() // "zoé", "кира", "ゆき"
#[test] fn look_alikes_of_another_alphabet_are_found() // whole-Cyrillic "сор" looks like "cop"
#[test] fn a_contact_and_a_profile_saved_with_an_old_name_still_load()
#[test] fn a_look_alike_contact_shows_its_key_in_the_left_column()
```

- [x] **Étape 2 : lancer** `cargo test -q --locked -p akiba-proto --test identity`. Attendu : échecs.
- [x] **Étape 3 : implémenter.** `cargo deny check`, `cargo audit`, ligne dans `docs/dependances.md`.
- [x] **Étape 4 : vérifier** les crates touchées, clippy, fmt.
- [x] **Étape 5 : commit** `git commit -m "feat(proto): refuse misleading nicknames and detect look-alikes"`
- **Écarts à l'exécution (23/12/2026)** :
  - `looks_like` vaut aussi vrai quand les deux pseudos sont égaux en minuscules, comme l'ancien `alike`. Le squelette est pris deux fois, avant et après le passage en minuscules : `M`, `m` et `rn` se rejoignent, `Il` et `ll` aussi.
  - L'interface s'en sert aussi pour retrouver un contact dans une commande (`/msg cop` demande lequel si `сор` existe). Un nom tapé selon les règles du plan 2 est encore reconnu. L'ordre de la colonne de gauche reste alphabétique, en minuscules.
  - Les deux noms d'un contact sont relus comme texte, puis par `Nick::from_saved`. Le format de l'enregistrement ne change pas.
  - Nouveau texte : `This nickname could pass for another: use letters of one alphabet, none hidden.` La ligne « Usurpateur de pseudo » de `docs/securite.md` le dit aussi.
  - Test en plus : `saved_nicks_keep_the_old_rules` (`akiba-proto`). Le test d'interface vérifie aussi le refus de `/nick` avec un pseudo mêlant deux alphabets.
  - Limite connue : un profil du plan 2 dont le pseudo est refusé maintenant s'ouvre, mais un contact à jour refuse ce pseudo pendant un échange de phrase. Il faut alors changer de pseudo (`/nick`).

## Partie B - Règles et groupe d'un salon

### Task 7: État d'un salon et droits

**Revue sécurité.**

**Fichiers :**
- Créer : `crates/akiba-proto/src/room.rs`, `fuzz/fuzz_targets/room_state.rs`
- Modifier : `crates/akiba-proto/src/message.rs`
- Test : `crates/akiba-proto/tests/room.rs`

**Interfaces :**
- Produit :
  - `RoomId::private(group_id: &[u8; 32]) -> RoomId` : SHA-256(`akiba/room/v1` || identifiant de groupe). Un salon ne peut donc jamais prendre l'identifiant d'une conversation.
  - `RoomName::parse` : `#` facultatif, 1 à 32 caractères, règles de `Nick`. `Topic::parse` : 200 caractères au plus, aucun caractère de contrôle, vide permis.
  - Bornes : `MAX_MEMBERS = 100`, `MAX_MODERATORS = 32`, `MAX_BANS = 128`, `MAX_FORMER = 256` (les plus récents), `MAX_STATE_BYTES = 65_536`.

```rust
pub struct RoomState {
    pub name: RoomName,
    pub topic: Topic,
    pub owner: Option<PublicIdentity>,
    pub moderators: Vec<PublicIdentity>,   // order of appointment
    pub members: Vec<MemberEntry>,         // sorted by identity
    pub former: Vec<PublicIdentity>,
    pub bans: Vec<Ban>,                    // Ban { who, nick: Nick }
    pub settings: RoomSettings,            // { ephemeral_since: Option<Timestamp>, history: bool }
    pub rev: u64,
    pub last: Option<OpRecord>,            // OpRecord { author, op }
}
pub struct MemberEntry {
    pub who: PublicIdentity,
    pub joined_at: Timestamp,
    pub history: bool,                     // copied from the setting on arrival
    pub invited_by: Option<PublicIdentity>,
    pub by_phrase: bool,
}
pub enum RoomOp {
    Add { who: PublicIdentity, at: Timestamp, by_phrase: bool },
    Kick(PublicIdentity),
    Ban { who: PublicIdentity, nick: Nick },
    Unban(PublicIdentity),
    Op(PublicIdentity),
    Deop(PublicIdentity),
    Transfer(PublicIdentity),
    Abandon,                               // the owner leaves nobody in charge
    Topic(Topic),
    EphemeralOnly(Option<Timestamp>),
    History(bool),
    Leave(PublicIdentity),
}
```

  - `RoomState::create(name, owner, at)`, `apply(&self, author: PublicIdentity, op: &RoomOp) -> Result<RoomState, OpRefusal>`, `role(&self, &PublicIdentity) -> Option<Role>`, `successor() -> Option<PublicIdentity>`, `encode`, `decode` (strict : tri, unicité, bornes, rôles membres).
  - `Role { Owner, Moderator, Member }` ; `Authority { owner, moderators }` ; `Rank` ordonné : owner, modérateur selon sa position, membre.
  - `OpRefusal { NotAllowed, OwnerIsProtected, NotAMember, AlreadyMember, Banned, RoomFull, TooMany, NothingToDo, OwnerMustHandOver }`.
- Règles : `Kick`, `Ban` et `Leave` retirent de `moderators`, ajoutent à `former`. `Ban` vaut aussi pour un non-membre. `Add` refuse un banni. `Transfer` : la cible quitte `moderators`, l'ancien owner y entre en dernier. `Leave` du owner : `OwnerMustHandOver` ; l'application fait d'abord `Transfer(successor)` ou `Abandon`.

- [x] **Étape 1 : tests**

```rust
#[test] fn rights_match_the_table_of_the_design() // every (role, op) pair of section 5.2, exhaustive match
#[test] fn nobody_can_kick_or_ban_the_owner()
#[test] fn a_banned_moderator_loses_the_role_and_cannot_be_added()
#[test] fn someone_added_again_comes_back_as_a_plain_member() // former moderator, former owner
#[test] fn an_identity_of_the_member_table_cannot_be_added_twice()
#[test] fn the_owner_hands_over_to_the_oldest_moderator() // appointed lina, noor; Deop(lina), Op(lina): successor is noor
#[test] fn an_abandoned_room_accepts_no_more_changes_but_leaves()
#[test] fn history_is_fixed_on_arrival()
#[test] fn decode_refuses_unsorted_duplicate_or_oversized_states()
proptest! { #[test] fn any_sequence_of_ops_keeps_the_state_valid(..) } // decode(encode(s)) == s, owner and moderators are members
proptest! { #[test] fn room_state_decode_never_panics(..) }
```

- [x] **Étape 2 : lancer** `cargo test -q --locked -p akiba-proto --test room`. Attendu : échec de compilation.
- [x] **Étape 3 : implémenter.**
- [x] **Étape 4 : vérifier** la crate, clippy, fmt, la cible `room_state` 60 s.
- [x] **Étape 5 : commit** `git commit -m "feat(proto): private room state, rights and succession"`
- [x] **Étape 6 : `/security-review`.**
- **Écarts à l'exécution (23/12/2026)** :
  - L'état encodé commence par le numéro de version du protocole (2) ; `decode` lit ce numéro d'abord. Un état mal formé ou qui ne respecte pas les règles rend `WireError::Malformed`.
  - Un état sans owner n'a aucun modérateur : `Abandon` est refusé (`OwnerMustHandOver`) tant qu'il reste un modérateur, puisque le plus ancien doit devenir owner (conception 5.2). `decode` le vérifie aussi.
  - `NothingToDo` pour un changement sans effet : `/op` du owner ou d'un modérateur, `/deop` d'un simple membre, transmission à soi-même, bannir un banni, débannir quelqu'un qui ne l'est pas, même sujet, même réglage. « Ephemeral only » déjà actif garde sa première date.
  - Un auteur qui n'est pas membre ne peut rien faire, pas même `Leave` (`NotAllowed`). `Leave` d'un autre que soi : `NotAllowed`. Un modérateur peut s'exclure lui-même (effet d'un départ).
  - Bannir un non-membre ne l'ajoute pas aux anciens membres. `Transfer` vers un simple membre quand il y a déjà 32 modérateurs : `TooMany`.
  - Le dernier membre peut partir : un état sans membre reste valide.
  - Le créateur : `invited_by` vide, `history` copié du réglage (désactivé).
  - `RoomName` est gardé sans `#` et affiché avec. Encodé, il doit être exactement sa forme NFC sans `#`.
  - `Topic` refuse aussi les caractères qui retournent le texte (contrôles bidirectionnels) et les séparateurs de ligne et de paragraphe.
  - `Rank` : le plus petit passe en premier (`Owner < Moderator(0) < Moderator(1) < Member`).
  - Les règles de `Nick` sont partagées avec `RoomName` (`name_rules` dans `identity.rs`), sans changement pour les pseudos.
  - Un salon plein (100 membres, 32 modérateurs, 128 bannis, 256 anciens, noms et sujet au plus long) tient en 31 256 octets.
  - Tests en plus : `every_change_is_counted_and_recorded`, `limits_of_the_room_hold`, `a_full_room_fits_in_its_bound`, `names_and_topics_follow_their_rules`, `a_private_room_never_takes_the_id_of_a_conversation`, et le proptest `a_valid_state_with_changed_bytes_never_panics`. La cible de fuzzing applique aussi un changement choisi par deux octets de tête.
  - Revue sécurité (23/12/2026) : aucun point à 7 ou plus, rien à corriger. Deux points pour la suite :
    - `Add { at }` est choisi par celui qui ajoute, et `joined_at` en vient. Un modérateur pourrait antidater une arrivée et ouvrir l'historique d'avant alors que le réglage « History for new members » est désactivé. À traiter quand `joined_at` sert de limite (tâches 8 et 14) : borner `at` par l'horloge de celui qui reçoit le commit, ou prendre la plus tardive des deux dates.
    - Le pseudo d'un bannissement est relu par `Nick::parse`. Il doit donc être construit par `Nick::parse`, jamais par `Nick::from_saved`, sinon les autres membres ne peuvent pas lire l'état et refusent le commit (tâche 19).

### Task 8: Groupe MLS d'un salon et contrôle de tout commit

**Revue sécurité.**

**Fichiers :**
- Créer : `crates/akiba-mls/src/{room,room_checks,card}.rs`
- Modifier : `crates/akiba-mls/src/{lib,checks}.rs`
- Test : `crates/akiba-mls/tests/{room,room_checks}.rs`

**Interfaces :**
- Consomme : tâche 7 ; `checks::{check_tree, check_key_package, leaf_identity}`, `guard`, `snapshot`, `restore`.
- Produit :
  - `MemberCard { nick: Nick, onion: [u8; 32], client_key: [u8; 32] }`, extension de feuille `0xF1A1`. État : extension de contexte `0xF1A0`. Contexte admis : ces deux capacités dans `RequiredCapabilities`, l'état, rien d'autre.
  - `RoomGroup` (mêmes garanties que `DmGroup` : `guard`, `Broken`, sauvegarde en un enregistrement) :
    - `create(me: &Identity, card: MemberCard, name: RoomName, at: Timestamp) -> Result<RoomGroup, MlsError>`
    - `start_join(me: &Identity, card: MemberCard) -> Result<(PendingRoomJoin, Vec<u8>), MlsError>` ; `PendingRoomJoin::{save, load, finish}`, `finish(self, me, welcome: &[u8], inviter: PublicIdentity) -> Result<RoomGroup, MlsError>`
    - `commit_op(&mut self, me, op: RoomOp, key_package: Option<&[u8]>) -> Result<OwnRoomCommit, MlsError>`, `renew(&mut self, me, card: Option<MemberCard>) -> Result<OwnRoomCommit, MlsError>` (`OwnRoomCommit { epoch, bytes, hash, welcome: Option<Vec<u8>> }`)
    - `propose_leave(&mut self, me) -> Result<Vec<u8>, MlsError>`, `commit_leave(&mut self, me, proposal: &[u8]) -> Result<OwnRoomCommit, MlsError>`
    - `open(&mut self, bytes: &[u8]) -> Result<RoomOpened, MlsError>` avec `RoomOpened { Application { sender, payload }, Commit(IncomingRoomCommit), Leave { who } }` ; `merge_own`, `merge_incoming`, `clear_own`, `seal`
    - `room() -> RoomId`, `state() -> &RoomState`, `cards() -> Vec<(PublicIdentity, MemberCard)>`, `epoch()`, `context_hash() -> [u8; 32]` (SHA-256 du contexte de groupe encodé)
  - `IncomingRoomCommit { committer, epoch, hash, change: Option<OpRecord>, removes_me: bool, context_hash_after: [u8; 32] }`
- Contrôle d'un commit, avant toute application (`check_room_commit`) :
  1. auteur membre ; aucune autre sorte d'expéditeur (le commit externe arrive en tâche 10) ;
  2. sans changement d'état : aucune proposition, seulement le chemin de l'auteur, même identité ;
  3. avec changement : une seule opération, `nouveau == ancien.apply(record.author, &record.op)` ; `record.author` est l'auteur du commit, sauf `Leave`, où c'est l'auteur de la proposition `Remove` référencée, reconnu à l'index de sa feuille ;
  4. `Add` exactement une fois et pour l'identité de l'opération ; `Remove` exactement une fois pour `Kick`, `Leave` et `Ban` d'un membre ; tout autre type refusé ;
  5. arbre obtenu : clés de 1 216 octets, aucune identité en double, une carte valide par feuille, ensemble des identités égal à `state.members`.
- Unicité à l'ajout, deux fonctions séparées et testées chacune seule : `check_not_in_table(who, &RoomState)` et `check_not_in_tree(who, &TreeView)`. L'une ne se repose pas sur l'autre.
- Les mêmes contrôles 5 et le contexte admis s'appliquent à l'arbre reçu par un Welcome, avant de garder le groupe. `max_past_epochs = 1`, `padding_size = 1024`, `PURE_CIPHERTEXT_WIRE_FORMAT_POLICY`.

- [x] **Étape 1 : tests** (les commits interdits sont fabriqués avec OpenMLS directement, sans passer par `RoomGroup`)

```rust
#[test] fn a_room_of_four_talks_and_survives_reload()
#[test] fn every_member_has_the_same_state_after_each_op()
#[test] fn a_plain_member_cannot_add_kick_ban_or_change_the_state()
#[test] fn a_state_that_does_not_match_its_op_is_refused() // extra moderator slipped into a Topic commit
#[test] fn a_remove_or_add_without_its_op_is_refused()
#[test] fn an_identity_already_in_the_group_is_refused_even_if_absent_from_the_table()
#[test] fn an_identity_already_in_the_table_is_refused_even_if_absent_from_the_group()
#[test] fn a_plain_member_commits_a_departure()
#[test] fn a_departure_is_recognised_by_its_leaf_not_its_identity()
#[test] fn a_member_cannot_make_someone_else_leave()
#[test] fn unsupported_proposals_and_senders_are_refused() // psk, reinit, external init, app ack, custom, extra context extension
#[test] fn a_welcome_with_a_duplicate_identity_or_a_short_key_is_refused_and_nothing_is_saved()
#[test] fn a_pending_join_survives_restart()
#[test] fn a_refused_commit_leaves_epoch_and_state_unchanged()
#[test] fn sizes_at_100_members_fit_in_512_kib() // add commit and welcome, sparse tree
```

- [x] **Étape 2 : lancer** `cargo test -q --locked -p akiba-mls --test room --test room_checks`. Attendu : échec de compilation.
- [x] **Étape 3 : implémenter.** `commit_leave` vérifie la proposition, la range, puis valide elle seule ; aucune proposition n'est rangée autrement.
- [x] **Étape 4 : vérifier** la crate, clippy, fmt, la cible `mls_open` étendue à un salon, 60 s.
- [x] **Étape 5 : commit** `git commit -m "feat(mls): private room groups with state bound to the epoch"`
- [x] **Étape 6 : `/security-review`.**
- **Écarts à l'exécution (23/12/2026)** :
  - **Départ** : pour traiter un commit qui référence une proposition, chaque membre doit l'avoir rangée (RFC 9420). `open` vérifie donc la proposition `Remove` de sa propre feuille (seule proposition admise), la range et rend `Leave { who }`. `commit_leave` valide celle déjà ouverte (reconnue à l'empreinte de ses octets), ou l'ouvre d'abord. Aucune autre proposition n'est jamais rangée. Au plus 100 départs ouverts par époque ; une deuxième proposition du même membre n'est pas rangée.
  - `commit_op` et `renew` ne reprennent jamais une proposition rangée ; `commit_leave` reprend exactement la sienne.
  - `commit_op` refuse `Leave`, et `Kick` ou `Ban` de soi-même (MLS interdit de retirer sa propre feuille dans son commit) : c'est un départ, par `propose_leave`.
  - `RoomOpened::Commit(Box<IncomingRoomCommit>)` : en boîte, puisqu'il porte l'état d'après (clippy).
  - `PendingRoomJoin::key()` = SHA-256(`akiba/room-join/v1` || octets de la KeyPackage) ; `save(txn)` l'enregistre sous cette clé dans `MlsState`, `load(store, key)` le relit. Le groupe d'un salon est rangé sous `RoomId::private(group_id)`, dans la même table.
  - `finish` vérifie aussi que le dernier changement de l'état reçu est l'ajout de ce membre par celui qui invite, et que celui-ci est owner ou modérateur.
  - Un commit avec changement doit porter `rev` + 1 et un dernier changement : sinon `StateMismatch`, avant tout le reste. Les états sont comparés décodés.
  - Nouveaux refus (`Refusal`) : `Op(OpRefusal)`, `StateMismatch`, `BadState`, `UnexpectedContext`, `BadCard`, `MembersMismatch`, `WrongProposals`, `WrongAuthor`, `NotOwnLeaf`, `AlreadyInTable`, `AlreadyInTree`.
  - Carte : postcard (version 2, pseudo relu par `Nick::parse`, onion, clé d'accès), 256 octets au plus ; une feuille porte exactement cette extension.
  - Contexte admis : `RequiredCapabilities` avec les seuls types d'extension `0xF1A0` et `0xF1A1` (ni proposition ni credential), et l'état. OpenMLS refuse lui-même un contexte sans `RequiredCapabilities` et une proposition `Custom` que personne ne gère : ces cas ne se construisent pas.
  - Un salon n'accepte que des messages chiffrés : commit externe et proposition d'adhésion (messages publics) sont refusés comme mal formés (`Malformed`), comme dans une conversation. La tâche 10 ajoute le commit externe d'un membre. OpenMLS ne sait pas fabriquer ici un commit externe (la feuille du nouveau venu n'aurait pas les capacités du salon) : le test passe par la proposition d'adhésion.
  - `check_not_in_table` et `check_not_in_tree` sont testées chacune seule, sur des entrées construites : après les contrôles, l'arbre et la table ont toujours les mêmes membres, donc aucun commit ne montre l'un sans l'autre. Un ajout reçu passe par les deux.
  - `joined_at` n'est pas borné ici : rien ne le lit encore, et le borner par l'horloge de celui qui reçoit refuserait un ajout honnête reçu des jours plus tard, au rattrapage. À faire en tâche 14, quand il limite l'historique.
  - Mesures (100 membres, arbre clairsemé, ajouts un par un) : commit d'ajout le plus gros 135 248 octets, Welcome 163 850 octets.
  - Tests en plus : `a_departure_sent_twice_is_stored_once`, `a_welcome_from_a_plain_member_is_refused`.
  - Revue sécurité (23/12/2026) : aucun point à 8 ou plus. Un point corrigé quand même, puisqu'il touche aussi des membres honnêtes : OpenMLS vérifiait la durée de validité de la KeyPackage d'un ajout avec l'horloge de chaque membre. Un ajout ouvert en retard (rattrapage, horloge en avance, KeyPackage de quelques secondes choisie par le nouveau venu) aurait été refusé par certains et gardé par d'autres : salon scindé. Désormais seul celui qui ajoute vérifie cette durée ; `open` et `finish` ne la vérifient plus (`LeafNodeLifetimePolicy::Skip`). Test : `an_add_opened_after_the_key_package_expired_still_passes`.
  - En plus : `RoomGroup::{group_id, last_commit_hash, pending_commit_hash, is_member, ciphersuite, is_broken, tree_view, save, load}`, `room::context_extensions`, `card::{capabilities, leaf_extensions, leaf_card}`, `room_checks::{check_room_kind, check_context, check_room_tree, tree_cards, check_leave_proposal, check_room_commit}`. Crochets de test : `raw_parts`, `resync_for_tests`, `panic_on_next_call`.

### Task 9: Fenêtre de collecte et départage à plusieurs

**Revue sécurité.**

**Fichiers :**
- Créer : `crates/akiba-mls/src/room_epoch.rs`
- Test : `crates/akiba-mls/tests/room_epoch.rs`

**Interfaces :**
- Consomme : `Rank`, `Authority` (tâche 7), horloge monotone en `Duration`.
- Produit (sans entrée-sortie) :
  - `ROOM_WINDOW = 10 s`, `RENEWAL_ABANDON = 60 s`, `IDLE_EPOCH = 6 h`.
  - `RoomEpochs::new(epoch: u64)` ; `on_commit(&mut self, c: Candidate, now) -> Result<(), EpochError>` avec `Candidate { epoch, hash, rank: Rank, own: Option<OwnKind> }` et `OwnKind { Renewal, Change(RoomOp) }` ; `on_ack(&mut self, from: PublicIdentity, epoch, hash)` ; `on_tick(&mut self, now) -> Vec<RoomAction>`.
  - `RoomAction { Merge { hash }, Ack { epoch, hash }, Retry(OwnKind), ClearOwn }`.
  - `renew_after(members: usize) -> Duration` ; `renewal_due(me: &PublicIdentity, members, last: Timestamp, now: Timestamp) -> bool` (décalage : 2 premiers octets de SHA-256(identité), sur une heure) ; `leave_delay(me, linked: &[PublicIdentity]) -> Duration` (position dans l'ordre des identités, 10 s par place : un seul valide le départ).
- Règles : une seule candidature par auteur et par époque, la première vue ; à la fin de la fenêtre, le plus petit `(Rank, hash)` gagne ; un changement propre seul est appliqué sans accusé ; un renouvellement seul attend un accusé, sinon `ClearOwn` à 60 s ; le perdant reçoit `Retry`, et l'appelant l'abandonne si `apply` le refuse désormais.

- [x] **Étape 1 : tests**

```rust
#[test] fn owner_then_oldest_moderator_then_smallest_hash() // 5 members, 3 commits, every order of arrival per member
#[test] fn every_member_keeps_the_same_commit_whatever_the_order()
#[test] fn the_loser_retries_and_drops_what_is_no_longer_valid() // both kick sam: one Retry ends in NotAMember
#[test] fn a_lone_change_is_merged_after_the_window()
#[test] fn a_lone_renewal_waits_for_an_ack_and_is_dropped_after_60s()
#[test] fn a_second_commit_of_the_same_author_is_ignored()
#[test] fn renewals_are_spread_and_never_later_than_planned() // 4 members: 6 h to 7 h; 100 members: 25 h to 26 h
#[test] fn only_one_online_member_commits_a_departure()
```

- [x] **Étape 2 : lancer** `cargo test -q --locked -p akiba-mls --test room_epoch`. Attendu : échec de compilation.
- [x] **Étape 3 : implémenter.**
- [x] **Étape 4 : vérifier** la crate, clippy, fmt.
- [x] **Étape 5 : commit** `git commit -m "feat(mls): commit window and ranking for rooms"`
- [x] **Étape 6 : `/security-review`.**

**Écarts à l'exécution (23/12/2026)**

- `Candidate` porte aussi `author: PublicIdentity` : le rang ne suffit pas à reconnaître un auteur, tous les simples membres ont `Rank::Member`. Une seconde candidature propre dans la même époque est aussi ignorée.
- `OwnKind::Change(Box<RoomOp>)` : clippy refuse une variante de plus de 200 octets à côté d'une variante vide.
- Chaque `Merge { hash }` est suivi de `Ack { epoch, hash }`, comme dans une conversation à deux : c'est l'accusé qui libère un renouvellement. Un accusé reçu avant la fin de la fenêtre compte. L'accusé de l'auteur lui-même ne compte pas.
- Un commit reçu est fusionné à la fin de la fenêtre, renouvellement compris : seul l'auteur attend un accusé.
- `ClearOwn` n'est dit qu'une fois. Si d'autres commits de la même époque ont été vus, ils règlent l'époque au tick suivant, sans `Retry`.
- Fenêtre de 10 s seulement : les 5 s « à deux » sont celles de la conversation privée (`epoch::COLLECTION_WINDOW`, plan 2).
- `renewal_due` : décalage = 2 premiers octets de SHA-256(identité), en gros-boutiste, sur une heure. Une horloge reculée renouvelle tout de suite, comme dans la conversation privée.
- `leave_delay` : nombre d'identités distinctes plus petites que la sienne, fois 10 s ; la liste peut contenir `me`.
- `IDLE_EPOCH` n'est qu'une constante ici : le choix du membre en ligne à la plus petite identité revient à l'appelant (tâches 13 et 16).

### Task 10: Chaîne de commits, choix de branche, retour par commit externe

**Revue sécurité.**

**Fichiers :**
- Créer : `crates/akiba-proto/src/chain.rs`, `crates/akiba-mls/src/branch.rs`, `docs/decisions/0014-etat-et-branches-des-salons.md`
- Modifier : `crates/akiba-mls/src/{room,room_checks}.rs`, ADR 0003
- Test : `crates/akiba-proto/tests/chain.rs`, `crates/akiba-mls/tests/{branch,room}.rs`

**Interfaces :**
- Consomme : tâches 8 et 9.
- Produit :
  - `CommitCert { room: RoomId, epoch: u64, parent: [u8; 32], hash: [u8; 32], context: [u8; 32], committer: PublicIdentity, signature: [u8; 64] }`, domaine `akiba/room/commit/v1`. `epoch` : celle où le commit est fait. `parent` : empreinte du commit précédent, `CommitCert::genesis(room)` au premier. `context` : `context_hash` après le commit. Un commit reçu dont le certificat ne concorde pas (auteur, empreinte, contexte) est refusé.
  - `Chain` : `push(cert, authority: &Authority)`, `head() -> [u8; 32]`, `at(epoch) -> Option<&CommitCert>`, `authority_at(epoch) -> Option<&Authority>` (gardée seulement quand elle change), `since(epoch) -> &[CommitCert]`.
  - `compare(mine: &Chain, theirs: &[CommitCert]) -> Verdict` avec `Verdict { Same, TheyAreAhead { from: u64 }, IAmAhead { from: u64 }, KeepMine { fork: u64 }, TakeTheirs { fork: u64 }, Invalid, Unrelated }`. Signatures et enchaînement des `parent` vérifiés avant tout ; rangs lus dans l'`Authority` du point de séparation ; un retour par commit externe compte comme un simple membre.
  - `RoomGroup::group_info(&self, me) -> Result<Vec<u8>, MlsError>` ; `RoomGroup::rejoin(me, card, info: &[u8], expected: &CommitCert) -> Result<(RoomGroup, OwnRoomCommit), MlsError>` : contrôles 5 de la tâche 8, contexte égal à `expected.context`, mon identité dans `state.members`, puis commit externe.
  - Chez celui qui revient, le nouveau groupe est actif tout de suite, sans fenêtre. Si son commit est écarté chez les autres (un autre commit de la même époque a gagné), `compare` le lui dit et il recommence.
  - Règle ajoutée à `check_room_commit` : expéditeur `NewMemberCommit` admis seulement avec `ExternalInit` et un `Remove` de la feuille qui porte la même identité que la nouvelle, état inchangé.
  - `JoinInfo { welcome: Vec<u8>, certs: Vec<CommitCert>, authorities: Vec<(u64, Authority)> }` : ce que reçoit un nouveau venu, 256 derniers certificats.

- [x] **Étape 1 : tests**

```rust
#[test] fn a_tampered_or_reordered_chain_is_invalid()
#[test] fn one_commit_each_side_follows_the_rule_of_the_design()
#[test] fn a_branch_with_the_owners_kick_beats_any_number_of_renewals()
#[test] fn an_old_fork_with_a_small_hash_cannot_undo_a_moderators_change()
#[test] fn both_sides_reach_the_same_verdict() // proptest over random forks, 2 to 4 branches, any meeting order
#[test] fn the_losing_member_comes_back_and_reads_and_writes()
#[test] fn a_stranger_a_kicked_or_a_banned_person_cannot_come_back()
#[test] fn an_external_commit_cannot_remove_someone_else_or_change_the_state()
#[test] fn a_group_info_that_does_not_match_the_chain_is_refused()
#[test] fn a_member_100_commits_late_catches_up_in_order()
proptest! { #[test] fn cert_decode_never_panics(..) }
```

- [x] **Étape 2 : lancer** `cargo test -q --locked -p akiba-mls --test branch`. Attendu : échec de compilation.
- [x] **Étape 3 : implémenter.** API vérifiée : `MlsGroup::external_commit_builder().with_config(..).verify_group(..)`, puis `build_group(..)`, `leaf_node_parameters(..)`, `load_psks`, `build`, `finalize` ; OpenMLS ajoute lui-même le `Remove` de l'ancienne feuille et accepte ce commit public dans un groupe tout chiffré.
- [x] **Étape 4 : ADR 0014** (décisions 2, 4 à 8 et 10 de ce plan, avec les limites : un membre hors ligne garde de vieux secrets d'époque jusqu'à son retour ; un membre malveillant peut provoquer des retours en série, il est nommé par ses certificats) et ADR 0003 (points marqués « plan 3 »).
- [x] **Étape 5 : vérifier** les deux crates, clippy, fmt.
- [x] **Étape 6 : commit** `git commit -m "feat(mls): signed commit chain, branch choice and rejoin"`
- [x] **Étape 7 : `/security-review`.** Fait le 23/12/2026 : une faille retenue (confiance 8) et corrigée, voir le dernier écart ci-dessous.

**Écarts à l'exécution (23/12/2026)**

- **Rang d'un commit dans le choix de branche.** Lu dans la seule autorité du point de séparation, un même commit pouvait compter comme owner vu d'une séparation ancienne et comme simple membre vu d'une séparation plus récente : trois branches pouvaient alors se battre en rond, et l'ordre des rencontres décidait (trouvé par le test proptest `both_sides_reach_the_same_verdict`). Désormais chaque certificat porte aussi le rang de son auteur dans son époque (`rank`, signé, vérifié par chaque membre qui fusionne le commit : `IncomingRoomCommit::rank`, `check_cert`), et le rang compté est **le moins bon** de ce rang et de celui que l'autorité du point de séparation donne à l'auteur. Personne ne compte donc plus haut qu'au moment de la séparation (un membre ne peut pas se donner un rôle), et un rôle perdu depuis ne compte plus. Test en plus : `a_role_lost_after_the_split_does_not_count`. Le test proptest tire des histoires qui suivent les règles des rôles (nomination et retrait par le owner, transmission, départ du owner avec succession, retrait d'un modérateur).
- `CommitCert` porte aussi `version` (règle « un numéro de version dans chaque message réseau »), `rank` et `external` (retour par commit externe, rang `Member`). Signé sur le domaine `akiba/room/commit/v1` ; `CommitCert::sign(by, CertFields)`, `verify`, `encode`, `decode` (320 octets au plus, environ 240). `genesis(room)` = SHA-256(`akiba/room/genesis/v1` || salon).
- `JoinInfo` est dans `akiba-proto/src/chain.rs`, avec `encode` et `decode` stricts (version, 256 certificats au plus et au moins un, Welcome de 512 Kio au plus). `Authority` et `Rank` deviennent sérialisables.
- `Chain` : en plus de `push`, `head`, `at`, `authority_at`, `since` : `new(room)`, `from_join(room, certs, authorities)`, `room`, `next_epoch`, `last`, `export(from)` (certificats et autorités à envoyer), `join_info(welcome)`, `adopt(certs, authorities)` (le perdant prend la branche gagnante : il garde ce qui précède la séparation et l'autorité de ce point, prend les autorités des époques suivantes) et `fits(&RoomGroup)` (contexte promis par le dernier certificat, époque suivante). Erreurs : `ChainError { BadCert, NotNext, BadAuthorities, Empty }`.
- `compare` : `Unrelated` aussi quand les certificats reçus commencent après ma tête ou ne se raccrochent pas à ma chaîne ; une liste vide donne `Same` si ma chaîne est vide, sinon `Unrelated`.
- `OwnRoomCommit` porte aussi `context`, `external` et `rank`, et `certify(me, room, parent)` donne son certificat. `IncomingRoomCommit` porte `external` et `rank`, et `check_cert(cert, parent)` refuse (`Refusal::CertMismatch`) un certificat dont la signature, le salon, l'époque, le parent, l'empreinte, le contexte, l'auteur, le rang ou la sorte ne concordent pas.
- `rejoin` : refus `CertMismatch` si le certificat attendu n'est pas signé ou ne nomme pas ce salon, l'époque du `GroupInfo` moins un et son contexte ; `UnexpectedMember` si je ne suis pas membre de l'état. Les contrôles de l'arbre sont faits sur le groupe obtenu, avant de le rendre (rien n'est gardé ailleurs qu'en mémoire). La durée de validité des feuilles n'est pas vérifiée (comme à la tâche 8).
- `open` accepte un seul message public : un commit d'expéditeur `NewMemberCommit`. Une proposition d'adhésion reste refusée (`Malformed`). `check_room_commit` passe alors à `check_external_commit` : membre de l'état autre que moi, feuille X-Wing et carte valide, propositions toutes par valeur, exactement un `ExternalInit` et un `Remove` de la feuille de la même identité, état inchangé, arbre contrôlé.
- OpenMLS refuse déjà lui-même (`InvalidCommit`) un commit externe qui retire aussi un autre membre, et ne sait pas en fabriquer un qui change le contexte : la règle de la salle reste une seconde barrière.
- Cible de fuzzing en plus : `commit_chain` (certificat, `JoinInfo`, chaîne construite et comparée).
- **Revue de sécurité : branche gagnante vérifiée avant le retour.** Faille trouvée : le choix de branche ne lit que les certificats, et `rejoin` ne vérifiait pas l'état du `GroupInfo`. Un simple membre pouvait, sur sa propre copie du point de séparation, se donner le salon (contexte forgé, fusionné par lui seul), signer un certificat de rang `Member` à petite empreinte, gagner contre une branche de simples renouvellements, et faire revenir les autres dans son état. Correctif :
  - le certificat porte aussi `state`, l'empreinte de l'état après le commit (`state_digest` : SHA-256(`akiba/room/state/v1` || état encodé)), et `leave`, la note signée du partant (`LeaveNote`, domaine `akiba/room/leave/v1`, salon et époque) pour un départ, aucune sinon. `check_cert` vérifie les deux. Certificat de 400 octets au plus ;
  - `propose_leave` rend une `LeaveRequest { proposal, note }`, et `commit_leave(me, &request)` refuse (`CertMismatch`) une note qui n'est pas celle du partant pour cette époque ;
  - `Chain` garde l'état de chaque époque où il change (`set_state`, à appeler après chaque fusion, à la création et à l'arrivée ; refusé s'il ne concorde pas avec le dernier certificat) et donne les états atteints après une séparation (`changes(fork)`, à envoyer avec les certificats, `fork` étant celui de la comparaison faite par l'expéditeur) ;
  - `Chain::check_winner(theirs, changes)` : la comparaison doit donner `TakeTheirs`, puis, depuis mon propre état au point de séparation (celui que nomme mon certificat d'avant), chaque commit de la branche est rejoué : auteur membre, rang déclaré exact, état inchangé ou suivant exactement le changement qu'il inscrit, fait par l'auteur du commit (un départ : par le partant, avec sa note). Rend un `Winner` (état rejoué, autorités et états déduits) ; erreurs `NotWinner` et `BadBranch`, et `BadState` pour `set_state` ;
  - `rejoin(me, card, info, &winner)` : en plus, l'état du `GroupInfo` doit être celui du `Winner` (`StateMismatch`). `adopt(&winner)` remplace `adopt(certs, authorities)` : les autorités après la séparation ne sont plus crues de l'expéditeur ;
  - tests : `a_forged_branch_cannot_hand_the_room_to_a_plain_member` (l'attaque, refusée), `a_winning_branch_must_follow_the_rules_of_the_room`, `a_departure_needs_the_leavers_note`, proptest `checking_any_signed_branch_never_panics` ; `check_winner` ajouté à la cible `commit_chain`.

## Partie C - Liaisons entre membres

### Task 11: Liaison de salon, authentifiée et chiffrée en hybride

**Revue sécurité.**

**Fichiers :**
- Créer : `crates/akiba-proto/src/room_link.rs`, `crates/akiba-mls/src/hpke.rs`, `crates/akiba-core/src/room_link.rs`, `fuzz/fuzz_targets/room_frame.rs`
- Modifier : `crates/akiba-core/src/framing.rs` (`FrameKeys` depuis un secret de 32 octets et deux étiquettes), `crates/akiba-policy/tests/repo.rs`
- Test : `crates/akiba-proto/tests/room_link.rs`, `crates/akiba-core/tests/room_link.rs`

**Interfaces :**
- Produit :
  - Ouverture en 4 trames : `Hello { nonce, identity, kem: Vec<u8> }` (client, clé X-Wing éphémère de 1 216 octets), `Offer { nonce, identity, sealed: Vec<u8> }` (serveur, secret de 32 octets scellé par HPKE), puis `Proof` du client et du serveur, déjà chiffrées. Preuve signée sous `akiba/room/link/v1` : rôle, adresse onion du serveur, empreinte SHA-256 des deux premières trames.
  - `hpke::{ephemeral() -> Result<(LinkSecretKey, Vec<u8>), MlsError>, seal_secret(public: &[u8]) -> Result<(Zeroizing<[u8; 32]>, Vec<u8>), MlsError>, open_secret(LinkSecretKey, &[u8])}` avec `OpenMlsCrypto::{hpke_seal, hpke_open}` et `check_hpke_key`.
  - `RoomClientAuth`, `RoomServerAuth`, sur le modèle de `ClientAuth` et `ServerAuth`. Le serveur répond pareil à tous jusqu'à la preuve, puis demande `access(&PublicIdentity) -> Access { Member, Departed { epoch: u64 }, Refused }`.
  - `RoomBody` : `Head { epoch, hash }`, `CertsWanted { from }`, `Certs(Vec<CommitCert>)`, `CommitsWanted { from }`, `Commit { cert, bytes }`, `Ack { epoch, hash }`, `Leave(Vec<u8>)`, `GroupInfoWanted`, `GroupInfo(Vec<u8>)`, `Live(Vec<u8>)`, `Stored(Vec<MessageKey>)`, `Digest(..)`, `KeysWanted(..)`, `Keys(..)`, `ItemsWanted(Vec<MessageKey>)`, `Items(Vec<RoomItem>)`, `Ping`, `Pong`, `Close`, `Part { index: u16, total: u16, bytes: Vec<u8> }`.
  - `RoomItem { Message(SignedMessage), Deletion(SignedDeletion) }`. Trame : 64 Kio au plus. `Parts::{split, push}` : 512 Kio au plus, un seul envoi en morceaux à la fois, ordre strict.
- Règle du dépôt : `only_akiba_tor_opens_connections` refuse `TcpStream`, `TcpListener`, `UdpSocket`, `ToSocketAddrs`, `lookup_host`, `reqwest`, `hyper` et `arti_client` hors de `crates/akiba-tor`.

- [x] **Étape 1 : tests**

```rust
#[test] fn two_members_authenticate_and_share_keys()
#[test] fn a_link_secret_is_never_derived_from_a_short_kem_key()
#[test] fn a_changed_hello_or_offer_breaks_both_proofs()
#[test] fn a_proof_for_another_room_service_is_refused() // same people, other onion address
#[test] fn a_stranger_learns_nothing_before_its_proof() // same frames, same sizes for a member and a stranger
#[test] fn replayed_or_reordered_frames_are_refused()
#[test] fn parts_are_bounded_and_ordered()
proptest! { #[test] fn room_frame_decode_never_panics(..) }
#[test] fn only_akiba_tor_opens_connections() // akiba-policy
```

- [x] **Étape 2 : lancer** `cargo test -q --locked -p akiba-core --test room_link; cargo test -q --locked -p akiba-policy`. Attendu : échecs.
- [x] **Étape 3 : implémenter.**
- [x] **Étape 4 : vérifier** les crates touchées, clippy, fmt, la cible `room_frame` 60 s.
- [x] **Étape 5 : commit** `git commit -m "feat(core): hybrid encrypted links between room members"`
- [x] **Étape 6 : `/security-review`.**

### Task 12: Un service onion privé par salon

**Revue sécurité.**

**Fichiers :**
- Créer : `crates/akiba-core/src/rooms.rs`
- Modifier : `crates/akiba-store/src/record.rs`, `crates/akiba-tor/src/authz.rs`, `docs/decisions/0011-services-onion-par-utilisateur.md`, `docs/spikes/tor.md`, `.github/workflows/tor.yml`
- Test : `crates/akiba-core/tests/rooms.rs`, `crates/akiba-tor/tests/arti.rs`

**Interfaces :**
- Consomme : `RoomGroup`, `Chain`, `PendingRoomJoin`.
- Produit :
  - `RoomKeys { service: OnionIdentity, client: ClientAuthSecret, probe: ClientAuthSecret }`, tirées au hasard pour chaque salon, scellées dans `Table::Rooms`.
  - `RoomBook::{load, get, iter, insert, remove}` ; `Room { id, keys, group, chain, status: RoomStatus, departed: Vec<Departed>, last_renewal }` ; `RoomStatus { Active, Leaving, Removed { by: Option<PublicIdentity>, banned: bool }, Left }` ; `Departed { who, client_key, epoch, until: Timestamp }`. `MAX_ROOMS = 20`.
  - `RoomBook::save(&self, txn, room)` : groupe, nouveau certificat et octets du commit dans **une** transaction, avant tout envoi. Octets des commits purgés au-delà de 30 jours ou 64 Mio.
  - `Room::authorized() -> AuthorizedClients` : sonde, co-membres, partis depuis moins de 7 jours. `Room::client_keys() -> Vec<(OnionAddress, &ClientAuthSecret)>`.
  - Deux cartes de membres avec la même adresse ou la même clé d'accès : la seconde arrivée n'est jamais appelée ni autorisée, le salon continue (une seule est honnête, l'autre s'enferme seule).

- [x] **Étape 1 : tests**

```rust
#[test] fn each_room_has_its_own_address_and_keys()
#[test] fn a_full_room_never_exceeds_the_cap() // 99 members + probe + 50 departed: 150 keys, the oldest departed leave first
#[test] fn a_kicked_member_keeps_7_days_of_restricted_access()
#[test] fn a_crash_between_commit_and_save_never_reuses_an_epoch()
#[test] fn rooms_survive_restart_and_nothing_readable_is_on_disk() // name, topic, nicknames
#[test] fn old_commit_bytes_are_purged_certificates_stay()
#[test] fn a_card_that_copies_another_address_is_ignored()
#[tokio::test] #[ignore = "needs the Tor network"] async fn six_private_services_run_together() // all reachable, time and memory noted
```

- [x] **Étape 2 : lancer** `cargo test -q --locked -p akiba-core --test rooms`. Attendu : échec de compilation.
- [x] **Étape 3 : implémenter.**
- [x] **Étape 4 : mesurer** (vrai réseau Tor, sous Windows) `six_private_services_run_together`, noter les valeurs dans `docs/spikes/tor.md`. Si un service n'est pas joignable en 5 min, ou au-delà de 200 Mo de mémoire en plus : s'arrêter et demander au porteur (repli : regrouper les petits salons sur un même service).
- [x] **Étape 5 : ADR 0011** : un service privé pour les contacts, un par salon.
- [x] **Étape 6 : vérifier** la crate, clippy, fmt.
- [x] **Étape 7 : commit** `git commit -m "feat(core): one private onion service per room"`
- [x] **Étape 8 : `/security-review`.** Fait le 24/12/2026 : un défaut retenu et corrigé, et un défaut d'ordre des cartes corrigé avec lui, voir les deux derniers écarts ci-dessous.

**Écarts à l'exécution (24/12/2026)**

- `Room::authorized(now)` prend l'heure. `RoomBook::save(txn, room, now)` est une fonction associée. En plus : `get_mut`, `commit_bytes`, `Room::{new, stage, pending, merge_own, merge_incoming, clear_own, set_commit_budget}` et `RoomKeys::{generate, card}`. Les commits se fusionnent par `Room`, jamais sur `room.group` ; un commit en attente est enregistré avec le salon, et un commit non préparé par `stage` est refusé (`Unstaged`).
- `client_keys()` comprend notre propre adresse, avec la clé de la sonde.
- « Seconde arrivée » : seconde à avoir montré l'adresse ou la clé (un nouveau venu départage par date d'arrivée).
- Changements dans `akiba-mls`, hors des fichiers listés : un seul commit en attente par époque (`MlsError::PendingCommit`) ; le membre retiré n'exige plus le contexte du certificat de son retrait (défaut de la tâche 10 : il ne pouvait jamais le vérifier) ; `Chain::restore`.
- `.github/workflows/tor.yml` inchangé : le nouveau test réseau est déjà lancé avec les autres.
- **Revue de sécurité : salon quitté illisible au redémarrage.** Le commit qui nous retire est fusionné sans que son chemin soit ouvert, donc sans contrôle des clés de l'arbre, contrôlées seulement à la relecture : un chemin forgé aurait rendu tout le carnet des salons illisible. L'arbre d'un salon quitté n'est plus relu (il n'a plus de cartes). Commit forgé non reproduit ; la cause l'est (`a_removed_member_keeps_its_room_until_it_is_forgotten`).
- **Carte copiée dans le commit d'ajout.** Celui qui ajoute pouvait, dans le même commit, prendre l'adresse du nouveau venu et passer devant lui. Une carte changée passe désormais derrière les arrivants du même commit (`a_card_copied_in_the_commit_that_brings_its_owner_is_ignored`).

### Task 13: Session de salon - chaîne, commits, messages en direct

**Revue sécurité.**

**Fichiers :**
- Créer : `crates/akiba-core/src/room_session.rs`
- Test : `crates/akiba-core/tests/room_session.rs`

**Interfaces :**
- Consomme : tâches 9 à 12, `EphemeralStore`, `PermanentLog`.
- Produit (sans entrée-sortie ; `RoomHub` possède le groupe, une seule copie vivante par salon) :
  - `RoomHub::open(room: Room) -> RoomHub` ; `link_up(env, who, access) -> Outs` ; `link_down(who)` ; `on_frame(env, who, RoomBody) -> Outs` ; `on_tick(env) -> Outs` ; `request(env, op: RoomOp, key_package: Option<Vec<u8>>) -> Result<Outs, RoomError>` ; `send(env, mode, body) -> Result<Outs, RoomError>` ; `leave(env)`.
  - `RoomOut { Send { to: PublicIdentity, body: RoomBody }, Hangup { to, reason: CloseReason }, Deliver(SignedMessage), Delivered(MessageKey), Changed(Option<OpRecord>), Joined { who, info: JoinInfo }, MeRemoved { by, banned }, BranchChanged, AccessChanged, StorageFull }`.
- Règles :
  - à l'ouverture, échange de `Head`, puis `compare` : le membre en retard demande les commits, celui de la mauvaise branche demande `GroupInfo` et revient. Au plus un changement de branche par 10 min et par salon ;
  - un commit nouveau et valide est transmis à tous les autres membres liés ;
  - un message (`Live`) est chiffré une fois et envoyé à tous. Gardé seulement si : signature valide, salon de la conversation, auteur égal à l'expéditeur MLS, auteur membre ;
  - `Stored` d'au moins un membre donne `Delivered`. Les messages propres que personne n'a encore sont notés dans `Table::Outbox` sous la clé du salon ;
  - limites par liaison : 30 messages et 120 trames par 10 s, hors réponses demandées ; 20 commits par 10 min et par auteur, au-delà la liaison est fermée ;
  - la base est écrite avant que les trames ne soient rendues.

- [x] **Étape 1 : tests** (banc en mémoire `Bench` : N hubs, liaisons ouvertes et coupées à la demande, horloge manuelle)

```rust
#[test] fn four_members_see_each_others_messages()
#[test] fn a_commit_reaches_a_member_linked_to_only_one_other()
#[test] fn simultaneous_ops_end_in_one_state_everywhere() // owner kicks sam, lina bans sam, noor renews
#[test] fn a_member_back_after_a_day_follows_every_commit()
#[test] fn a_member_whose_commits_are_no_longer_kept_rejoins()
#[test] fn a_split_room_heals_and_the_kick_stands()
#[test] fn a_message_signed_by_someone_else_or_for_another_room_is_dropped()
#[test] fn a_departed_link_only_gets_its_removal() // no message, no later commit, no GroupInfo
#[test] fn a_flood_of_messages_or_commits_closes_the_link()
#[test] fn a_long_renewal_schedule_converges() // 5 members, 7 simulated days, random cuts: one epoch, one state
```

- [x] **Étape 2 : lancer** `cargo test -q --locked -p akiba-core --test room_session`. Attendu : échec de compilation.
- [x] **Étape 3 : implémenter.**
- [x] **Étape 4 : vérifier** la crate, clippy, fmt.
- [x] **Étape 5 : commit** `git commit -m "feat(core): room sessions, commit relay and branch recovery"`
- [x] **Étape 6 : `/security-review`.** Fait le 24/12/2026 : un défaut grave et plusieurs moindres, corrigés (voir les écarts ci-dessous).

**Écarts à l'exécution (24/12/2026)**

- `link_up`, `on_frame`, `on_tick` et `leave` rendent `Result<Outs, RoomError>` : un échec d'écriture doit remonter, après quoi le hub refuse tout (`Broken`). En plus : `renew`, `access(who, now)`, `room`, `into_room`.
- L'accès d'une liaison est redéduit de l'état à chaque trame : celui donné à l'ouverture ne peut que refuser.
- Changements hors des deux fichiers listés : dans `akiba-mls`, `check_winner` accepte aussi un membre seulement en retard (commits plus gardés) et `RoomGroup::{can_seal, opened_departure}` ; dans `akiba-core`, `Room::{take_branch, keep_departure, keep_own_departure}`, `RoomBook::{into_rooms, departure_bytes}`, la file d'un salon dans `Outbox` et de nouvelles erreurs.
- Départ : la demande du partant est nécessaire pour lire le commit (RFC 9420). Elle part avant lui et reste gardée avec ses octets ; à défaut, le membre revient par commit externe. Sa note est vérifiée avant de l'ouvrir, car l'ouvrir retient les messages jusqu'au commit ; après 60 s sans commit, un renouvellement débloque.
- Un membre retiré reçoit l'en-tête tronqué, puis les certificats, états et commits jusqu'à son retrait : c'est aussi ainsi que l'apprend celui qui était sur la branche perdante. Personne ne reçoit les états d'avant son arrivée.
- Messages : 15 envois par 10 s et par liaison ; ceux en attente ne vont qu'à qui était membre à leur écriture (ou voit l'historique, pour les permanents). `Deliver` est aussi rendu pour ses propres messages.
- Autres limites : 60 demandes par 10 s et par liaison, au plus 20 commits propres par 10 min (`TooFast`). En-tête répété toutes les 5 min.
- Un changement refait après un retour attend qu'un autre membre ait ce retour : refait trop tôt, il donnait à la branche écartée le meilleur rang (test de scission instable, 2 échecs sur 4).
- **Revue de sécurité : un commit rejoué laissait sa victime à l'ancienne époque.** Lire un commit consomme sa clé : présenté avant l'heure dans une autre trame (`Live`, `Leave`, `Commit` sous un autre certificat), il devenait illisible, et un exclu gardait sa victime en ligne avec les anciennes clés. Un redémarrage pendant la fenêtre faisait de même sans attaquant. Le type d'une trame est maintenant lu sans l'ouvrir (`frame_kind`, `akiba-mls`), un commit lu sous un certificat qui ne concorde pas est gardé pour le bon, et un commit illisible sous un certificat valide fait revenir par commit externe (`a_commit_replayed_in_any_frame_is_still_followed`, `a_restart_during_the_window_leaves_no_member_behind`).
- Trois défauts moindres corrigés avec : un commit annoncé comme déjà appliqué ne passe plus devant un commit mieux classé de la fenêtre (un renouvellement propre non confirmé ne compte pas, sinon un membre isolé ne rattrapait jamais : `a_long_renewal_schedule_converges`) ; un membre retiré des deux côtés d'une scission ne reçoit rien après son retrait de la branche gagnante ; le commit de retour ne part pas vers qui a été retiré de cette branche.
- Limites connues : un ajout perdu avec sa branche n'est pas refait (KeyPackage neuf : tâche 15) ; une scission de plus de 1024 certificats ou 256 états ne se répare pas ; la limite d'un changement de branche par 10 min est oubliée au redémarrage.

### Task 14: Rattrapage, historique, éphémère imposé, suppression

**Revue sécurité.**

**Fichiers :**
- Créer : `crates/akiba-messages/src/digest.rs`, `crates/akiba-core/src/catch_up.rs`
- Modifier : `crates/akiba-core/src/room_session.rs`, `crates/akiba-messages/src/{permanent,ephemeral}.rs`
- Test : `crates/akiba-messages/tests/digest.rs`, `crates/akiba-core/tests/catch_up.rs`

**Interfaces :**
- Produit :
  - `Bucket { Hour(u64), Day(u64) }` (éphémère, permanent, d'après `sent_at`) ; `BucketSum { count: u32, sum: [u8; 32] }` (XOR des SHA-256 des clés, une suppression garde la clé de son message) ; `RoomDigest(Vec<(Bucket, BucketSum)>)`. Sommes des permanents tenues à jour dans `Table::Digests`, dans la transaction de l'ajout.
  - `MemberView { joined_at, history }` : ce qu'un membre a le droit de recevoir. Le résumé et les réponses sont calculés pour le destinataire : sans historique, rien dont la date précède `joined_at` ; jamais d'éphémère d'avant l'arrivée. Le destinataire applique la même règle à ce qu'il reçoit.
  - Déroulement : `Digest` à l'ouverture puis toutes les 5 min ; `KeysWanted` pour les périodes différentes ; `ItemsWanted` par 100 ; `Items` par 32 Kio. Rien n'est demandé au-delà d'une place pleine (`Quota::ROOM`) ni avant `erased_until`.
  - Un élément reçu n'est gardé que si : signature valide, bon salon, auteur dans `members`, `former` ou `bans`. Suppression : `by` est l'auteur, ou a un rôle dans l'état actuel, ou en a eu un à une époque de la chaîne connue ici.
  - « Ephemeral only » : un permanent daté d'après `ephemeral_since` est refusé, à l'envoi (`RoomError::EphemeralOnly`) comme à la réception.

- [x] **Étape 1 : tests**

```rust
#[test] fn equal_rooms_exchange_only_the_digest()
#[test] fn a_member_absent_10_hours_gets_live_ephemerals_and_missed_permanents()
#[test] fn without_history_a_newcomer_gets_nothing_older_even_from_a_modified_member()
#[test] fn with_history_a_newcomer_gets_the_permanent_log_from_anyone() // the author is offline
#[test] fn a_message_changed_by_the_relaying_member_is_refused()
#[test] fn a_message_from_someone_never_in_the_room_is_refused()
#[test] fn the_setting_applies_to_those_who_arrive_after_it()
#[test] fn ephemeral_only_refuses_new_permanents_and_keeps_old_ones()
#[test] fn a_moderator_deletes_for_everyone_and_absent_members_too()
#[test] fn a_plain_member_cannot_delete_someone_elses_message()
#[test] fn an_erased_room_does_not_fill_again()
#[test] fn a_wrong_clock_is_reported_and_does_not_open_the_past() // inviter 2 h behind, member 10 min ahead
#[test] fn ten_thousand_messages_catch_up_within_the_link_limits()
```

- [x] **Étape 2 : lancer** `cargo test -q --locked -p akiba-core --test catch_up`. Attendu : échec de compilation.
- [x] **Étape 3 : implémenter.** Limite à noter dans `docs/securite.md` : une date choisie par un auteur malveillant peut contourner « Ephemeral only ».
- [x] **Étape 4 : vérifier** les deux crates, clippy, fmt.
- [x] **Étape 5 : commit** `git commit -m "feat(core): room catch-up, history for new members and deletions"`
- [x] **Étape 6 : `/security-review`.** Fait le 24/12/2026 : aucune faille retenue (aucune à confiance 0,7 ou plus). La ligne « Horloge » de `docs/securite.md` est précisée : une horloge en avance chez un auteur fait passer ses permanents écrits peu avant l'arrivée d'un nouveau venu. Pour la tâche 15 : n'accepter `JoinInfo` que de celui qui a validé son propre ajout, car `may_delete` se fie aux autorités de la chaîne.

**Écarts à l'exécution (24/12/2026)**

- `RoomDigest` devient `{ ephemeral_from, permanent_from, buckets }` : chacun dit depuis quand il prend les messages (arrivée, historique, effacement), l'autre ne compte ni n'envoie rien de plus ancien. `Keys` porte des `KeyEntry { key, at, held }` (éphémère, permanent ou supprimé), et la somme d'une période distingue une suppression de son message (SHA-256 de la clé et d'un octet « supprimé ») : sinon une suppression n'atteint jamais un absent qui a encore le message.
- Interface en plus : `RoomHub::delete(env, key)`, sorties `RoomOut::Deleted(MessageKey)` et `RoomOut::ClockDiffers { who }`, erreurs `RoomError::{EphemeralOnly, CannotDelete}`. `Room` garde la date de son arrivée sur cet ordinateur (`arrived`) : la vue du membre lui-même part de la plus tardive de celle de l'état et de celle-ci, donc une horloge fausse chez celui qui invite n'ouvre pas le passé à un client honnête.
- Résumés tenus dans `Table::Digests` pour tout le journal permanent, conversations comprises : par salon la liste des jours, par jour des paquets de 64 entrées (le magasin n'a pas de parcours par plage). Mis à jour dans `append_in` et `delete_in`, vidés au début d'un effacement.
- Un message direct (`Live`) n'est jamais de l'historique : pour un permanent, seul « Ephemeral only » est vérifié ; un éphémère trop en avance donne `ClockDiffers`.
- Les demandes de rattrapage attendent que la chaîne soit suivie (aucune demande de certificats, de commits ou de branche en cours) : c'est l'état qui dit qui et quoi accepter.
- Fin des réponses : des `Keys` de moins de 4 096 entrées finissent une réponse ; des `Items` vides la finissent quand des clés n'ont pas été servies. `KeysWanted` et `ItemsWanted` comptent comme demandes chez celui qui sert ; ses propres demandes vont par 30 par 10 s.
- Seuls les refus définitifs sont retenus (10 000 clés au plus) ; un refus qui peut changer (place, état) remet la période à explorer.
- Changements hors des fichiers listés : `akiba-proto/src/room_link.rs` (formes ci-dessus), `akiba-store/src/record.rs` (`Table::Digests`), `akiba-messages/src/seen.rs` (`contains`), `akiba-core/src/rooms.rs`, et dans `Cargo.toml` l'optimisation des crates de crypto en profil de développement (1 500 ajouts : 21 s, puis 5 s).

## Partie D - Invitations et runtime
- **Ajout demandé par le porteur : un salon abîmé est mis de côté.** `RoomBook::load` charge les autres et liste celui qui ne se relit pas (`RoomBook::unreadable() -> &[RoomId]`). Ses enregistrements ne sont ni effacés ni réécrits : il reste dans la liste des salons et compte dans `MAX_ROOMS`, `insert` refuse son identifiant (`Exists`), `remove` le laisse. Seuls une liste des salons illisible ou un profil hors d'atteinte (`Io`, `Backend`) font échouer le tout (`a_damaged_room_is_set_aside_and_the_others_still_load`, `a_room_set_aside_still_counts_against_the_cap`, `only_damage_sets_a_room_aside`). Reste : le runtime le fait savoir (tâche 16), la fenêtre l'affiche (tâche 18) ; pour l'oublier, il faudra un `remove` qui efface ce qui se lit encore.

### Task 15: Inviter un contact, ou quelqu'un avec une phrase

**Revue sécurité.**

**Fichiers :**
- Créer : `crates/akiba-core/src/invites.rs`
- Modifier : `crates/akiba-proto/src/session.rs`, `crates/akiba-core/src/{session,events}.rs`
- Test : `crates/akiba-core/tests/invites.rs`, `crates/akiba-proto/tests/session.rs`

**Interfaces :**
- Consomme : session issue de la phrase (tâche 3), `RoomHub::request`, `PendingRoomJoin`.
- Produit :
  - `RoomInviteId([u8; 16])` ; `DmPayload::{RoomInvite { id, room: RoomId, name: RoomName, members: u16, by_phrase: bool }, RoomAnswer { id, key_package: Option<Vec<u8>> }, RoomWelcome { id, index: u16, total: u16, bytes: Vec<u8> }, RoomEntered { id }, RoomInviteOver { id }}`. `MAX_PAYLOAD_BYTES` passe à 48 Kio.
  - `Invites` (sans entrée-sortie, enregistré dans `Table::Rooms`) : côté inviteur `invite(room, contact, by_phrase, now)`, côté invité `answer(id, accept)`. Valable 7 jours. 5 invitations en attente au plus par contact.
  - Chez l'invité, accepter crée les clés du salon, lance son service, puis envoie son KeyPackage. `RoomInvite` d'un salon où l'on est déjà actif : ignorée. D'un salon perdu à cause d'une branche écartée, venant du même contact : acceptée d'office.
  - Chez l'inviteur, `RoomAnswer` déclenche `RoomOp::Add` ; le KeyPackage doit porter l'identité du contact. Droit perdu, personne bannie ou salon plein entre-temps : `RoomInviteOver`.
  - `Command::CreatePhrase { room: Option<RoomId> }`, droits vérifiés avant de créer la phrase et de nouveau à l'ajout. `by_phrase` n'est accepté d'office que du contact dont l'échange vient de finir (10 min), et une fois.

- [x] **Étape 1 : tests**

```rust
#[test] fn an_accepted_invitation_enters_the_room()
#[test] fn a_declined_invitation_changes_nothing()
#[test] fn a_plain_member_cannot_invite()
#[test] fn a_key_package_of_someone_else_is_refused()
#[test] fn a_restart_of_either_side_at_any_step_still_ends_in_the_room() // cut after each payload
#[test] fn an_invitation_of_someone_banned_meanwhile_is_withdrawn()
#[test] fn a_room_phrase_makes_a_contact_and_a_member_after_both_confirm()
#[test] fn different_codes_or_a_used_expired_cancelled_phrase_let_nobody_in()
#[test] fn a_contact_phrase_never_accepts_a_room_by_itself()
#[test] fn an_add_lost_with_its_branch_is_done_again_without_asking()
```

- [x] **Étape 2 : lancer** `cargo test -q --locked -p akiba-core --test invites`. Attendu : échec de compilation.
- [x] **Étape 3 : implémenter.** Étendre la cible `dm_payload`.
- [x] **Étape 4 : vérifier** les deux crates, clippy, fmt. Mettre à jour « Entrer dans un salon privé » dans `docs/securite.md`.
- [x] **Étape 5 : commit** `git commit -m "feat(core): room invitations by conversation and passphrase"`
- [x] **Étape 6 : `/security-review`.** Fait le 24/12/2026 : un défaut retenu et corrigé (confiance 0,7, retenu car il touche au consentement) : l'invité vérifiait l'identifiant du salon mais pas son nom, et un owner ou modérateur pouvait annoncer un nom pour en faire entrer dans un autre de ses salons, y compris sans demander après une phrase. L'invité n'entre plus que si le nom du salon est celui qu'il a accepté. Limite ajoutée à `docs/securite.md` : un KeyPackage n'est pas lié à un salon.

**Écarts à l'exécution (24/12/2026)**

- **Phrase de salon** : l'`Offer` de l'émetteur porte `room: Option<RoomName>` (`IssuerHandshake::for_room`), compris dans ce que couvre le code de vérification ; les deux écrans le montrent (`ShowCode { room }`, `Event::ExchangeCode { room }`) et `NewContact.room` le rend aux deux côtés. Sans cela, l'invité ne pourrait pas distinguer une phrase de contact d'une phrase de salon, et un émetteur pourrait faire entrer d'office dans un salon après une simple phrase de contact. L'invité ne prend d'office que l'invitation `by_phrase` de ce contact, une fois, dans les 10 min, pour le salon nommé (`Invites::phrase_done`).
- **Interface d'`Invites`** (sans réseau, enregistrée sous la clé `invites` de `Table::Rooms`, les informations d'entrée à envoyer sous `invite-info/<id>`) : `invite`, `answer`, `on_payload(env, rooms, from, payload)`, `adding`/`add_failed` (l'appelant fait `RoomHub::request`), `joined` (sur `RoomOut::Joined`), `entered` (après `InviteOut::Enter`), `add_lost`, `room_lost`, `phrase_done`, `resume` (à l'ouverture d'une conversation), `on_tick` (expiration, nouvel essai d'un ajout), `waiting`, `joining` (services à faire tourner), `may_invite`. Sorties `InviteOut::{Send, Invited, Add, Enter, Over}`.
- **Conversation** : `DmSession::send_room` (seulement les messages d'invitation, sinon `SessionError::NotRoomPayload`), gardés tant que la session n'est pas prête, 30 envoyés par 10 s ; `SessionOut::Room(payload)` à la réception, 60 par 10 s au plus (`ROOM_PAYLOAD_LIMIT`) puis coupure. Informations d'entrée en morceaux de 40 Kio (`MAX_WELCOME_PIECE_BYTES`, 23 au plus).
- **Ajout perdu avec une branche** : le hub donne `RoomOut::AddLost { who, by_phrase }` à celui qui avait ajouté, après `BranchChanged` ; celui-ci invite de nouveau. Le nouveau venu de la branche écartée reste « parti » chez lui (`departed`, époque du retour) pour voir les certificats de la branche gagnante ; sur ces certificats seuls (`compare` donne `TakeTheirs` et il ne connaît aucun état à l'embranchement), son salon passe `RoomStatus::Lost` (`RoomOut::Lost`). Une invitation dans un salon actif, venant de celui qui l'avait ajouté, est gardée de côté (`Held`, jamais montrée) et prise si le salon se révèle perdu.
- **Runtime** : `Command::CreatePhrase { room }` ; le runtime ne tient pas encore de salons (tâche 16), donc `room: Some(_)` répond `UserError::NotInRoom` ; `SessionOut::Room` y est ignoré jusqu'à la tâche 16.
- Changements hors des fichiers listés : `akiba-proto/src/phrase.rs`, `akiba-core/src/{handshake,rooms,room_session,runtime}.rs`, `akiba-ui` (`CreatePhrase { room: None }`), cible de fuzzing `dm_payload`.

### Task 16: Runtime des salons

**Revue sécurité.**

**Fichiers :**
- Modifier : `crates/akiba-core/src/runtime.rs`, coupé en `runtime/{mod,contacts,phrases,rooms}.rs` dans un premier commit sans changement de comportement ; `crates/akiba-core/src/events.rs`
- Test : `crates/akiba-core/tests/room_runtime.rs`

**Interfaces :**
- Consomme : tâches 11 à 15.
- Produit :
  - `Command::{CreateRoom(RoomName), Invite { room, who: PublicIdentity }, AnswerInvite { id: RoomInviteId, accept: bool }, ChangeRoom { room, op: RoomOp }, LeaveRoom(RoomId), ForgetRoom(RoomId)}` ; `Command::Send { to: Target, mode, body }` avec `Target { Contact(PublicIdentity), Room(RoomId) }`.
  - `Event::{Rooms(Vec<RoomView>), RoomNotice { room, at: Timestamp, notice: OpRecord }, RoomInvited { id, from: PublicIdentity, name: RoomName, members: u16 }, RoomInviteOver(RoomInviteId)}`.
  - `RoomView { room, name, topic, settings, status, my_role: Option<Role>, members: Vec<RoomMember> }`, `RoomMember { identity, nick, role, online, joined_at, invited_by, by_phrase }`.
  - `UserError::{RoomRight, OwnerIsProtected, NotInRoom, AlreadyInRoom, BannedHere { nick }, RoomFull, TooManyRooms, EphemeralOnly}`.
  - Appels : tous les membres d'un salon, 8 appels à la fois au plus, contacts et salons confondus ; 15 s, 30 s, 1 min, puis 2 min pendant 10 min après une entrée ou une coupure, puis toutes les 10 min. Registre par (salon, membre), même règle que les contacts en cas d'appels croisés.
  - `AccessChanged` met à jour `set_authorized` et `set_client_key` ; un membre parti est raccroché aussitôt.

- **Ajout (tâche 14)** : les salons de `RoomBook::unreadable()` remontent dans un événement (par exemple `Event::RoomsUnreadable(Vec<RoomId>)`). Un salon mis de côté n'a ni service onion ni session, et ses données restent telles quelles.

- [x] **Étape 1 : tests** (`MemNetwork`, 3 à 5 runtimes)

```rust
#[tokio::test] async fn create_invite_talk_restart() // EPH and PERM, EPH never on disk
#[tokio::test] async fn an_outsider_never_sees_the_room() // yuki, contact of kenji: no frame, no event, connection to the room service refused
#[tokio::test] async fn a_banned_person_cannot_come_back_until_unban()
#[tokio::test] async fn two_halves_of_a_room_meet_again() // set_down between pairs; kick on one side, renewal on the other; no message lost
#[tokio::test] async fn a_contact_and_co_member_removed_as_contact_stays_in_the_room()
#[tokio::test] async fn a_nickname_change_reaches_the_rooms()
#[tokio::test] async fn no_room_name_member_or_text_in_logs()
#[tokio::test] async fn a_room_passphrase_puts_a_stranger_in_the_room_within_a_minute()
```

- [x] **Étape 2 : couper `runtime.rs`**, tests existants verts, commit `refactor(core): split the runtime by concern`.
- [x] **Étape 3 : lancer** `cargo test -q --locked -p akiba-core --test room_runtime`. Attendu : échec de compilation.
- [x] **Étape 4 : implémenter.**
- [x] **Étape 5 : vérifier** le workspace, clippy, fmt.
- [x] **Étape 6 : commit** `git commit -m "feat(core): private rooms in the runtime"`
- [x] **Étape 7 : `/security-review`.**

### Task 17: Partir, transmettre, être exclu

**Fichiers :**
- Modifier : `crates/akiba-core/src/{runtime/rooms,room_session,rooms}.rs`
- Test : `crates/akiba-core/tests/room_runtime.rs`

**Interfaces :**
- Produit :
  - `LeaveRoom` : le salon passe en `Leaving` (plus rien d'affiché ni d'envoyé), la proposition de départ est refaite à chaque époque jusqu'au commit, même après un redémarrage. Puis `Left` : service éteint, clés, groupe et liaisons effacés, messages gardés en lecture seule. Seul dans le salon : effacé tout de suite.
  - Owner : `Transfer(successor)` puis départ ; sans modérateur, `Abandon` puis départ. L'interface a prévenu avant (tâche 19).
  - `MeRemoved` : mêmes effets que `Left`, statut `Removed { by, banned }`. Une personne exclue puis invitée de nouveau rentre normalement, avec de nouvelles clés, et ses anciens messages sont toujours là.
  - `ForgetRoom` : efface aussi les messages (`erase`), seulement pour `Left` et `Removed`.

- [ ] **Étape 1 : tests**

```rust
#[tokio::test] async fn a_departure_made_alone_ends_when_someone_comes_online() // restart in between
#[tokio::test] async fn the_owner_leaves_and_the_oldest_moderator_takes_over()
#[tokio::test] async fn the_last_in_charge_leaves_and_the_room_goes_on_without_owner() // messages pass, invite refused
#[tokio::test] async fn an_owner_with_a_lost_profile_is_never_replaced() // 60 simulated days
#[tokio::test] async fn someone_kicked_while_away_learns_it_on_return()
#[tokio::test] async fn a_kicked_person_invited_again_finds_the_old_messages()
#[tokio::test] async fn a_room_left_has_no_service_left() // MemNetwork: address unreachable
#[tokio::test] async fn forgetting_a_room_leaves_no_record_of_it()
```

- [ ] **Étape 2 : lancer** `cargo test -q --locked -p akiba-core --test room_runtime`. Attendu : échecs.
- [ ] **Étape 3 : implémenter.**
- [ ] **Étape 4 : vérifier** la crate, clippy, fmt.
- [ ] **Étape 5 : commit** `git commit -m "feat(core): leaving, handing over and being removed"`

## Partie E - Interface

### Task 18: Salons dans la fenêtre principale

**Fichiers :**
- Créer : `crates/akiba-ui/src/rooms.rs`, `crates/akiba-ui-generated/ui/members.slint`
- Modifier : `crates/akiba-ui/src/{conversations,main_screen,commands,bridge}.rs`, `crates/akiba-ui-generated/ui/{app,conversation,message}.slint`
- Test : `crates/akiba-ui/tests/ui.rs`, `crates/akiba-ui/src/commands.rs`

**Interfaces :**
- Produit :
  - `Conversations` indexé par `RoomId`, avec `Talk { Contact(PublicIdentity), Room(RoomId) }` comme sélection. Colonne de gauche : `My private rooms` au-dessus de `Direct`, non lus compris, bouton `Create a room`.
  - En-tête : `#family`, puis `private room · 6 members · topic: ...`. Deux salons du même nom : suivis de l'empreinte du owner.
  - Membres à droite par rôle (`Owner` `~`, `Moderators` `@`, `Members`), en ligne ou non, dit aussi par le texte accessible. Sous 900 px : bouton `Members (6)`.
  - Nom affiché : nom local pour un contact, sinon pseudo de la carte ; empreinte ajoutée dès que deux membres se ressemblent (`Nick::looks_like`), soi compris.
  - Lignes de service en italique, texte brut : `sam joined with a passphrase from kenji (code verified)`, `sam joined, invited by kenji`, `lina left`, `sam was removed by kenji`, `sam was banned by kenji`, `lina is now a moderator`, `lina is now the owner`, `topic: ...`, `ephemeral messages only from now on`.
  - `ParsedInput` : `Create { private: bool, name }`, `Part`, `Invite(Option<String>)`, `Op`, `Deop`, `Kick`, `Ban`, `Unban`, `Topic(String)`, `Owner`, `Clear`, chacune avec le pseudo tapé. `/create #x` sans `-private` : `Public rooms come later. Use /create -private #x.` `/list`, `/join`, `/ignore`, `/unignore` restent `NotAvailableYet`.
  - `find_member(typed)` accepte `sam` ou `sam#a3f9`, et demande lequel si plusieurs conviennent ou se ressemblent.

- **Ajout (tâche 14)** : un salon illisible apparaît dans la colonne de gauche, sans contenu, avec un texte qui dit que ses données sont gardées telles quelles (texte à fixer ici). L'oublier demande une confirmation.

- [x] **Étape 1 : tests**

```rust
#[test] fn rooms_are_listed_with_their_unread_count()
#[test] fn members_are_grouped_by_role_and_folded_under_900px()
#[test] fn two_rooms_with_the_same_name_can_be_told_apart()
#[test] fn an_ambiguous_member_is_never_guessed()
#[test] fn every_room_command_is_parsed() // table of section 5.11
#[test] fn an_ephemeral_only_room_locks_the_mode_button()
#[test] fn a_topic_and_a_notice_are_drawn_raw() // "<b>", "**x**"
#[test] fn a_removed_room_is_read_only_and_says_by_whom()
#[test] fn the_keyboard_reaches_rooms_and_members_once()
```

- [x] **Étape 2 : lancer** `cargo test -q --locked -p akiba-ui`. Attendu : échecs.
- [x] **Étape 3 : implémenter**, d'après la maquette 2 (section 1) et la maquette 4.
- [x] **Étape 4 : vérifier** `akiba-ui`, `akiba-policy`, clippy, fmt.
- [x] **Étape 5 : commit** `git commit -m "feat(ui): private rooms, members and room commands"`

### Task 19: Inviter, régler, sanctionner

**Fichiers :**
- Créer : `crates/akiba-ui/src/room_panel.rs`, `crates/akiba-ui-generated/ui/room.slint`
- Modifier : `crates/akiba-ui/src/{phrase_panel,main_screen,lib}.rs`, `crates/akiba-ui-generated/ui/{phrase,conversation}.slint`
- Test : `crates/akiba-ui/tests/ui.rs`

**Interfaces :**
- Produit :
  - Panneau `Invite to #family` : contacts à inviter, ou `Create a passphrase`. Le panneau de phrase sert tel quel, titre changé, et les deux personnes ont `It matches` et `It doesn't match`.
  - Invitation reçue : `kenji invites you to #family (6 members).` `Join`, `Decline`, et `Members will see your nickname and that you are online.` Une ligne dans la colonne de gauche, jamais une fenêtre par-dessus.
  - Panneau `Room settings` (owner seul) : `Ephemeral only`, `History for new members`, sujet, liste des bannis avec `Unban`.
  - Menu d'un membre, selon les droits : `Make moderator`, `Remove moderator`, `Kick`, `Ban`, `Make owner`. Questions avant `Kick`, `Ban`, `Make owner` et `Leave`.
  - Départ du owner : `lina becomes the owner.` ou `Nobody will be able to invite, remove or ban anyone after you leave.`
  - Menu d'un message permanent : `Delete for everyone` si l'auteur ou un rôle le permet.

- [x] **Étape 1 : tests**

```rust
#[test] fn only_allowed_actions_are_offered() // for each role
#[test] fn leaving_as_owner_says_what_happens_next() // with and without a moderator
#[test] fn an_invitation_never_takes_the_focus()
#[test] fn a_room_passphrase_names_the_room_and_asks_both_people()
#[test] fn a_dangerous_action_is_never_the_focused_button()
#[test] fn settings_are_read_only_for_a_moderator()
```

- [x] **Étape 2 : lancer** `cargo test -q --locked -p akiba-ui`. Attendu : échecs.
- [x] **Étape 3 : implémenter.**
- [ ] **Étape 4 : essai réel**, trois profils sur le même PC, vrai réseau Tor : créer, inviter un contact, inviter par phrase, EPH et PERM, `/op`, `/kick`, `/ban`, `/part` du owner, fermeture et réouverture de chacun.
  - Non faite le 24/12/2026 : elle demande de piloter trois profils protégés par mot de passe sur le vrai réseau Tor, avec les délais de publication des services onion, et le jugement du porteur sur ce qu'il voit. Reste au porteur, ou à l'essai à plusieurs de la tâche 20.
- [x] **Étape 5 : vérifier** le workspace, clippy, fmt, `cargo deny check`, `cargo audit`.
- [x] **Étape 6 : commit** `git commit -m "feat(ui): invitations, room settings and moderation"`

## Partie F - Fin de phase

### Task 20: Documents, CI, revues

**Fichiers :**
- Modifier : `docs/plan-realisation.md`, la feuille de route, `docs/securite.md`, `README.md`, `CLAUDE.md` (État, liste des crates), ADR touchés
- Test : `crates/akiba-core/tests/room_runtime.rs`

- [x] **Étape 1 : test réel** `three_runtimes_in_a_room_over_real_tor` (`#[ignore = "needs the Tor network"]`) : phrase, un message de chacun, `/kick`. Le lancer sous Windows, l'ajouter à `tor.yml`.
- [x] **Étape 2 : documents.** Chaque ligne des deux tableaux ci-dessous renvoie à un test qui existe ; ce qui manque est reporté, avec son plan. Limites nouvelles dans `docs/securite.md` : co-membres qui voient pseudo, présence et adresse du service du salon ; membre longtemps absent ; retours en série provoqués par un membre malveillant ; heures choisies par les auteurs.
- [ ] **Étape 3 : CI**, seulement avec l'accord du porteur pour pousser.
  > Non faite : avec le oui du porteur, la branche a été poussée le 25/12/2026 (PR 4) et `tor.yml` lancé, mais GitHub n'a démarré aucun job (paiement du compte ou limite de dépenses, section « Billing & plans », que seul le porteur peut régler). Préparée : `tor.yml` lance aussi le test à trois, `ci.yml` n'avait rien à changer (ses cibles de fuzzing sont listées par `cargo fuzz list`), et tout ce que la CI lance est vert sous Windows.
- [x] **Étape 4 : revues.** `/code-review high`, `/security-review`, puis la revue finale (superpowers:requesting-code-review, sur le modèle le plus capable). Corriger, revérifier.
  > `/code-review high` (deux points corrigés, `f1acd24`) et `/security-review` (rien à 7 sur 10 ou plus) le 24/12/2026. Revue finale le 25/12/2026 sur Opus 5.6 (Fable refusé faute de crédits) : prête avec une correction (une carte de membre pouvait prendre la clé gardée pour un contact, corrigée avec le test `a_member_card_never_takes_the_key_kept_for_a_contact`), quatre mineurs reportés au plan 4.
- [x] **Étape 5 : commit** `git commit -m "docs: close phase 3, carry remaining constraints to plan 4"`
- [ ] **Étape 6 :** superpowers:finishing-a-development-branch. Ni fusion dans `main` ni poussée sans le oui du porteur.

---

## Correspondance des contraintes reportées au plan 3

### Du plan 0

| Contrainte (feuille de route) | Tâche | Test |
|---|---|---|
| Identité en double à l'entrée par un Welcome | 8 | `a_welcome_with_a_duplicate_identity_or_a_short_key_is_refused_and_nothing_is_saved` |
| Table des rôles au départ et au retrait, retour d'un ancien modérateur ou owner | 7 | `someone_added_again_comes_back_as_a_plain_member` |
| Changements de rôle liés à une époque | 8 | `every_member_has_the_same_state_after_each_op`, `a_state_that_does_not_match_its_op_is_refused` |
| Fenêtre de collecte, départage owner, modérateur, empreinte | 9 | `owner_then_oldest_moderator_then_smallest_hash` |
| Délai d'abandon d'un commit que personne ne suit | 9 | `a_lone_renewal_waits_for_an_ack_and_is_dropped_after_60s` |
| Reprise d'un membre parti sur la mauvaise branche | 10, 13, 16 | `the_losing_member_comes_back_and_reads_and_writes`, `a_split_room_heals_and_the_kick_stands`, `two_halves_of_a_room_meet_again` |
| Aides du spike : pas d'`expect`, types refusés testés, ordre d'arrivée différent selon les membres | 8, 9 | lints de `akiba-mls`, `unsupported_proposals_and_senders_are_refused`, `every_member_keeps_the_same_commit_whatever_the_order` |
| Répartition automatique des clés sur plusieurs services | 12 | `each_room_has_its_own_address_and_keys`, `a_full_room_never_exceeds_the_cap` |

### Du plan 2

| Contrainte (feuille de route) | Tâche | Test ou report |
|---|---|---|
| Phrase de salon : les deux confirment | 15, 19 | `a_room_phrase_makes_a_contact_and_a_member_after_both_confirm`, `a_room_passphrase_names_the_room_and_asks_both_people` |
| Répartition des clés sur plusieurs services privés | 12 | `each_room_has_its_own_address_and_keys` |
| Unicité à l'ajout, deux moitiés séparées | 7, 8 | `an_identity_already_in_the_group_is_refused_even_if_absent_from_the_table`, `an_identity_already_in_the_table_is_refused_even_if_absent_from_the_group` |
| Supprimer pour tout le monde, conversations comprises | 4, 5, 14 | `a_message_deleted_while_the_contact_is_away_disappears_there_later`, `a_moderator_deletes_for_everyone_and_absent_members_too` |
| Premiers messages après un échange | 3 | `first_messages_arrive_within_seconds_of_the_exchange` |
| Session morte sans message en attente | 2 | `an_idle_dead_session_goes_offline_within_90s` |
| Historique au-delà de 200 messages | 4, 5 | `older_messages_come_by_pages_of_200` |
| Phrase expirée encore affichée si l'heure recule | 3 | `an_expired_phrase_leaves_the_screen_when_the_clock_goes_back` |
| Échange avec un contact connu, liste pleine | 3 | `a_known_contact_can_exchange_again_when_the_list_is_full` |
| Dire qu'il faut une nouvelle phrase après une coupure | 3 | `a_lost_phrase_connection_falls_back_to_calls`, et le texte de `Interrupted { known: true }` |
| `Outbox::delivered` ouvre une écriture pour rien | 3 | `acknowledging_an_unknown_message_writes_nothing` |
| Un contact remplace à l'écran le texte de son message | 3 | `a_shown_message_never_changes_its_text` |
| Test du dépôt : aucun appel réseau hors d'`akiba-tor` | 11 | `only_akiba_tor_opens_connections` |
| Noms trompeurs | 6 | `invisible_and_mixed_script_nicks_are_refused`, `look_alikes_of_another_alphabet_are_found` |
| Éphémères d'un contact supprimé | 5 | `removing_a_contact_forgets_its_ephemeral_messages` |
| Commits envoyés sans cesse pour retarder nos renouvellements | 13 | Borné dans un salon : `a_flood_of_messages_or_commits_closes_the_link`. À deux : **reporté au plan 4**, avec les limites de débit ; d'ici là, supprimer le contact |
| 4 places d'appel occupées par quelqu'un qui a la phrase | - | **Accepté** : annuler la phrase et en créer une autre. À revoir au plan 5, avec les inconnus |

### Décisions du porteur laissées ouvertes par le plan 2

| Point | Suite |
|---|---|
| Tor essayé avant les ponts | Tâche 1 : `nothing_starts_before_the_first_choice` |
| Place prise par un contact | Tâches 4 et 5 : `a_full_quota_is_told_to_both_and_messages_arrive_after_an_erase` |
| Messages d'un contact supprimé | Tâche 5 : la question de suppression propose de les effacer aussi |
| Nouvelle clé de données au changement de mot de passe | **Reporté au plan 8**, avec l'écran de changement de mot de passe, qui n'existe pas encore |
| Départage à 2 : attendre l'accusé du perdant | **Reporté sans date** : la recréation du groupe marche et reste rare. À reprendre si elle se voit à l'usage |

Restent hors de ce plan, à finir pour clore la phase 2 : ponts (lyrebird, lignes officielles, mesures), `tor.yml` jamais lancé, interface jamais vue sous Linux et macOS, capture réseau sur l'application.

## Correspondance avec les critères de la conception (section 7)

| Critère | Tâche | Test |
|---|---|---|
| Salon privé invisible | 11, 16 | `an_outsider_never_sees_the_room`, `a_stranger_learns_nothing_before_its_proof`. Le banc à 200 et 2 000 nœuds vient au plan 4 |
| Bannissement | 10, 16 | `a_stranger_a_kicked_or_a_banned_person_cannot_come_back`, `a_banned_person_cannot_come_back_until_unban` |
| Phrase | 15 | `different_codes_or_a_used_expired_cancelled_phrase_let_nobody_in` |
| Historique | 14 | `without_history_a_newcomer_gets_nothing_older_even_from_a_modified_member`, `with_history_a_newcomer_gets_the_permanent_log_from_anyone`, `a_message_changed_by_the_relaying_member_is_refused` |
| Owner | 7, 17 | `the_owner_leaves_and_the_oldest_moderator_takes_over`, `the_last_in_charge_leaves_and_the_room_goes_on_without_owner` |
