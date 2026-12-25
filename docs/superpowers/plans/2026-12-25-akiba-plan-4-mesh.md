# Akiba plan 4 - Mesh : six voisins par salon, relais en direct, banc simulé

> **Pour les agents :** sous-skill requise : superpowers:executing-plans (exécution native, comme les plans 2 et 3), tâche par tâche. Les étapes se cochent (`- [ ]`). Chaque tâche marquée **Revue sécurité** se termine par `/security-review` avant de passer à la suivante. Une session = 2 ou 3 tâches (`CLAUDE.md`, « Sessions »). Fin de phase : `/code-review high`, `/security-review`, CI verte, puis une revue finale (tâche 10).

**Objectif :** dans un salon privé, chaque membre ne garde que 6 liaisons au lieu d'une par membre en ligne, et un message arrive quand même à tous les membres en ligne en quelques secondes, relayé par les autres, sans jamais passer par un non-membre.

**Architecture :** un module sans entrée-sortie, `akiba_core::mesh`, décide qui appeler, qui garder et quoi relayer (cache des messages vus, limite par auteur). `RoomHub` relaie tel quel le chiffré MLS d'un message neuf vers ses autres voisins, après l'avoir ouvert et vérifié. Le runtime n'appelle plus tous les membres : il vise 6 liaisons, en accepte 12 au plus et en renouvelle une tous les quarts d'heure. Le rattrapage par résumés existe déjà entre deux membres liés : avec le relais, il devient de proche en proche le rattrapage de tout le salon. Un banc simulé fait tourner le même module à 20, 200 et 2 000 nœuds. D'abord, la partie A finit ce que la revue finale du plan 3 a laissé.

**Stack :** Rust 1.100.1, édition 2024, dépendances du plan 3. Aucune nouvelle dépendance (le banc tire ses nombres de `sha2`, déjà là).

**Conception :** [2026-12-18-akiba-conception.md](../specs/2026-12-18-akiba-conception.md), sections 5.5, 5.7, 6.3, 6.8 et 7. ADR 0003, 0010, 0011, 0014. [Sécurité](../../securite.md). [Feuille de route](2026-12-18-akiba-feuille-de-route.md), « Contraintes reportées » des plans 2 (« Plan 4 ») et 3 (« Plan 4 »). La conception l'emporte sur tout le reste.

## Contraintes globales

- Code, identifiants, commentaires, commits et interface en anglais. Documents en français, sans tiret demi-cadratin ni cadratin.
- Mesh (6.3) : « 6 voisins par salon et par nœud, ou tous les membres si le salon en compte 7 au plus. » « Déduplication par identifiant de message (empreinte), avec un cache des messages déjà vus. » « Qui relaie : dans un salon privé, seuls ses membres. » « Avant de relayer, chaque nœud vérifie la signature, la preuve de travail, la limite de débit de l'auteur et la liste des bannis. »
- « Un nœud non membre ne reçoit jamais un message, une annonce ni un identifiant lisible d'un salon privé » (critère 7, banc de mesh simulé).
- « Les messages d'un banni ne sont pas relayés par les nœuds honnêtes » (critère 7).
- Latence : « P95 < 5 s à 20 membres (cadrage). Mesurée aussi à 200 et 2 000 sur le banc simulé » (6.8). Salon privé : 100 membres visés.
- Retour après une absence (5.5) : « on récupère auprès des autres membres les messages éphémères de moins de 12 h et les messages permanents manqués. »
- Suite MLS 0x004D ; toute clé HPKE reçue fait 1 216 octets ; toute confidentialité en hybride X25519 + ML-KEM. Aucune primitive maison.
- Éphémère jamais écrit sur disque, y compris dans une file de relais ; le reste chiffré avec la clé du profil. `zeroize` sur les secrets. Aucun message, phrase, adresse complète, nom de salon ni identité dans les journaux.
- Seule `akiba-tor` ouvre une connexion. 150 clés autorisées au plus par service, sonde comprise.
- Tout ce qui est reçu : taille bornée, analyse stricte, cible de fuzzing, test proptest « ne panique jamais ».
- Clippy : ni `unwrap`, ni `expect`, ni `panic` hors tests dans `akiba-mls` et `akiba-core`.
- Pas de nouvelle dépendance sans `cargo deny check`, `cargo audit` et une ligne dans `docs/dependances.md`.
- Pseudos inventés dans les tests : kenji (owner), lina et noor (modérateurs ou membres), sam, yuki, orin, puis mika, tao, rin, ash, juno, pia pour les salons de 12.

## Décisions de ce plan (à valider par le porteur)

Les paramètres fins du mesh sont laissés au constructeur (conception, section 8 ; ADR 0010, « Conséquences »). Voici les miens.

1. **Pas de nouveau crate** : le mesh est un module de `akiba-core` (`mesh.rs`), sans entrée-sortie, appelé par `RoomHub` et par le runtime, et repris tel quel par le banc. Le plan 5 s'en servira pour le lobby.
2. **Voisins** : `min(6, membres - 1)` liaisons visées, 12 acceptées au plus. Au-delà, un appel est refusé après la preuve par `RoomBody::Busy`, et l'appelant essaie un autre membre. Tous les quarts d'heure, si les 6 sont là, la liaison la plus ancienne que ce membre a appelée est fermée et un autre membre est appelé : deux moitiés du salon finissent par se croiser, et personne ne garde les mêmes voisins pour toujours.
3. **Ordre des appels** : les membres sont classés par `SHA-256(graine, identité)`, avec une graine tirée au hasard à chaque quart d'heure. Le classement est donc déterministe dans les tests et le banc, et imprévisible pour les autres membres.
4. **Accès inchangé** : le service d'un salon autorise toujours tous les membres (ses voisins changent), et les anciens membres 7 jours, comme au plan 3. Une liaison avec un ancien membre ne compte pas parmi les voisins et ne reçoit jamais de relais.
5. **Relais** : un membre relaie les mêmes octets MLS qu'il a reçus, vers ses autres voisins membres, une fois le message ouvert, signé par son auteur pour ce salon, auteur membre et non banni, et rangé comme neuf. Personne ne peut chiffrer à nouveau le message d'un autre, et un relais ne peut ni le changer ni le signer à sa place.
6. **Déduplication avant l'ouverture** : chaque `Live` porte la clé du message (auteur et identifiant), à l'intérieur du chiffrement de la liaison. Une clé déjà vue n'est pas ouverte. Une clé n'est notée vue qu'après ouverture et vérification : un faux `Live` envoyé en premier ne bloque pas le vrai. Une clé qui ne correspond pas au message ouvert coupe la liaison. Cache : 65 536 clés, 1 h ; les deux stores gardent leur propre déduplication (12 h et 5 min pour l'éphémère).
7. **Limites** : 30 messages par auteur et par 10 s, comptés par chaque membre ; au-delà, le message est rangé s'il est neuf mais pas relayé, sans couper la liaison (un relais honnête peut en grouper plusieurs). Par liaison : 300 messages et 600 trames par 10 s, au-delà la liaison est coupée ; 300 relais envoyés par 10 s ; file de 1 000 relais au plus, en mémoire seulement.
8. **Preuve de travail** : aucune dans un salon privé, dont tous les relais et auteurs sont des membres (5.7 : lobby, salons publics, demandes de contact, profils). Elle vient avec le plan 5.
9. **Sujet opaque** : un salon privé a déjà son propre service onion, et rien sur le réseau ne le nomme. L'identifiant opaque du sujet (ADR 0010) n'a lieu d'être qu'avec les salons publics et le lobby, qui partagent un service : plan 5.
10. **Protocole version 3** : `SESSION_VERSIONS = 3..=3`, `SUPPORTED_VERSIONS = 1..=3`. Elle change l'offre de la phrase de salon (tâche 3), `Live` et `Busy` (tâche 6). Une seule version pour les deux, puisque rien n'est livré entre les deux tâches.
11. **Banc simulé** : le module `mesh` et un modèle du réseau (délai par saut, membres hors ligne, coupures), sans MLS ni Tor, dans un test ordinaire : 2 000 nœuds tiennent en quelques secondes. Le délai par saut vient d'une mesure sur le vrai réseau Tor (tâche 9). Le banc vérifie P95 < 5 s à 20 et note les valeurs à 200 et 2 000, avec une borne de 10 s.

## Points d'attention (Review Focus)

1. **Un voisin relaie mal** : il annonce la clé d'un message et envoie autre chose, ou envoie un faux avant le vrai. Le vrai message arrive quand même par un autre voisin, et le menteur est coupé. Test en tâche 6.
2. **Retour après une longue absence**, quand tous les anciens voisins sont hors ligne et que les membres en ligne ont déjà 12 liaisons : le membre trouve quand même des voisins, et rattrape. Test en tâche 7.
3. **Salon de 7, puis 8 membres** : à 7, tout le monde est lié ; au 8e, personne ne perd un message pendant que les liaisons se réduisent. Test en tâche 7.
4. **Deux groupes de 6 qui ne se voient pas** (chacun plein, coupure puis retour) : au bout de quelques quarts d'heure, les messages passent d'un groupe à l'autre et le salon ne fait qu'un. Test en tâche 8, et sur le banc en tâche 9.
5. **Un membre inonde le salon** : ses voisins coupent ou freinent ses messages, ceux des autres continuent d'arriver dans les délais. Tests en tâches 6 et 9.

## Prérequis et actions du porteur

- [ ] Travailler dans un dossier à part (par exemple `C:/Dev/akiba-phase-4`, branche `phase-4-mesh`), partant de `main` une fois la PR #5 fusionnée.
- [ ] Lire, en cas de doute sur un choix des plans précédents, les « Écarts à l'exécution » du plan 3 et `docs/decisions/0014-etat-et-branches-des-salons.md`.

| Action du porteur | Bloque | Si elle manque |
|---|---|---|
| Validation des décisions ci-dessus | Tâche 1 | - |
| Accord pour pousser la branche | CI de la tâche 10 | Résultats Windows seulement, le noter |
| Essai réel à 8 personnes ou plus, ou 8 profils sur plusieurs PC | Fin de la tâche 10 | Seulement le test en mémoire à 12 et le banc ; le noter |

## Carte des fichiers

| Fichier | Rôle |
|---|---|
| `crates/akiba-core/src/mesh.rs` | Nouveau. Voisins visés, ordre des appels, cache des clés vues, limite par auteur. Aucune entrée-sortie |
| `crates/akiba-core/src/room_session.rs` | Relais des messages, files de relais, `Busy`, limites par liaison |
| `crates/akiba-core/src/runtime/rooms.rs` | Appels limités aux voisins, refus au-delà de 12, renouvellement d'une liaison |
| `crates/akiba-proto/src/room_link.rs` | `RoomBody::Live { key, bytes }`, `RoomBody::Busy` |
| `crates/akiba-proto/src/{lib,phrase}.rs` | Version 3, identifiant du salon dans l'offre de la phrase |
| `crates/akiba-core/src/{rooms,invites,catch_up}.rs`, `crates/akiba-mls/src/{room,card}.rs` | Restes du plan 3 (partie A) |
| `crates/akiba-core/tests/mesh_bench.rs` | Nouveau. Banc simulé |
| `crates/akiba-core/tests/room_mesh.rs` | Nouveau. Salons de 8 à 12 runtimes en mémoire |
| `docs/decisions/0015-mesh-des-salons-prives.md` | Décisions 2 à 7 et 10 |

Aucune nouvelle table. Deux champs de plus dans l'enregistrement scellé d'un salon (`Rooms`) : l'heure où chaque arrivée a été vue (tâche 2) et celle du dernier changement de branche (tâche 4).

---

## Partie A - Finir le plan 3

### Task 1: Hygiène et tests manquants

**Fichiers :**
- Modifier : `crates/akiba-proto/src/room.rs`, `crates/akiba-mls/src/{room,card}.rs`, `crates/akiba-core/src/{catch_up,room_session,rooms}.rs`
- Test : les mêmes fichiers, `crates/akiba-core/tests/room_session.rs`

**Interfaces :**
- Produit :
  - `Debug` écrit à la main, sans contenu, pour `RoomName`, `Topic`, `RoomState`, `OpRecord`, `MemberCard` et `RoomView`, comme `DmPayload` : le type et des tailles (`RoomState { members: 4, moderators: 1, bans: 0, .. }`), jamais un nom, un sujet, un pseudo ni une adresse.
  - `catch_up::item_size` encode dans un `Zeroizing<Vec<u8>>`.
  - `RoomGroup::stage` : si une étape après `stage_commit` échoue, `clear_pending_commit` avant de rendre l'erreur. `RoomGroup::has_pending()` pour le test.

- [ ] **Étape 1 : tests**

```rust
#[test] fn room_types_never_print_names_or_addresses() // format!("{:?}") of each type: no nick, room name, topic, onion address
#[test] fn a_failed_stage_leaves_no_pending_commit() // error injected after stage_commit: has_pending() == false, reopened room is not set aside
#[test] fn a_message_sent_while_leaving_is_still_delivered() // RoomOut::Deliver during Leaving
#[test] fn a_window_rebuilt_after_a_return_to_the_same_epoch_keeps_candidates()
#[test] fn states_of_a_gap_before_a_new_add_are_served()
```

Les deux derniers reprennent les corrections d'une ligne de la tâche 13 du plan 3 : chacun doit échouer si l'on retire la correction (vérifier par mutation à la main).

- [ ] **Étape 2 : lancer** `cargo test -q --locked -p akiba-proto room; cargo test -q --locked -p akiba-mls room; cargo test -q --locked -p akiba-core --test room_session`. Attendu : échecs.
- [ ] **Étape 3 : implémenter.**
- [ ] **Étape 4 : vérifier** les trois crates, clippy, fmt.
- [ ] **Étape 5 : commit** `git commit -m "fix(core): masked Debug for room types, no pending commit left on error"`

### Task 2: Arrivée datée par le commit, ajout perdu au redémarrage

**Revue sécurité.**

**Fichiers :**
- Modifier : `crates/akiba-core/src/{invites,room_session,rooms,catch_up}.rs`
- Test : `crates/akiba-core/tests/{invites,room_session,catch_up}.rs`

**Interfaces :**
- Produit :
  - `CommitCert` ne porte pas d'heure, et `RoomState::apply` doit rester le même chez tous : la borne est locale. Chaque membre note l'heure murale où il applique le commit d'un `Add` (`Room::seen_joins: BTreeMap<PublicIdentity, Timestamp>`, scellé avec le salon, entrée retirée quand le membre sort). Il sert à ce nouveau venu ce qui date d'après `min(joined_at, vu)` au lieu de `joined_at`, historique permis ou non comme avant.
  - Le nouveau venu prend `arrived = min(arrived, heure où il entre par le Welcome)`.
  - Le commit en attente de l'invitant garde l'opération et le KeyPackage (`PendingAdd { op, key_package }`, scellé avec le salon). S'il perd au profit d'un autre commit de la même époque, même application fermée entre-temps, l'ajout est refait au démarrage suivant, ou l'invitation repasse à `ToAdd`.

- [ ] **Étape 1 : tests**

```rust
#[test] fn an_inviter_with_a_clock_ahead_does_not_hide_what_follows_the_arrival() // joined_at = now + 1 h: messages of the next hour served
#[test] fn a_newcomer_with_a_clock_ahead_still_gets_what_follows_its_entry() // arrived bounded by the Welcome
#[test] fn nothing_from_before_the_arrival_is_served_without_history() // unchanged rule, with the new bound
#[tokio::test(start_paused = true)] async fn an_add_lost_while_closed_is_made_again() // invitee is in within 2 min of the restart, not 7 days
#[test] fn the_pending_add_is_sealed_with_the_room()
```

- [ ] **Étape 2 : lancer** `cargo test -q --locked -p akiba-core --test catch_up; cargo test -q --locked -p akiba-core --test invites`. Attendu : échecs.
- [ ] **Étape 3 : implémenter.** Retirer de la feuille de route les deux lignes faites (« Horloge en avance à l'arrivée », « Ajout perdu au redémarrage ») au moment du commit de documents de la tâche 10, pas avant.
- [ ] **Étape 4 : vérifier** les crates touchés, clippy, fmt.
- [ ] **Étape 5 : commit** `git commit -m "fix(core): arrival bounded by its commit, a lost add is made again"`
- [ ] **Étape 6 : `/security-review`.**

### Task 3: KeyPackage lié au salon, invitations durcies, version 3

**Revue sécurité.**

**Fichiers :**
- Modifier : `crates/akiba-proto/src/{lib,phrase,room_link}.rs`, `crates/akiba-mls/src/{room,card}.rs`, `crates/akiba-core/src/{invites,phrase,rooms}.rs`, `fuzz/`
- Test : `crates/akiba-proto/tests/{phrase,vectors}.rs`, `crates/akiba-mls/src/room.rs`, `crates/akiba-core/tests/{invites,phrase}.rs`

**Interfaces :**
- Produit :
  - `PROTOCOL_VERSION = 3`, `SUPPORTED_VERSIONS = 1..=3`, `SESSION_VERSIONS = 3..=3`. Une session ou une liaison en version 2 donne l'avis `OldVersion` du plan 3. Vecteurs figés v1 et v2 inchangés, un vecteur v3 en plus.
  - Extension de KeyPackage `0xF1A2` (`RoomBinding { room: RoomId }`), exigée par `RequiredCapabilities` du salon ; un `Add` dont le KeyPackage nomme un autre salon est refusé par chaque membre (`room_checks`).
  - L'offre de la phrase de salon et l'accord qui suit portent `room: RoomId` ; un accord qui nomme un autre salon que l'offre est refusé.
  - Un salon perdu puis repris (`FormerRoom` puis nouvelle entrée) n'est accepté que si la nouvelle entrée prolonge l'ancienne : même owner à l'époque de la sortie ou un successeur par la chaîne, certificats à la suite.
  - `Invite` : le nombre de membres annoncé est comparé au Welcome à l'entrée ; un écart refuse l'entrée (`InviteError::Mismatch`).

- [ ] **Étape 1 : tests**

```rust
#[test] fn a_key_package_bound_to_another_room_is_refused_by_every_member()
#[test] fn an_agreement_naming_another_room_is_refused()
#[test] fn a_resumed_room_must_continue_the_former_one() // other owner, chain not following: refused
#[test] fn an_invitation_with_a_wrong_member_count_is_refused_at_the_welcome()
#[test] fn version_1_and_2_vectors_are_unchanged()
#[tokio::test(start_paused = true)] async fn a_version_2_member_is_told_to_update()
```

- [ ] **Étape 2 : lancer** `cargo test -q --locked -p akiba-proto; cargo test -q --locked -p akiba-mls room; cargo test -q --locked -p akiba-core --test invites`. Attendu : échecs.
- [ ] **Étape 3 : implémenter.** Mettre à jour les cibles `phrase_frame` et `room_frame`, et lancer chaque cible 5 min.
- [ ] **Étape 4 : vérifier** le workspace, clippy, fmt.
- [ ] **Étape 5 : commit** `git commit -m "feat(proto): version 3, key packages and passphrase offers bound to their room"`
- [ ] **Étape 6 : `/security-review`.**

### Task 4: Salon scindé longtemps, limites des commits

**Fichiers :**
- Modifier : `crates/akiba-core/src/{rooms,room_session,session}.rs`
- Test : `crates/akiba-core/tests/{room_session,session,room_runtime}.rs`

**Interfaces :**
- Produit :
  - `Room::switched_at: Option<Timestamp>`, sauvé avec le salon : la limite d'un changement de branche par `SWITCH_PERIOD` tient après un redémarrage.
  - Conversations à deux : les commits du contact sont comptés comme dans un salon (`COMMIT_LIMIT = 20` par `COMMIT_PERIOD = 10 min`). Au-delà, la session est coupée (`CloseReason::RateLimited`), et un commit en avance ne retarde jamais le renouvellement de ce membre de plus que `STALL_TIMEOUT`.
- Les limites d'un salon qui ne se recolle pas (1 024 certificats, 256 états depuis la séparation) restent : elles sont écrites dans `docs/securite.md`, et l'écran le dit déjà (`RoomOut::Lost`).

- [ ] **Étape 1 : tests**

```rust
#[test] fn the_switch_limit_survives_a_restart()
#[tokio::test(start_paused = true)] async fn a_kick_on_the_losing_side_holds_after_the_halves_meet() // moderator kicks sam on one side, owner renews on the other: sam stays out, no message lost
#[tokio::test(start_paused = true)] async fn a_contact_sending_early_commits_cannot_put_off_our_renewal()
```

- [ ] **Étape 2 : lancer** `cargo test -q --locked -p akiba-core --test room_runtime two_halves; cargo test -q --locked -p akiba-core --test session early`. Attendu : échecs (le premier test de salon peut passer : il fige alors un comportement non testé).
- [ ] **Étape 3 : implémenter.**
- [ ] **Étape 4 : vérifier** `akiba-core`, clippy, fmt.
- [ ] **Étape 5 : commit** `git commit -m "fix(core): branch switch limit kept, commits of a contact rate-limited"`

---

## Partie B - Mesh

### Task 5: Module `mesh`

**Fichiers :**
- Créer : `crates/akiba-core/src/mesh.rs`
- Modifier : `crates/akiba-core/src/lib.rs`
- Test : `crates/akiba-core/src/mesh.rs` (tests unitaires et proptest)

**Interfaces :**
- Produit :

```rust
pub const NEIGHBOURS: usize = 6;
pub const MAX_LINKS: usize = 12;
pub const ROTATE_PERIOD: Duration = Duration::from_secs(15 * 60);
pub const SEEN_CAPACITY: usize = 65_536;
pub const SEEN_TTL: Duration = Duration::from_secs(60 * 60);
pub const AUTHOR_LIMIT: usize = 30; // per RATE_PERIOD (10 s)

/// Links aimed at in a room of `members`, this one included.
pub fn target(members: usize) -> usize; // min(NEIGHBOURS, members - 1)
/// Whether one more link is accepted, with `linked` member links already.
pub fn accepts(linked: usize) -> bool; // linked < MAX_LINKS

pub struct LinkInfo { pub peer: [u8; 32], pub called: bool, pub since: Duration }
pub struct MeshPlan { pub call: Vec<[u8; 32]>, pub close: Option<[u8; 32]> }

pub struct Neighbours { /* seed, seeded_at */ }
impl Neighbours {
    pub fn new(seed: [u8; 32], now: Duration) -> Neighbours;
    /// `members`: the others, by identity bytes. `ringing`: calls running.
    /// `reseed`: a fresh seed, taken when ROTATE_PERIOD has passed.
    pub fn plan(&mut self, members: &[[u8; 32]], linked: &[LinkInfo], ringing: &[[u8; 32]],
                now: Duration, reseed: impl FnOnce() -> [u8; 32]) -> MeshPlan;
}

pub struct Seen { /* bounded, by insertion time */ }
impl Seen {
    pub fn new() -> Seen;
    pub fn contains(&self, key: &MessageKey, now: Duration) -> bool;
    pub fn insert(&mut self, key: MessageKey, now: Duration);
}

pub struct AuthorRates { /* per author */ }
impl AuthorRates {
    pub fn new() -> AuthorRates;
    /// False past AUTHOR_LIMIT in the period: store, do not relay.
    pub fn hit(&mut self, author: &PublicIdentity, now: Duration) -> bool;
}
```

- Règles de `plan` : rang d'un membre = `SHA-256(graine ‖ identité)`, du plus petit au plus grand ; appeler, dans l'ordre, des membres ni liés ni en train de sonner, jusqu'à `target - liés - sonnant` ; une fois par `ROTATE_PERIOD`, si `liés >= target` et `target < membres - 1`, fermer la liaison appelée par ce membre la plus ancienne, et appeler le premier membre non lié. Les pauses entre deux appels au même membre restent celles du runtime (`RoomCall::turn`).
- `AuthorRates` et `Seen` oublient ce qui a plus de leur période : mémoire bornée par `SEEN_CAPACITY` et par les membres (100 au plus, 256 anciens).

- [ ] **Étape 1 : tests**

```rust
#[test] fn up_to_seven_members_everyone_is_called() // target(7) == 6, plan calls the 6
#[test] fn eight_members_call_six()
#[test] fn calls_never_exceed_the_target_with_calls_ringing()
#[test] fn one_link_is_rotated_per_period_and_never_an_incoming_one()
#[test] fn the_order_changes_with_the_seed_and_not_otherwise()
#[test] fn a_key_is_seen_for_an_hour_then_forgotten()
#[test] fn seen_never_holds_more_than_its_capacity()
#[test] fn an_author_past_its_limit_is_not_relayed_for_the_rest_of_the_period()
proptest! { fn plan_never_calls_a_linked_or_ringing_member_or_itself(..) }
```

- [ ] **Étape 2 : lancer** `cargo test -q --locked -p akiba-core mesh`. Attendu : échec de compilation.
- [ ] **Étape 3 : implémenter.**
- [ ] **Étape 4 : vérifier** `akiba-core`, clippy, fmt.
- [ ] **Étape 5 : commit** `git commit -m "feat(core): mesh neighbours, seen keys and author limits"`

### Task 6: Relais des messages dans `RoomHub`

**Revue sécurité.**

**Fichiers :**
- Modifier : `crates/akiba-proto/src/room_link.rs`, `crates/akiba-core/src/room_session.rs`, `fuzz/fuzz_targets/room_frame.rs`
- Test : `crates/akiba-proto/tests/room_link.rs`, `crates/akiba-core/tests/room_session.rs`

**Interfaces :**
- Consomme : `mesh::{Seen, AuthorRates}` (tâche 5).
- Produit :
  - `RoomBody::Live { key: MessageKey, bytes: Vec<u8> }` remplace `Live(Vec<u8>)` ; `RoomBody::Busy`, ajouté en fin d'énumération (version 3, tâche 3).
  - Dans `RoomHub` : un `Live` dont la clé est dans `Seen` est ignoré sans ouverture. Sinon il est ouvert ; si la clé ne correspond pas au message ouvert (auteur MLS, `message.key()`), la liaison est coupée (`CloseReason::Protocol`). Un message neuf et vérifié est noté dans `Seen`, puis mis dans la file de relais (`Link::relay: VecDeque<(MessageKey, Vec<u8>)>`, 1 000 au plus) de chaque autre liaison `Access::Member`, sauf si `AuthorRates::hit` refuse.
  - Un message ouvert plus tard (`early_messages`) est relayé à ce moment-là.
  - Limites par liaison : `ROOM_MESSAGE_LIMIT = 300` et `ROOM_FRAME_LIMIT = 600` par `RATE_PERIOD` remplacent `RATE_LIMIT` et `FRAME_LIMIT` pour les liaisons de salon ; `RELAY_LIMIT = 300` relais envoyés par `RATE_PERIOD`, en plus de `SEND_LIMIT` pour les siens.
  - `RoomHub::busy(who)` rend `RoomOut::Send { body: Busy }` puis `Hangup`. Recevoir `Busy` rend `RoomOut::Busy { who }` (nouveau), pour que le runtime appelle quelqu'un d'autre.
  - `Stored` reste un accusé de voisin à voisin : un membre ne le relaie pas.

- [ ] **Étape 1 : tests**

```rust
#[test] fn a_new_message_goes_on_to_the_other_neighbours_only() // A -> B -> C, D; never back to A
#[test] fn a_seen_key_is_not_opened_again() // group.open not called: epoch secrets unchanged
#[test] fn a_false_live_sent_first_does_not_block_the_real_one() // garbage with key K, then real K: delivered once
#[test] fn a_key_that_does_not_match_the_message_cuts_the_link()
#[test] fn a_message_of_a_banned_or_former_member_is_never_relayed()
#[test] fn nothing_is_relayed_to_a_former_member_link()
#[test] fn an_author_past_its_limit_is_stored_but_not_relayed()
#[test] fn a_link_past_300_messages_in_10s_is_cut()
#[test] fn a_message_opened_late_is_relayed_when_opened() // early epoch
#[test] fn relay_queues_hold_no_more_than_1000() // and never touch the store for ephemeral ones
proptest! { fn room_frames_never_panic(..) } // with Live { key, bytes } and Busy
```

- [ ] **Étape 2 : lancer** `cargo test -q --locked -p akiba-proto --test room_link; cargo test -q --locked -p akiba-core --test room_session relay`. Attendu : échecs.
- [ ] **Étape 3 : implémenter.** Lancer `room_frame` 5 min.
- [ ] **Étape 4 : vérifier** `akiba-proto`, `akiba-core`, clippy, fmt.
- [ ] **Étape 5 : commit** `git commit -m "feat(core): relay room messages to the other neighbours"`
- [ ] **Étape 6 : `/security-review`.**

### Task 7: Six voisins dans le runtime

**Revue sécurité.**

**Fichiers :**
- Modifier : `crates/akiba-core/src/runtime/{rooms,mod}.rs`
- Créer : `crates/akiba-core/tests/room_mesh.rs`
- Test : `crates/akiba-core/tests/{room_mesh,room_runtime}.rs`

**Interfaces :**
- Consomme : `mesh::{Neighbours, target, accepts, MeshPlan, LinkInfo}` (tâche 5), `RoomHub::busy`, `RoomOut::Busy` (tâche 6).
- Produit :
  - `RoomRun::mesh: Neighbours`, graine tirée par `getrandom`. `due_room_calls` ne rend que les appels de `MeshPlan::call` dont le tour est venu (`RoomCall::turn`) ; `MeshPlan::close` ferme la liaison (`RoomBody::Close`).
  - `RoomRun::links` garde qui a appelé (`called: bool`) en plus de la connexion et de l'heure.
  - Une liaison prouvée alors que ce membre en a déjà `MAX_LINKS` avec des membres : `RoomHub::busy`. `RoomOut::Busy { who }` compte comme un appel manqué pour `who` (pause de `ROOM_SOON`) et laisse appeler le suivant.
  - Les anciens membres ne sont jamais appelés et ne comptent pas dans `MAX_LINKS`.
- Helpers du test : `room_of(names: &[&str]) -> (MemNetwork, Vec<Node>, RoomId)` (comme `den`, de 8 à 12 membres), `links_of(node, room) -> usize`, `talk_and_wait(from, text, within)`.

- [ ] **Étape 1 : tests**

```rust
#[tokio::test(start_paused = true)] async fn twelve_members_each_keep_six_to_twelve_links() // after 2 min, every node 6..=12
#[tokio::test(start_paused = true)] async fn a_message_reaches_all_twelve_through_relays() // within 30 s of paused time, once each
#[tokio::test(start_paused = true)] async fn seven_members_are_all_linked_and_the_eighth_loses_nothing()
#[tokio::test(start_paused = true)] async fn a_full_member_answers_busy_and_the_caller_finds_another()
#[tokio::test(start_paused = true)] async fn back_after_a_day_with_old_neighbours_away_finds_new_ones()
#[tokio::test(start_paused = true)] async fn a_former_member_is_never_called_nor_relayed_to()
#[tokio::test(start_paused = true)] async fn an_outsider_never_sees_the_room() // existing test, rerun with 12 members
```

- [ ] **Étape 2 : lancer** `cargo test -q --locked -p akiba-core --test room_mesh`. Attendu : échecs.
- [ ] **Étape 3 : implémenter.**
- [ ] **Étape 4 : vérifier** `akiba-core` (dont `room_runtime`, qui doit passer sans changement de ses salons de 3), clippy, fmt.
- [ ] **Étape 5 : commit** `git commit -m "feat(core): six neighbours per room, busy above twelve"`
- [ ] **Étape 6 : `/security-review`.**

### Task 8: Rattrapage et changements de proche en proche

**Fichiers :**
- Modifier : `crates/akiba-core/src/{catch_up,room_session}.rs` si les tests le demandent
- Test : `crates/akiba-core/tests/room_mesh.rs`

Le rattrapage, les têtes de chaîne et les commits passent déjà de liaison en liaison. Cette tâche le vérifie à 12, sans tout le monde lié, et corrige ce qui manque.

**Interfaces :**
- Consomme : les helpers de `room_mesh.rs` (tâche 7) ; `MemNetwork::set_apart` et `set_down`.
- Produit : aucune nouvelle interface attendue. Si un correctif en ajoute une, la noter dans les écarts de la tâche.

- [ ] **Étape 1 : tests**

```rust
#[tokio::test(start_paused = true)] async fn an_absent_member_catches_up_from_neighbours_never_linked_to_the_author() // ephemeral < 12 h and permanent
#[tokio::test(start_paused = true)] async fn history_for_a_newcomer_comes_through_the_mesh_and_only_if_allowed()
#[tokio::test(start_paused = true)] async fn a_kick_reaches_every_member_and_the_kicked_one_only_learns_it()
#[tokio::test(start_paused = true)] async fn two_full_groups_of_six_become_one_room_after_a_few_rotations() // set_apart, then back: messages cross within 4 ROTATE_PERIOD
#[tokio::test(start_paused = true)] async fn a_flooding_member_does_not_delay_the_others() // one member past AUTHOR_LIMIT: others' messages within 30 s
```

- [ ] **Étape 2 : lancer** `cargo test -q --locked -p akiba-core --test room_mesh`. Attendu : passer ou échouer ; chaque échec est corrigé et noté dans les écarts.
- [ ] **Étape 3 : implémenter** les corrections.
- [ ] **Étape 4 : vérifier** `akiba-core`, clippy, fmt.
- [ ] **Étape 5 : commit** `git commit -m "test(core): catch-up, history and commits across the mesh"`

### Task 9: Banc simulé, mesure sur le vrai réseau Tor

**Fichiers :**
- Créer : `crates/akiba-core/tests/mesh_bench.rs`
- Modifier : `crates/akiba-core/tests/room_runtime.rs` (mesure), `.github/workflows/tor.yml` si une étape change, `docs/spikes/tor.md`
- Test : `crates/akiba-core/tests/mesh_bench.rs`

**Interfaces :**
- Consomme : `mesh::*` (tâche 5), avec les mêmes règles que `RoomHub` pour le relais (relayer un neuf aux autres voisins, `Seen`, `AuthorRates`, `accepts`).
- Produit, dans le fichier de test :
  - `Bench { nodes, rooms: Vec<Vec<usize>>, hop: HopModel, online: f64, seed: [u8; 32] }`, simulation à événements discrets, horloge simulée ; nombres tirés de `SHA-256(seed ‖ compteur)`.
  - `HopModel { low: Duration, high: Duration }`, délai par saut tiré uniformément ; valeurs par défaut prises de la mesure ci-dessous.
  - `Report { delivered: f64, p95: Duration, max: Duration, copies_per_node: f64, outsiders_reached: usize }`.
- Mesure : `three_runtimes_in_a_room_over_real_tor` affiche (`--nocapture`) le délai entre l'envoi et la réception de chaque message, et le rapport le note dans `docs/spikes/tor.md`. Faute de mesure, `HopModel { low: 0.3 s, high: 2.5 s }`.

- [ ] **Étape 1 : tests**

```rust
#[test] fn twenty_members_p95_under_5s() // delivered == 1.0 among online, p95 < 5 s, copies_per_node <= 12
#[test] fn two_hundred_nodes_in_overlapping_rooms() // 10 rooms of 20 to 100, p95 < 10 s, outsiders_reached == 0
#[test] fn two_thousand_nodes() // one topic of 2 000 (lobby, for plan 5) and 40 private rooms of 50: p95 < 10 s, outsiders_reached == 0
#[test] fn a_third_offline_still_delivers_to_all_online()
#[test] fn two_halves_meet_after_rotations()
#[test] fn a_flooder_is_held_to_its_limit_two_hops_away()
```

Chaque test écrit son `Report` (`--nocapture`), recopié dans l'ADR 0015 et dans `docs/plan-realisation.md`.

- [ ] **Étape 2 : lancer** `cargo test -q --locked -p akiba-core --test mesh_bench -- --nocapture`. Attendu : échec de compilation, puis des valeurs à comparer aux bornes.
- [ ] **Étape 3 : implémenter.** Si une borne n'est pas tenue, changer d'abord un paramètre du mesh (tâche 5) et le dire dans l'ADR, jamais la borne de la conception (5 s à 20).
- [ ] **Étape 4 : vérifier** `akiba-core`, clippy, fmt ; durée de `mesh_bench` sous 60 s en debug sur la CI, sinon `#[ignore]` pour 2 000 et une étape `--ignored --release` dans `ci.yml`.
- [ ] **Étape 5 : commit** `git commit -m "test(core): simulated mesh bench at 20, 200 and 2000 nodes"`

### Task 10: Documents, CI, revues

**Fichiers :**
- Créer : `docs/decisions/0015-mesh-des-salons-prives.md`
- Modifier : `docs/{securite,plan-realisation}.md`, `docs/superpowers/plans/2026-12-18-akiba-feuille-de-route.md`, ADR 0010 (renvoi vers 0015), `CLAUDE.md` (« État », « Code » : `mesh.rs`)

- [ ] **Étape 1 : ADR 0015** : décisions 2 à 7 et 10, mesures du banc et du vrai réseau, limites acceptées (un voisin peut retenir un message sans être vu, jusqu'au prochain résumé ou au prochain quart d'heure ; un membre voit qui relaie quoi parmi ses voisins).
- [ ] **Étape 2 : sécurité** : section « Vie d'un salon privé » mise à jour (relais, limites, ce qu'un voisin apprend).
- [ ] **Étape 3 : plan de réalisation et feuille de route** : phase 4 cochée ligne par ligne, avec le test de chacune ; lignes « Plan 4 » des contraintes reportées des plans 2 et 3 marquées faites ; ce qui reste, dans « Contraintes reportées du plan 4 ».
- [ ] **Étape 4 : vérifier** le workspace entier, clippy, fmt, `cargo deny check`, `cargo audit`, chaque cible de fuzzing 5 min.
- [ ] **Étape 5 : commit** `git commit -m "docs: close phase 4"`
- [ ] **Étape 6 : `/code-review high`, `/security-review`**, corrections, puis CI (accord du porteur pour pousser) et `tor.yml`.
- [ ] **Étape 7 : revue finale** de toute la branche, sur le modèle le plus capable ; corrections, remarques mineures reportées au plan 5.

## Tableau des contraintes reportées

| Contrainte | Origine | Tâche | Test |
|---|---|---|---|
| Relais des messages en direct, gossip à 6 voisins | Plan 3, « Plan 4 » | 6, 7 | `a_message_reaches_all_twelve_through_relays` |
| Rattrapage à plus de deux | Plan 3, « Plan 4 » | 8 | `an_absent_member_catches_up_from_neighbours_never_linked_to_the_author` |
| Banc simulé 20, 200, 2 000, salon privé invisible | Plan 3, « Plan 4 » ; conception 7 | 9 | `two_thousand_nodes` |
| Limite de changement de branche en mémoire | Plan 3, « Plan 4 » | 4 | `the_switch_limit_survives_a_restart` |
| Salon scindé au-delà de 1 024 certificats ou 256 états | Plan 3, « Plan 4 » | 4 | Limite gardée, écrite dans `securite.md` |
| Horloge en avance à l'arrivée | Plan 3, revue finale | 2 | `an_inviter_with_a_clock_ahead_does_not_hide_what_follows_the_arrival`, `a_newcomer_with_a_clock_ahead_still_gets_what_follows_its_entry` |
| Ajout perdu au redémarrage | Plan 3, revue finale | 2 | `an_add_lost_while_closed_is_made_again` |
| `/kick` du côté perdant | Plan 3, revue finale | 4 | `a_kick_on_the_losing_side_holds_after_the_halves_meet` |
| `RoomGroup::stage` laisse un commit en attente | Plan 3, revue finale | 1 | `a_failed_stage_leaves_no_pending_commit` |
| KeyPackage lié à un salon | Plan 3, « Plan 4 » | 3 | `a_key_package_bound_to_another_room_is_refused_by_every_member` |
| Identifiant du salon dans l'offre et l'accord ; reprise qui prolonge l'ancienne | Plan 3, « Plan 4 » | 3 | `an_agreement_naming_another_room_is_refused`, `a_resumed_room_must_continue_the_former_one` |
| Nombre de membres d'une invitation | Plan 3, « Plan 4 » | 3 | `an_invitation_with_a_wrong_member_count_is_refused_at_the_welcome` |
| `RoomOut::Deliver` pendant un départ ; deux corrections de la tâche 13 | Plan 3, « Plan 4 » | 1 | `a_message_sent_while_leaving_is_still_delivered` et les deux suivants |
| `item_size` non effacé | Plan 3, « Plan 4 » | 1 | Revue (aucun secret) |
| `Debug` des types de salon | Plan 3, « Plan 4 » | 1 | `room_types_never_print_names_or_addresses` |
| Commits en avance d'un contact | Plan 2, « Plan 4 » | 4 | `a_contact_sending_early_commits_cannot_put_off_our_renewal` |
