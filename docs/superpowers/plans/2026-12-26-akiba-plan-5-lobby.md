# Akiba plan 5 - Lobby : liste des salons, salons publics, demandes d'entrée et de contact

> **Pour les agents :** sous-skill requise : superpowers:subagent-driven-development (exécution multi-agent en pleine autonomie, décidée par le porteur le 25/12/2026), tâche par tâche. Les étapes se cochent (`- [ ]`). Chaque tâche marquée **Revue sécurité** se termine par `/security-review` avant de passer à la suivante. Une session = 2 ou 3 tâches (`CLAUDE.md`, « Sessions »). Chaque partie se termine par `/code-review high`, `/security-review`, CI verte et sa propre PR. Pousser et fusionner demandent toujours un oui du porteur.

**Objectif :** remplacer le lobby de discussion par une liste des salons portée par chaque Akiba lancé. On y trouve les salons publics, où l'on entre librement, et les salons privés visibles, où l'on entre sur demande acceptée. Chaque salon répertorié n'est ouvert que si son owner ou un modérateur est en ligne. On devient contact depuis un salon, ou « autorisé » pour la session.

**Architecture :** trois parties, chacune livrée par sa propre PR.
- **A** applique l'ADR 0016 au code déjà écrit : durée signée dans chaque message, protocole version 4, saisie grisée hors ligne, présence signée du owner et des modérateurs, `/mute`, et les restes de la revue finale du plan 4.
- **B** ajoute le service public de la session, la preuve de travail, la liste (entrées et présences signées, relayées par un sujet de gossip que tout nœud porte), les salons publics (messages signés sans MLS, état en suite d'opérations signées, mesh du plan 4 avec les règles publiques), les salons privés visibles avec `/knock`, et l'écran du lobby.
- **C** ajoute les demandes de contact chiffrées et les contacts autorisés pour la session.

Le module `mesh` du plan 4 reste sans entrée-sortie et sert aux trois sortes de salon ; le banc simulé le reprend à 2 000 nœuds.

**Stack :** Rust 1.100.1, édition 2024, dépendances du plan 4. Une seule nouvelle dépendance prévue : `equix` (preuve de travail Equi-X, du projet arti), tâche 8, avec ADR, `cargo deny` et `cargo audit`.

**Conception :** [2026-12-18-akiba-conception.md](../specs/2026-12-18-akiba-conception.md), sections 5.1 à 5.7, 5.10, 5.11, 6.2 à 6.4 et 7, telles que corrigées par l'[ADR 0017](../../decisions/0017-lobby-liste-des-salons.md). ADR 0003, 0005, 0010, 0011, 0014, 0015, 0016, 0017. [Sécurité](../../securite.md). [Feuille de route](2026-12-18-akiba-feuille-de-route.md), « Contraintes reportées » des plans 2 (« Plan 5 ») et 4 (« Plan 5 »). En cas d'écart, l'ADR 0017 l'emporte sur la conception, qui l'emporte sur le reste.

## Contraintes globales

- Code, identifiants, commentaires, commits et interface en anglais. Documents en français, sans tiret demi-cadratin ni cadratin.
- Trois sortes de salon (ADR 0017, section 2) : public (listé, tout le monde entre), privé visible (listé, entrée sur demande acceptée ou invitation), privé invisible (jamais listé). « Un nœud non membre ne reçoit jamais un message, une annonce ni un identifiant lisible d'un salon privé invisible. » Un salon privé visible ne montre que : existence, nom, sujet, pseudo et empreinte du owner, présence du owner et des modérateurs avec l'adresse publique de leur session.
- Disponibilité (ADR 0017, section 4) : présence signée du owner et des modérateurs toutes les **60 s** ; salon « offline » et fermé après **3 min** sans présence. Salons publics et privés visibles toujours ; privé invisible seulement avec « Moderator required ».
- Durées (ADR 0016, section 3) : éphémère 1 h, 4 h, 8 h, 12 h ou 24 h, ou permanent ; défaut éphémère 12 h ; durée signée par l'auteur ; ramenée à la durée maximale du salon (24 h par défaut) par chaque nœud ; expiration = date d'envoi + durée, tolérance `MAX_FUTURE_SKEW` (5 min) ; rattrapage sur 24 h.
- Salons publics : **300 caractères** (points de code) par message, images permises (envoyées au plan 6) ; 4 096 octets reste la borne stricte du format. Salons privés et conversations : 4 096 octets.
- Preuve de travail (décision du porteur) : environ **0,2 s** par message public, **3 s** par demande d'entrée, demande de contact venue d'un salon public ou entrée de la liste, **1 min** par profil, sur une machine modeste.
- Mode lent (décision du porteur) : **5 messages par 10 s** par auteur et par salon public ; texte identique au précédent du même auteur refusé pendant **1 min** ; avertissement « Slow down: you'll be muted for 12 h if this continues » ; silence de **12 h** à la récidive ; ban jamais automatique, seulement suggéré (« Suggest ban »).
- `/ignore` : masque partout ; dans un salon public, ne relaie plus. Dans un salon privé, les messages restent relayés et les messages MLS ne sont jamais retenus.
- Pas de clé du owner du lobby, pas de nœud d'amorçage dédié, aucune adresse intégrée. Adresse publique renouvelée à chaque session.
- Suite MLS 0x004D ; toute clé HPKE reçue fait 1 216 octets ; toute confidentialité en hybride X25519 + ML-KEM-768. Aucune primitive maison : Equi-X est une bibliothèque validée par ADR (tâche 8), son seuil d'effort suit la construction du Tor Project.
- Éphémère jamais écrit sur disque, ni contact autorisé pour la session, ni son groupe MLS ; le reste chiffré avec la clé du profil. `zeroize` sur les secrets. Aucun message, phrase, adresse complète, nom de salon ni identité dans les journaux.
- Seule `akiba-tor` ouvre une connexion. 150 clés autorisées au plus par service, sonde comprise.
- Tout ce qui est reçu : taille bornée, analyse stricte, cible de fuzzing, test proptest « ne panique jamais ». Signature, preuve de travail, limite de débit, bannis et silences vérifiés avant tout relais.
- Clippy : ni `unwrap`, ni `expect`, ni `panic` hors tests dans `akiba-mls` et `akiba-core`.
- Pas de nouvelle dépendance sans `cargo deny check`, `cargo audit` et une ligne dans `docs/dependances.md`.
- Disque C: juste : `target` en debug léger (`~/.cargo/config.toml`), `cargo clean -p` du crate fini quand la place manque, `target` nettoyé en fin de chaque partie.
- Pseudos inventés dans les tests : kenji (owner), lina et noor (modérateurs ou membres), sam, yuki, orin (visiteurs, demandeurs), mika et tao (spammeurs).

## Décisions de ce plan

Les décisions 1 à 6 sont celles du porteur (26/12/2026), reprises dans l'ADR 0017. Les suivantes sont les miennes : paramètres laissés au constructeur (conception, section 8).

1. **Le lobby est l'écran de la liste des salons** : pas de discussion, pas de clé, pas de modérateurs. Chaque Akiba lancé porte la liste ; seuls le owner et les modérateurs publient l'entrée de leur salon.
2. **Trois sortes de salon** : public, privé visible, privé invisible (ADR 0017, section 2). Commandes `/create #nom`, `/create -listed #nom`, `/create -private #nom` ; réglage « Listed » pour un salon privé.
3. **Entrer dans un salon privé visible** : `/knock #nom [empreinte]` ou « Ask to join » ; le owner ou un modérateur répond par le menu de la demande, `/admit pseudo` ou `/deny pseudo`.
4. **Premier accès à la liste** : par un contact déjà ajouté, sinon par une adresse collée (« Copy lobby address », « Paste address »).
5. **Mode lent** : 5 messages par 10 s. **Présence** : 60 s, « offline » après 3 min.
6. **Un plan en trois parties**, une PR par partie ; preuve de travail 0,2 s, 3 s et 1 min.
7. **Durée dans le message signé** : `MessageMode::Ephemeral(Lifetime)` ou `Permanent`, `Lifetime` parmi `H1, H4, H8, H12, H24`. **Protocole version 4** : `SESSION_VERSIONS = 4..=4`, `SUPPORTED_VERSIONS = 1..=4`. Un message v1 à v3 relu dans l'historique garde 12 h. Pas de période de transition : entre proches, tout le monde passe à la nouvelle version en même temps.
8. **Renouvellement des clés MLS inchangé** (ADR 0014, point 4) : l'époque change au moins toutes les 6 h quand un membre est en ligne. Les clés d'un message de 1 h peuvent donc rester en mémoire jusqu'à 6 h après lui, chez les membres en ligne. Limite écrite dans `securite.md` (tâche 7). (Corrigé à la tâche 7 : jusqu'à 12 h environ, et seulement quand au moins deux membres sont en ligne et liés, voir `securite.md`.)
9. **Plus de file d'attente des messages** vers un contact hors ligne (ADR 0016, section 1). Les suppressions pour tous et les invitations de salon restent en file : ce sont des actes, pas des messages, et sans elles un contact garderait un message supprimé.
10. **`/mute` dans tous les salons** : `RoomOp::Mute { who, until }`, 12 h, owner et modérateurs, jamais contre le owner. Dans un salon privé, les messages d'un membre réduit au silence ne sont ni affichés ni relayés ; ses messages MLS le sont toujours.
11. **Places d'appel d'une phrase** (reporté du plan 2) : un appelant qui n'envoie pas sa première trame dans les 15 s est coupé. Au troisième appelant coupé, la phrase est annulée et son auteur averti : « Someone else is using this passphrase. It was cancelled. » Quelqu'un qui a la phrase pouvait déjà la consommer : l'annuler ne lui donne rien de plus.
12. **Preuve de travail Equi-X** (`equix`, du projet arti) : vérification en quelques microsecondes, ce qui compte pour des relais qui vérifient chaque message. Défi = SHA-256 (domaine, contenu signé) ; effort par sorte, calibré à la tâche 8 sur la machine du porteur pour tenir 0,2 s, 3 s et 1 min en moyenne. Si `cargo deny` ou `cargo audit` refusent `equix`, repli sur Argon2id (déjà là) à petite mémoire, noté dans l'ADR 0019.
13. **Preuve de travail du profil** : calculée sur la clé publique d'identité, à la création, rangée dans le profil. Un profil existant la calcule une fois, en tâche de fond, à sa prochaine ouverture ; tant qu'elle manque, il ne peut ni écrire dans un salon public, ni frapper, ni demander un contact. Chaque nœud la vérifie une fois par identité (cache en mémoire).
14. **Liste** : deux objets signés.
    - `Listing` (signé par le owner, preuve de travail de 3 s) : identifiant, sorte, nom, sujet, owner, pseudo du owner, modérateurs, date de signature. Re-signé par le owner à chaque session et à chaque changement (sujet, modérateurs). Gardé 30 jours après sa date de signature. 3 entrées au plus par owner, 2 000 au plus par nœud.
    - `Beacon` (signé par le owner ou un modérateur nommé dans le `Listing`, sans preuve de travail) : identifiant, auteur, date, adresse publique de la session, clé de contact de la session, nombre de présents (public seulement). Toutes les 60 s ; un par auteur et par salon accepté toutes les 30 s ; relayé seulement s'il est plus récent.
    - Un nœud garde tout en mémoire : la liste se réapprend des voisins à chaque lancement.
15. **Sujet de gossip de la liste** : chaque nœud se lie à 6 pairs de la liste (12 au plus), avec la rotation du plan 4. Ces liaisons sont **anonymes** : aucune identité n'y est présentée, seule l'adresse publique de la session se voit. Un nœud apprend des pairs par les `Beacon`, par `PeersWanted`/`Peers` (16 adresses au plus), par un contact ou une adresse collée.
16. **Identifiants publics** : `ListingId` de 32 octets tiré au hasard à la création. Un salon public y prend son `RoomId::public(listing)` (domaine `akiba/public/v1`). Un salon privé visible garde un `ListingId` sans lien avec son groupe MLS, scellé dans son état : rien dans la liste ne permet de reconnaître son trafic. C'est la contrainte « sujet opaque » du plan 4 (décision 9) : le sujet de gossip d'un salon privé ne passe jamais par une liaison publique.
17. **État d'un salon public** : suite d'opérations signées `PublicOp { room, seq, prev, op, author, at }`, chacune vérifiée par `RoomState::apply` sur l'état `prev`. Deux opérations au même `seq` : on garde celle du rang le plus haut (owner, puis modérateur le plus ancien), puis la plus petite empreinte, comme l'ADR 0014 ; l'autre auteur la propose à nouveau si elle vaut encore. Un salon public n'a pas de liste de membres : `RoomState.members` y reste vide, et les bannis, silences et rôles y vivent comme ailleurs.
18. **Présence des participants d'un salon public** : `Attendance` signée (pseudo, adresse publique, clé de contact, preuve de travail du profil) toutes les 5 min, expirée après 12 min. Elle donne la liste des présents, le nombre affiché dans le lobby, et l'adresse pour une demande de contact.
19. **Mesh des salons publics** : le module `mesh` avec `PublicRules` (5 messages par auteur et par 10 s relayés, 50 éphémères par auteur gardés au plus, 5 000 par salon), voisins choisis parmi les présents ; tout participant relaie. Liaison publique : 100 messages et 300 trames par 10 s, au-delà coupée.
20. **Silence automatique** : un auteur qui dépasse 5 par 10 s est averti par sa propre app (qui connaît la règle et retient le message suivant au lieu de l'envoyer) ; chez un nœud, un deuxième dépassement dans l'heure qui suit le premier met l'auteur en silence 12 h, en mémoire. Un auteur en silence chez soi qui continue fait apparaître « Suggest ban » chez le owner et les modérateurs.
21. **Demande d'entrée** (`Knock`) : scellée en HPKE X-Wing vers la clé de contact du `Beacon` choisi, preuve de travail de 3 s, avec le KeyPackage lié au salon (plan 4), une adresse de réponse (adresse publique de la session) et une clé de réponse X-Wing à usage unique. Accepter fait un `Add` comme une invitation ; le Welcome et les informations d'entrée repartent vers l'adresse de réponse, scellés vers la clé de réponse. 1 h au plus ; 3 demandes en attente par salon et par demandeur ; 50 demandes en attente au plus par salon chez un owner ou un modérateur.
22. **Demande de contact** : même forme que la demande d'entrée (`ContactRequest`), vers la clé de contact de l'`Attendance` ou du `Beacon`. Entre co-membres d'un salon privé, elle passe par la liaison du salon, sans preuve de travail. « Accept » crée le contact comme une phrase (groupe MLS à 2, services privés autorisés de part et d'autre). « Allow for this session » crée un groupe MLS à 2 en mémoire, joint par les adresses publiques des deux sessions. « Decline » ne répond rien : le demandeur voit seulement l'expiration (1 h).
23. **Clé de contact de la session** : une paire X-Wing tirée à chaque session, en mémoire seulement, publiée dans `Attendance` et `Beacon`. Personne ne peut relier deux sessions par cette clé.

## Points d'attention (Review Focus)

1. **Le seul modérateur en ligne perd sa connexion une minute** : le salon reste ouvert (moins de 3 min), puis revient sans repasser « offline » ; après 3 min, il passe « offline » chez tous, et un message écrit à ce moment est refusé par l'app de l'auteur avec un texte clair, pas perdu en silence. Test en tâche 6.
2. **Deux salons publics du même nom, l'un d'un usurpateur qui a pris le pseudo du owner** : le lobby montre les deux avec l'empreinte du owner, et `/join #nom` demande lequel. Test en tâche 16.
3. **Un message public reçu deux fois avec deux durées** (relais qui change la durée) : la signature casse et le message est refusé ; le vrai, reçu par un autre voisin, passe. Test en tâche 3.
4. **Une personne toute neuve colle une adresse périmée** (session close) : l'app le dit (« No one answered at this address ») et propose d'en coller une autre, sans rester bloquée. Test en tâche 11.
5. **Un demandeur insiste** (`/knock` en boucle, demandes de contact en boucle) : la preuve de travail et les plafonds le freinent, le owner voit une seule demande par personne, et un refus ne lui apprend rien. Tests en tâches 15 et 20.

## Prérequis et actions du porteur

- [ ] Travailler dans `C:/Dev/akiba-plan-5`, branche `plan-5-lobby` pour la partie A, puis une branche par partie (`plan-5b-public`, `plan-5c-contacts`) partant de `main` après la fusion de la précédente.
- [ ] En cas de doute sur un choix des plans précédents : « Écarts à l'exécution » du plan 4, ADR 0014 et 0015.

| Action du porteur | Bloque | Si elle manque |
|---|---|---|
| Accord pour pousser chaque partie | CI des tâches 7, 18 et 22 | Résultats Windows seulement, le noter |
| Mesure de la preuve de travail sur sa machine la plus modeste (commande donnée à la tâche 8) | Fin de la tâche 8 | Calibrage sur le PC de développement, le noter |
| Essai réel : un salon public et un salon privé visible, trois profils sur deux PC | Fin de la tâche 22 | Seulement les tests en mémoire et le banc ; le noter |

## Carte des fichiers

| Fichier | Rôle |
|---|---|
| `crates/akiba-proto/src/message.rs` | `Lifetime`, `MessageMode::Ephemeral(Lifetime)`, `RoomId::public`, longueur en caractères |
| `crates/akiba-proto/src/lib.rs` | Version 4 |
| `crates/akiba-proto/src/room.rs` | `RoomOp::{Mute, MaxLifetime, ModeratorRequired, Listed}`, `RoomSettings` étendu |
| `crates/akiba-proto/src/presence.rs` | Nouveau. `Presence` (owner et modérateurs), `Attendance` (participants) |
| `crates/akiba-proto/src/pow.rs` | Nouveau. `Work`, `Effort`, `solve`, `verify` (Equi-X) |
| `crates/akiba-proto/src/listing.rs` | Nouveau. `ListingId`, `Listing`, `Beacon` |
| `crates/akiba-proto/src/public.rs` | Nouveau. `PublicMessage`, `PublicOp`, `PublicOpening`, `PublicBody` |
| `crates/akiba-proto/src/request.rs` | Nouveau. `Knock`, `ContactRequest`, `SealedRequest`, `RequestAnswer` |
| `crates/akiba-messages/src/{ephemeral,seen,digest}.rs` | Expiration par message, rattrapage 24 h |
| `crates/akiba-core/src/mesh.rs` | `Rules` (privé, public, liste), restes de la revue du plan 4 |
| `crates/akiba-core/src/spam.rs` | Nouveau. Mode lent, texte répété, avertissement, silence automatique, suggestion de ban. Sans entrée-sortie |
| `crates/akiba-core/src/directory.rs` | Nouveau. Liste en mémoire, validité, en ligne ou « offline », pairs. Sans entrée-sortie |
| `crates/akiba-core/src/public_room.rs` | Nouveau. État d'un salon public (suite d'opérations), messages, présents. Sans entrée-sortie |
| `crates/akiba-core/src/requests.rs` | Nouveau. Demandes d'entrée et de contact en attente, réponses |
| `crates/akiba-core/src/runtime/{public,directory,requests}.rs` | Nouveaux. Service public, liaisons de la liste et des salons publics, demandes |
| `crates/akiba-core/src/{outbox,room_session,rooms,catch_up,contacts}.rs`, `runtime/{rooms,phrases,contacts}.rs` | Partie A, contacts autorisés |
| `crates/akiba-core/tests/{public_bench,public_room,directory,requests}.rs` | Nouveaux |
| `crates/akiba-ui-generated/ui/lobby.slint` | Nouveau. Écran du lobby |
| `crates/akiba-ui/src/{lobby,commands,conversations,room_panel}.rs` | Écran du lobby, nouvelles commandes, saisie grisée, menus |
| `fuzz/fuzz_targets/{public_body,listing,request}.rs` | Nouvelles cibles |
| `docs/decisions/0019-preuve-de-travail.md`, `0020-salons-publics-et-liste.md` | ADR des tâches 8 et 18 |

Nouveaux enregistrements scellés : preuve de travail du profil (tâche 8), salons publics suivis et leur suite d'opérations (tâche 12), messages permanents des salons publics dans `PermanentLog` comme les autres (tâche 13). Rien de la liste, des présences ni des demandes n'est écrit sur disque.

---

## Partie A - Règles de l'ADR 0016 dans le code déjà écrit (PR A)

### Task 1: Restes de la revue finale du plan 4

**Fichiers :**
- Modifier : `crates/akiba-core/src/{mesh,room_session}.rs`, `crates/akiba-mls/src/room.rs`
- Test : `crates/akiba-core/tests/{room_mesh,mesh_bench}.rs`, les mêmes fichiers

**Interfaces :**
- Produit :
  - `mesh::Seen` garde `[u8; 32]` (SHA-256 de la `MessageKey`) au lieu de la clé ; mêmes méthodes.
  - Messages en avance d'époque : dédoublonnés par `MessageKey`, 16 au plus par liaison source, 64 en tout (`MAX_EARLY_MESSAGES`).
  - `RELAY_LIMIT = 250` (envoi), `ROOM_MESSAGE_LIMIT = 300` (réception) inchangé : 50 de marge si Tor regroupe deux fenêtres.
  - Groupe d'un salon : tolérance hors ordre d'OpenMLS réglée pour garder les clés sautées (`out_of_order_tolerance`, `maximum_forward_distance`), pour qu'un message scellé de nouveau loin en avant ne fasse pas perdre les suivants de son auteur.
  - Banc : règle d'admission de la revue du plan 4 (une liaison appelée passe avant les entrantes, la plus ancienne entrante part à sa place).

- [ ] **Étape 1 : tests**

```rust
#[test] fn seen_holds_65536_keys_in_under_4_mib() // 32 bytes per entry plus overhead
#[test] fn a_liar_cannot_fill_the_early_messages_from_one_link() // 64 early from one link: 16 kept, early from another link still held
#[test] fn an_early_message_seen_twice_is_held_once()
#[test] fn relay_sending_stays_below_the_receiving_limit() // RELAY_LIMIT < ROOM_MESSAGE_LIMIT, two windows merged by Tor do not cut the link
#[test] fn a_resealed_message_far_ahead_does_not_lose_the_next_ones() // next 10 messages of the author opened live
#[test] fn bench_a_called_link_is_admitted_before_incoming() // in mesh_bench, same P95 bounds as plan 4
```

- [ ] **Étape 2 : lancer** `cargo test -q --locked -p akiba-core mesh; cargo test -q --locked -p akiba-core --test room_mesh`. Attendu : échecs.
- [ ] **Étape 3 : implémenter.**
- [ ] **Étape 4 : vérifier** `akiba-core` et `akiba-mls`, clippy, fmt ; `mesh_bench` garde ses bornes (P95 < 5 s à 20, < 10 s à 200 et 2 000).
- [ ] **Étape 5 : commit** `git commit -m "fix(core): leftovers of the plan 4 final review"`

### Task 2: Places d'appel d'une phrase

**Revue sécurité.**

**Fichiers :**
- Modifier : `crates/akiba-core/src/runtime/{mod,phrases}.rs`, `crates/akiba-core/src/events.rs`
- Test : `crates/akiba-core/tests/phrase_runtime.rs` (ou le fichier de test des phrases existant)

**Interfaces :**
- Produit : `FIRST_FRAME_DEADLINE = 15 s` ; `MAX_CUT_CALLERS = 3` ; `Event::PhraseCancelled { invite, reason: CancelReason::Contested }`, texte « Someone else is using this passphrase. It was cancelled. »

- [ ] **Étape 1 : tests**

```rust
#[tokio::test(start_paused = true)] async fn a_silent_caller_is_cut_after_15_s()
#[tokio::test(start_paused = true)] async fn four_silent_callers_do_not_keep_the_invitee_out() // the real invitee gets in once the silent ones are cut
#[tokio::test(start_paused = true)] async fn the_third_cut_caller_cancels_the_phrase() // event Contested, the phrase is refused afterwards
```

- [ ] **Étape 2 : lancer** le test des phrases de `akiba-core`. Attendu : échecs.
- [ ] **Étape 3 : implémenter.** Le compte des appelants coupés vit avec la phrase, en mémoire.
- [ ] **Étape 4 : vérifier** `akiba-core`, clippy, fmt.
- [ ] **Étape 5 : commit** `git commit -m "fix(core): a phrase holder cannot keep the call places"`

### Task 3: Durée signée dans chaque message, protocole version 4

**Revue sécurité.**

**Fichiers :**
- Modifier : `crates/akiba-proto/src/{lib,message}.rs`, `crates/akiba-messages/src/{ephemeral,seen,digest,permanent}.rs`, `crates/akiba-core/src/{outbox,room_session,catch_up}.rs`
- Test : `crates/akiba-proto/src/message.rs`, `crates/akiba-messages/tests/*.rs`, `crates/akiba-core/tests/{room_session,catch_up}.rs`

**Interfaces :**
- Produit :
  - `pub enum Lifetime { H1, H4, H8, H12, H24 }` avec `Lifetime::DEFAULT = H12`, `fn duration(self) -> Duration`, `fn parse(&str) -> Option<Lifetime>` (`"1h"` à `"24h"`).
  - `pub enum MessageMode { Ephemeral(Lifetime), Permanent }`, dans les octets signés. `SignedMessage::expires_at(&self) -> Option<Timestamp>`.
  - Lecture d'un message v1 à v3 : `Ephemeral` vaut `Ephemeral(H12)`.
  - `PROTOCOL_VERSION = 4`, `SUPPORTED_VERSIONS = 1..=4`, `SESSION_VERSIONS = 4..=4`.
  - `EPHEMERAL_TTL` disparaît : `EphemeralStore` expire chaque message à `expires_at`, plafonné par `MAX_LIFETIME = 24 h` ; `SEEN_RETENTION = 24 h + 5 min` ; rattrapage des éphémères sur 24 h.
  - `fn clamp(mode: MessageMode, max: Lifetime) -> MessageMode`, appliquée par chaque nœud à la réception (sans toucher les octets signés : seule l'expiration locale change).

- [ ] **Étape 1 : tests**

```rust
#[test] fn the_lifetime_is_signed() // changing H1 to H24 breaks the signature
#[test] fn a_v3_message_reads_as_twelve_hours()
#[test] fn each_message_expires_at_its_own_time() // simulated clock: H1 gone at 1 h, H24 still there
#[test] fn a_lifetime_above_the_room_limit_is_brought_down() // max H4, message H24: expires at 4 h
#[test] fn seen_keeps_a_24h_message_until_it_expires_plus_skew()
#[test] fn catch_up_serves_ephemerals_up_to_24h()
#[test] fn a_relayed_message_with_another_lifetime_is_refused_and_the_real_one_passes() // Review Focus 3
#[test] fn a_session_below_version_4_is_refused()
```

- [ ] **Étape 2 : lancer** `cargo test -q --locked -p akiba-proto message; cargo test -q --locked -p akiba-messages; cargo test -q --locked -p akiba-core --test catch_up`. Attendu : échecs.
- [ ] **Étape 3 : implémenter.** Vecteurs de test fixes des octets signés mis à jour ; cibles de fuzzing existantes relancées 5 min chacune.
- [ ] **Étape 4 : vérifier** les trois crates, clippy, fmt.
- [ ] **Étape 5 : commit** `git commit -m "feat(proto): signed lifetime per message, protocol version 4"`

### Task 4: Choix de la durée et durée maximale du salon

**Fichiers :**
- Modifier : `crates/akiba-proto/src/room.rs`, `crates/akiba-core/src/{rooms,events}.rs`, `crates/akiba-ui/src/{commands,conversations,room_panel}.rs`, `crates/akiba-ui-generated/ui/{conversation,room}.slint`
- Test : `crates/akiba-proto/src/room.rs`, `crates/akiba-ui/src/commands.rs`, `crates/akiba-core/tests/room_session.rs`

**Interfaces :**
- Consomme : `Lifetime`, `MessageMode` (tâche 3).
- Produit :
  - `RoomOp::MaxLifetime(Lifetime)` (owner seulement) ; `RoomSettings { max_lifetime: Lifetime /* H24 par défaut */, .. }`.
  - `Command::SetMode { conversation, mode: MessageMode }` ; le mode reste actif dans la conversation jusqu'au changement (en mémoire et scellé avec les réglages de la conversation).
  - `/eph [1h|4h|8h|12h|24h]` (sans durée : 12 h), `/perm`. La zone de saisie écrit le mode en toutes lettres : « Ephemeral 4 h », « Permanent ».

- [ ] **Étape 1 : tests**

```rust
#[test] fn only_the_owner_sets_the_max_lifetime()
#[test] fn eph_with_a_lifetime_parses() // "/eph 4h" -> Ephemeral(H4); "/eph 3h" -> error "Use 1h, 4h, 8h, 12h or 24h"
#[test] fn the_mode_stays_until_changed()
#[test] fn the_composer_spells_the_mode_out() // "Ephemeral 4 h"
#[test] fn ephemeral_only_still_refuses_permanent()
```

- [ ] **Étape 2 : lancer** `cargo test -q --locked -p akiba-proto room; cargo test -q --locked -p akiba-ui`. Attendu : échecs.
- [ ] **Étape 3 : implémenter.** Bouton de la zone de saisie : menu des cinq durées et « Permanent ».
- [ ] **Étape 4 : vérifier** les crates touchés, clippy, fmt.
- [ ] **Étape 5 : commit** `git commit -m "feat(ui): choose the lifetime, max lifetime of a room"`

### Task 5: Écrire seulement à qui est en ligne

**Fichiers :**
- Modifier : `crates/akiba-core/src/{outbox,session,events}.rs`, `crates/akiba-core/src/runtime/contacts.rs`, `crates/akiba-ui/src/conversations.rs`, `crates/akiba-ui-generated/ui/conversation.slint`
- Test : `crates/akiba-core/tests/{outbox,session}.rs`, `crates/akiba-ui/src/conversations.rs`

**Interfaces :**
- Produit : `Command::Send` vers un contact hors ligne rend `UserError::ContactOffline` ; `Outbox` ne garde plus que les suppressions et les invitations (décision 9) ; `ConversationView.can_write: bool`, texte « Offline: messages can't be delivered ».

- [ ] **Étape 1 : tests**

```rust
#[test] fn a_message_to_an_offline_contact_is_refused_not_queued()
#[test] fn a_deletion_for_an_offline_contact_is_still_queued()
#[test] fn the_composer_is_greyed_while_the_contact_is_offline()
#[tokio::test(start_paused = true)] async fn messages_queued_by_an_older_version_are_dropped_on_upgrade() // no stale delivery, nothing left in the profile
```

- [ ] **Étape 2 : lancer** `cargo test -q --locked -p akiba-core --test outbox; cargo test -q --locked -p akiba-ui`. Attendu : échecs.
- [ ] **Étape 3 : implémenter.**
- [ ] **Étape 4 : vérifier**, clippy, fmt.
- [ ] **Étape 5 : commit** `git commit -m "feat(core): write only to an online contact"`

### Task 6: Présence du owner et des modérateurs, « Moderator required », `/mute`

**Revue sécurité.**

**Fichiers :**
- Créer : `crates/akiba-proto/src/presence.rs`
- Modifier : `crates/akiba-proto/src/{room,room_link}.rs`, `crates/akiba-core/src/{room_session,rooms,events}.rs`, `crates/akiba-core/src/runtime/rooms.rs`, `crates/akiba-ui/src/{commands,room_panel}.rs`
- Test : `crates/akiba-proto/src/presence.rs`, `crates/akiba-core/tests/{room_session,room_mesh}.rs`

**Interfaces :**
- Produit :
  - `Presence { room: RoomId, by: PublicIdentity, at: Timestamp }`, signée (domaine `akiba/presence/v1`) ; `PRESENCE_PERIOD = 60 s`, `PRESENCE_TIMEOUT = 180 s`. Dans un salon privé : `RoomBody::Presence(SignedPresence)`, relayée comme un message.
  - `fn is_open(state: &RoomState, kind: RoomKind, last_presence: Option<Timestamp>, now: Timestamp) -> bool` (dans `rooms.rs`) ; `RoomKind { Public, Listed, Unlisted }`.
  - `RoomOp::ModeratorRequired(bool)` (owner seulement, privé invisible), `RoomOp::Mute { who: PublicIdentity, until: Timestamp }` (owner et modérateurs, pas contre le owner, `until` = date de l'opération + 12 h).
  - `UserError::RoomClosed`, texte « Closed: no owner or moderator online ».
  - `/mute pseudo`, menu d'un membre « Mute for 12 h ». L'app d'un membre réduit au silence affiche « You are muted until {time} ».

- [ ] **Étape 1 : tests**

```rust
#[test] fn a_presence_from_a_plain_member_is_ignored()
#[test] fn moderator_required_closes_the_room_after_3_min_without_presence()
#[test] fn moderator_required_is_off_by_default() // room open with no owner nor moderator online
#[test] fn a_one_minute_drop_of_the_only_moderator_keeps_the_room_open() // Review Focus 1
#[test] fn writing_in_a_closed_room_says_why() // UserError::RoomClosed, nothing sent
#[test] fn the_owner_cannot_be_muted()
#[test] fn a_muted_member_is_neither_shown_nor_relayed_for_12_h()
#[test] fn mls_messages_of_a_muted_member_are_still_relayed()
```

- [ ] **Étape 2 : lancer** `cargo test -q --locked -p akiba-proto presence; cargo test -q --locked -p akiba-core --test room_session`. Attendu : échecs.
- [ ] **Étape 3 : implémenter.** Cible de fuzzing : `RoomBody` couvre `Presence`.
- [ ] **Étape 4 : vérifier** les crates touchés, clippy, fmt.
- [ ] **Étape 5 : commit** `git commit -m "feat(core): signed presence of owner and moderators, moderator required, mute"`

### Task 7: Documents, revues, PR A

**Fichiers :**
- Modifier : `docs/{securite,plan-realisation}.md`, `docs/superpowers/plans/2026-12-18-akiba-feuille-de-route.md`, `docs/decisions/0016-*.md` (renvoi vers 0017 et lignes faites), `CLAUDE.md` (« État »)

- [ ] **Étape 1 : sécurité** : durées et clés MLS (décision 8), plus de file d'attente, présence, silence, places d'appel.
- [ ] **Étape 2 : plan de réalisation et feuille de route** : lignes de la partie A cochées, avec le test de chacune.
- [ ] **Étape 3 : vérifier** le workspace entier, clippy, fmt, `cargo deny check`, `cargo audit`, chaque cible de fuzzing 5 min ; `cargo clean` de `target` ensuite si la place manque.
- [ ] **Étape 4 : commit** `git commit -m "docs: close part A of plan 5"`
- [ ] **Étape 5 : `/code-review high`, `/security-review`**, corrections, puis CI et `tor.yml` (accord du porteur pour pousser), PR A (fusion avec son oui).

---

## Partie B - Liste des salons et salons publics (PR B)

### Task 8: Preuve de travail

**Revue sécurité.**

**Fichiers :**
- Créer : `crates/akiba-proto/src/pow.rs`, `docs/decisions/0019-preuve-de-travail.md`
- Modifier : `crates/akiba-proto/Cargo.toml`, `Cargo.toml`, `docs/dependances.md`, `crates/akiba-core/src/runtime/mod.rs` (preuve du profil), `crates/akiba-store` (enregistrement scellé)
- Test : `crates/akiba-proto/src/pow.rs`, `crates/akiba-core/tests/profile.rs`

**Interfaces :**
- Produit :
  - `pub enum Effort { Message, Request, Profile }`, valeurs d'effort en constantes, fixées par la mesure de l'étape 3.
  - `pub struct Work { nonce: u64, solution: [u8; 16] }`.
  - `pub fn challenge(domain: &[u8], signed: &[u8]) -> [u8; 32]` (SHA-256), `pub fn solve(challenge: &[u8; 32], effort: Effort) -> Work`, `pub fn verify(challenge: &[u8; 32], effort: Effort, work: &Work) -> bool`.
  - `ProfileWork` : `Work` sur `challenge(b"akiba/pow/profile/v1", identité)`, rangé scellé ; `OpenProfile::profile_work() -> Option<ProfileWork>` ; calcul en tâche de fond s'il manque (décision 13).
  - Commande de mesure : `cargo run --release -p akiba-proto --example pow_bench`, qui affiche la durée moyenne de chaque effort sur 20 essais.

- [ ] **Étape 1 : tests**

```rust
#[test] fn a_solved_work_verifies()
#[test] fn work_for_another_content_fails() // one byte changed in signed
#[test] fn work_for_a_lower_effort_fails_a_higher_one()
#[test] fn verify_takes_under_1_ms() // debug build bound, release far lower
#[test] fn a_new_profile_carries_its_work()
#[tokio::test] async fn an_old_profile_computes_its_work_once_in_the_background()
proptest! { fn verify_never_panics(bytes in any::<[u8; 24]>()) }
```

- [ ] **Étape 2 : lancer** `cargo test -q --locked -p akiba-proto pow`. Attendu : échec de compilation.
- [ ] **Étape 3 : implémenter.** Ajouter `equix` (version alignée sur arti), `cargo deny check`, `cargo audit`, ligne dans `docs/dependances.md` ; sinon repli (décision 12). Calibrer les trois efforts avec `pow_bench` (action du porteur sur sa machine la plus modeste, sinon le PC de développement) pour 0,2 s, 3 s et 1 min en moyenne. ADR 0019 : algorithme, seuil d'effort, mesures, ce qu'un GPU change.
- [ ] **Étape 4 : vérifier** `akiba-proto` et `akiba-core`, clippy, fmt.
- [ ] **Étape 5 : commit** `git commit -m "feat(proto): Equi-X proof of work, profile work"`

### Task 9: Service public de la session et liaisons publiques

**Revue sécurité.**

**Fichiers :**
- Créer : `crates/akiba-proto/src/public.rs`, `crates/akiba-core/src/runtime/public.rs`, `fuzz/fuzz_targets/public_body.rs`
- Modifier : `crates/akiba-core/src/runtime/mod.rs`, `crates/akiba-core/src/framing.rs`
- Test : `crates/akiba-proto/src/public.rs`, `crates/akiba-core/tests/public_link.rs`

**Interfaces :**
- Produit :
  - Service public : `Transport::launch(&OnionIdentity::random(), None)` à chaque session, jamais rangé sur disque. Il vit toute la session, puisque chaque Akiba lancé porte la liste.
  - Clé de contact de la session (décision 23) : `akiba_mls::hpke::SessionKey::generate() -> (SessionKey, XWingPublic)`, tirée au lancement du service public, en mémoire seulement, effacée par `zeroize` à la fermeture. `XWingPublic([u8; 1216])` est déclarée dans `akiba-proto/src/public.rs`, toujours vérifiée à 1 216 octets.
  - `PublicOpening { version: u16, purpose: Purpose }`, `Purpose { Directory, Room(ListingId), Request }`. `Directory` et `Request` ne présentent aucune identité ; `Room` présente une identité signée sur les deux premières trames et l'adresse appelée, comme une liaison de salon (ADR 0014, point 9).
  - `PublicBody` (bornée, `MAX_PUBLIC_FRAME_BYTES = 16 * 1024`) : `Listings(Vec<Listing>)`, `Beacons(Vec<Beacon>)`, `PeersWanted`, `Peers(Vec<OnionAddress>)`, `Live { key: MessageKey, msg: PublicMessage }`, `Attendance(SignedAttendance)`, `Presence(SignedPresence)`, `Ops(Vec<SignedPublicOp>)`, `Head { seq, hash }`, `Digest`/`Wanted`/`Items` (rattrapage, mêmes bornes que `catch_up`), `Request(SealedRequest)`, `Busy`.
  - `RoomId::public(&ListingId)` (domaine `akiba/public/v1`).
  - Limites par liaison publique (décision 19) : 100 messages et 300 trames par 10 s, sinon coupée.

- [ ] **Étape 1 : tests**

```rust
#[test] fn a_public_body_round_trips()
#[test] fn an_oversized_public_frame_is_refused()
#[test] fn a_directory_link_shows_no_identity()
#[test] fn a_room_link_proves_the_identity_and_the_called_address()
#[tokio::test(start_paused = true)] async fn the_public_address_changes_every_session() // critère conception 7, "Présence"
#[tokio::test(start_paused = true)] async fn a_flooding_public_link_is_cut()
proptest! { fn public_body_decode_never_panics(bytes in vec(any::<u8>(), 0..20000)) }
```

- [ ] **Étape 2 : lancer** `cargo test -q --locked -p akiba-proto public; cargo test -q --locked -p akiba-core --test public_link`. Attendu : échecs.
- [ ] **Étape 3 : implémenter.** Les types `Listing`, `Beacon`, `PublicMessage`, `SignedPublicOp`, `SealedRequest` sont déclarés ici comme octets bornés opaques s'ils ne sont pas encore écrits, puis typés par leurs tâches.
- [ ] **Étape 4 : vérifier**, clippy, fmt, fuzzing de `public_body` 5 min.
- [ ] **Étape 5 : commit** `git commit -m "feat(core): public service of the session and public links"`

### Task 10: La liste (entrées et présences signées)

**Revue sécurité.**

**Fichiers :**
- Créer : `crates/akiba-proto/src/listing.rs`, `crates/akiba-core/src/directory.rs`, `crates/akiba-core/src/runtime/directory.rs`, `fuzz/fuzz_targets/listing.rs`
- Modifier : `crates/akiba-core/src/mesh.rs` (`Rules::Directory`)
- Test : `crates/akiba-proto/src/listing.rs`, `crates/akiba-core/tests/directory.rs`

**Interfaces :**
- Consomme : `Work`, `Effort::Request` (tâche 8), `PublicBody` (tâche 9).
- Produit :
  - `ListingId([u8; 32])`, `ListingKind { Public, Listed }`.
  - `Listing { id, kind, name: RoomName, topic: Topic, owner: PublicIdentity, owner_nick: Nick, moderators: Vec<PublicIdentity> /* 32 au plus */, signed_at: Timestamp, work: Work }`, signé par le owner (domaine `akiba/listing/v1`).
  - `Beacon { id: ListingId, by: PublicIdentity, at: Timestamp, address: OnionAddress, contact_key: XWingPublic /* 1 216 octets */, present: Option<u16> }`, signé par `by` (domaine `akiba/beacon/v1`).
  - `Directory::offer_listing(&mut self, SignedListing, now) -> Offer`, `offer_beacon(...) -> Offer`, `Offer { New, Old, Refused(Reason) }` ; `entries(&self, now) -> Vec<Entry>` avec `Entry { listing, online: bool, announcers: Vec<Beacon> }` ; `hide(id)` (local) ; `peers(&self) -> Vec<OnionAddress>`.
  - Règles (décision 14) : 30 jours, 3 entrées par owner (la plus récente l'emporte), 2 000 entrées par nœud (les plus anciennes signatures partent d'abord), un `Beacon` par auteur et par salon toutes les 30 s, auteur owner ou modérateur du `Listing` connu.
  - Relais : un `Listing` ou un `Beacon` neuf part vers les autres voisins de la liste, comme un message du mesh.

- [ ] **Étape 1 : tests**

```rust
#[test] fn a_listing_without_work_is_refused()
#[test] fn a_listing_signed_by_someone_else_than_the_owner_is_refused()
#[test] fn a_beacon_from_a_plain_member_is_refused()
#[test] fn a_room_without_beacon_for_3_min_is_offline_but_listed()
#[test] fn a_listing_older_than_30_days_is_dropped()
#[test] fn a_fourth_listing_of_the_same_owner_replaces_the_oldest()
#[test] fn the_directory_holds_at_most_2000_entries()
#[test] fn beacons_faster_than_one_per_30_s_are_not_relayed()
#[test] fn a_hidden_room_stays_hidden_locally()
#[tokio::test(start_paused = true)] async fn a_listing_reaches_every_node_of_a_twelve_node_directory()
proptest! { fn listing_decode_never_panics(bytes in vec(any::<u8>(), 0..8000)) }
```

- [ ] **Étape 2 : lancer** `cargo test -q --locked -p akiba-proto listing; cargo test -q --locked -p akiba-core --test directory`. Attendu : échecs.
- [ ] **Étape 3 : implémenter.** Le runtime publie le `Listing` des salons dont on est owner, et le `Beacon` toutes les 60 s de ceux dont on est owner ou modérateur, tant qu'ils sont répertoriés.
- [ ] **Étape 4 : vérifier**, clippy, fmt, fuzzing de `listing` 5 min.
- [ ] **Étape 5 : commit** `git commit -m "feat(core): directory of listed rooms, signed listings and beacons"`

### Task 11: Premier accès à la liste et pairs

**Fichiers :**
- Modifier : `crates/akiba-proto/src/session.rs` (`DmPayload::LobbyPeers`), `crates/akiba-core/src/runtime/{directory,contacts}.rs`, `crates/akiba-core/src/events.rs`
- Test : `crates/akiba-core/tests/directory.rs`

**Interfaces :**
- Produit :
  - `DmPayload::LobbyPeers(Vec<OnionAddress>)` (8 au plus), envoyé par l'app d'un contact à l'ouverture de leur session quand l'autre a moins de 6 voisins de liste.
  - `Command::PasteLobbyAddress(String)`, `Command::CopyLobbyAddress -> OnionAddress` (sa propre adresse publique du moment).
  - `Event::LobbyAddressUnreachable`, texte « No one answered at this address ».
  - `PeersWanted` / `Peers` : 16 adresses au plus, tirées parmi les voisins et les `Beacon` récents ; 1 demande par liaison et par minute.

- [ ] **Étape 1 : tests**

```rust
#[tokio::test(start_paused = true)] async fn a_newcomer_with_a_contact_gets_the_list()
#[tokio::test(start_paused = true)] async fn a_pasted_address_brings_the_list()
#[tokio::test(start_paused = true)] async fn a_stale_pasted_address_says_so_and_does_not_block() // Review Focus 4
#[tokio::test(start_paused = true)] async fn peers_learnt_fill_six_directory_links()
#[test] fn lobby_peers_are_never_sent_to_a_non_contact()
```

- [ ] **Étape 2 : lancer** `cargo test -q --locked -p akiba-core --test directory`. Attendu : échecs.
- [ ] **Étape 3 : implémenter.**
- [ ] **Étape 4 : vérifier**, clippy, fmt.
- [ ] **Étape 5 : commit** `git commit -m "feat(core): first access to the directory through a contact or a pasted address"`

### Task 12: État d'un salon public

**Revue sécurité.**

**Fichiers :**
- Créer : `crates/akiba-core/src/public_room.rs` (partie état)
- Modifier : `crates/akiba-proto/src/{public,room}.rs`, `crates/akiba-core/src/rooms.rs` (salons publics suivis, scellés)
- Test : `crates/akiba-core/tests/public_room.rs`

**Interfaces :**
- Produit :
  - `PublicOp { room: ListingId, seq: u64, prev: [u8; 32], op: RoomOp, author: PublicIdentity, at: Timestamp }`, signée (domaine `akiba/public/op/v1`) ; `SignedPublicOp`.
  - `PublicChain::new(genesis: RoomState)`, `offer(&mut self, SignedPublicOp) -> Applied`, `Applied { New, Old, Conflict { kept, dropped }, Refused(OpRefusal) }`, `state(&self) -> &RoomState`, `head(&self) -> (u64, [u8; 32])`, `since(seq) -> Vec<SignedPublicOp>`.
  - Règle de conflit : décision 17. Une opération perdante de soi est proposée de nouveau si `apply` l'accepte encore.
  - `RoomOp::Add` et `Leave` refusés dans un salon public (pas de liste de membres) ; `Kick` y vaut une sortie de la session.
  - Enregistrement scellé : salons publics suivis (identifiant, `Listing`, suite d'opérations, 4 096 opérations au plus par salon).

- [ ] **Étape 1 : tests**

```rust
#[test] fn an_op_by_a_plain_participant_is_refused()
#[test] fn two_ops_at_the_same_seq_keep_the_owner_one_everywhere() // presented in different orders to three nodes
#[test] fn the_dropped_op_is_proposed_again_if_still_valid()
#[test] fn a_chain_with_a_broken_prev_is_refused()
#[test] fn a_banned_moderator_loses_the_role()
#[test] fn followed_public_rooms_are_sealed_on_disk()
```

- [ ] **Étape 2 : lancer** `cargo test -q --locked -p akiba-core --test public_room`. Attendu : échecs.
- [ ] **Étape 3 : implémenter.**
- [ ] **Étape 4 : vérifier**, clippy, fmt.
- [ ] **Étape 5 : commit** `git commit -m "feat(core): state of a public room as a chain of signed ops"`

### Task 13: Salon public : créer, entrer, écrire, rattraper

**Revue sécurité.**

**Fichiers :**
- Modifier : `crates/akiba-core/src/public_room.rs`, `crates/akiba-core/src/runtime/public.rs`, `crates/akiba-core/src/mesh.rs` (`Rules::Public`), `crates/akiba-core/src/{catch_up,events}.rs`, `crates/akiba-proto/src/{public,presence}.rs`
- Test : `crates/akiba-core/tests/public_room.rs`

**Interfaces :**
- Consomme : `PublicChain` (12), `Directory` (10), `Work` (8), `Lifetime` (3), `is_open` (6).
- Produit :
  - `Command::CreateRoom { name, kind: RoomKind }` (public, listé, invisible) ; `Command::Join { name: RoomName, owner: Option<Fingerprint> }` ; `UserError::AmbiguousRoom(Vec<Entry>)`.
  - `PublicMessage { msg: SignedMessage, work: Work }` ; `Effort::Message`. Texte : `Body::char_count() <= 300`.
  - `Attendance { room: ListingId, by, nick, address, contact_key, profile_work: ProfileWork, at }`, signée, toutes les 5 min, expirée après 12 min (décision 18) ; `PublicRoom::present(&self, now) -> Vec<Attendee>`.
  - Entrée : on appelle l'adresse d'un `Beacon`, puis des présents ; voisins du salon parmi les présents (`mesh::Neighbours` du plan 4) ; refus d'entrer et d'écrire si `is_open` est faux.
  - Messages permanents d'un salon public : `PermanentLog` avec `Quota::ROOM`, « History for new members » comme un salon privé.
  - Rattrapage : `catch_up` du plan 4 sur la liaison publique, éphémères sur 24 h.

- [ ] **Étape 1 : tests**

```rust
#[tokio::test(start_paused = true)] async fn twelve_nodes_in_a_public_room_all_get_a_message()
#[test] fn a_301_character_message_is_refused_in_a_public_room() // 300 accented characters pass
#[test] fn a_public_message_without_work_is_not_relayed()
#[test] fn a_public_message_of_a_banned_author_is_not_relayed() // critère conception 7, "Bannissement"
#[tokio::test(start_paused = true)] async fn nobody_enters_nor_writes_a_closed_public_room()
#[tokio::test(start_paused = true)] async fn a_newcomer_catches_up_the_last_24_h()
#[test] fn an_attendance_without_profile_work_is_refused()
#[test] fn the_present_count_follows_attendances()
```

- [ ] **Étape 2 : lancer** `cargo test -q --locked -p akiba-core --test public_room`. Attendu : échecs.
- [ ] **Étape 3 : implémenter.** La preuve de travail d'un message se calcule avant l'envoi, hors du fil de l'interface ; l'app affiche « Sending… » pendant ce temps.
- [ ] **Étape 4 : vérifier**, clippy, fmt.
- [ ] **Étape 5 : commit** `git commit -m "feat(core): public rooms, signed messages with proof of work"`

### Task 14: Paliers contre le spam

**Revue sécurité.**

**Fichiers :**
- Créer : `crates/akiba-core/src/spam.rs`
- Modifier : `crates/akiba-core/src/{public_room,events}.rs`, `crates/akiba-core/src/runtime/public.rs`, `crates/akiba-core/src/contacts.rs` (`/ignore`)
- Test : `crates/akiba-core/src/spam.rs`, `crates/akiba-core/tests/public_room.rs`

**Interfaces :**
- Produit :
  - `SlowMode::check(&mut self, author, text_hash: [u8; 32], now) -> Verdict`, `Verdict { Pass, Repeat, OverLimit, Muted(until) }` : 5 par 10 s, texte identique 1 min.
  - `AutoMute::record(&mut self, author, now) -> Option<Timestamp>` : second dépassement dans l'heure, silence 12 h (décision 20), en mémoire.
  - Chez l'auteur : `Outgoing::hold(now) -> Option<Duration>` (délai avant le message suivant), `Event::SlowDown` (« Slow down: you'll be muted for 12 h if this continues »), `Event::Muted { until }`.
  - Chez le owner et les modérateurs : `Event::SuggestBan { who }`, bouton « Suggest ban » qui prépare `/ban`, jamais envoyé seul.
  - `/ignore`, `/unignore` : liste locale scellée ; dans un salon public, ni affichage ni relais.

- [ ] **Étape 1 : tests**

```rust
#[test] fn a_sixth_message_in_10_s_is_not_relayed()
#[test] fn the_same_text_twice_within_a_minute_is_refused()
#[test] fn the_author_app_waits_instead_of_sending_a_refused_message()
#[test] fn the_author_is_warned_at_the_limit()
#[test] fn a_second_overflow_mutes_for_12_h_locally()
#[test] fn a_signed_mute_is_applied_by_every_node()
#[test] fn a_ban_is_never_automatic() // flood, mute, flood again: SuggestBan, no ban op
#[test] fn an_ignored_author_is_not_relayed_in_a_public_room()
#[test] fn an_ignored_member_is_still_relayed_in_a_private_room()
```

- [ ] **Étape 2 : lancer** `cargo test -q --locked -p akiba-core spam; cargo test -q --locked -p akiba-core --test public_room`. Attendu : échecs.
- [ ] **Étape 3 : implémenter.**
- [ ] **Étape 4 : vérifier**, clippy, fmt.
- [ ] **Étape 5 : commit** `git commit -m "feat(core): slow mode, warning, automatic mute, ban suggestion"`

### Task 15: Salon privé visible et demandes d'entrée

**Revue sécurité.**

**Fichiers :**
- Créer : `crates/akiba-proto/src/request.rs` (partie `Knock`), `crates/akiba-core/src/requests.rs`, `crates/akiba-core/src/runtime/requests.rs`, `fuzz/fuzz_targets/request.rs`
- Modifier : `crates/akiba-proto/src/room.rs` (`RoomOp::Listed(Option<ListingId>)`), `crates/akiba-core/src/{rooms,invites,events}.rs`, `crates/akiba-mls/src/hpke.rs`
- Test : `crates/akiba-core/tests/requests.rs`

**Interfaces :**
- Consomme : `Directory` (10), `Beacon.contact_key`, `Work` (8), KeyPackage lié au salon (plan 4), flux d'invitation du plan 3.
- Produit :
  - `RoomOp::Listed(Option<ListingId>)` (owner seulement) : `Some` publie le salon, `None` le retire (l'entrée n'est plus renouvelée et expire).
  - `Knock { room: ListingId, from: PublicIdentity, nick: Nick, key_package: Vec<u8>, reply_to: OnionAddress, reply_key: XWingPublic, at: Timestamp, work: Work }`, signé (domaine `akiba/knock/v1`), scellé par `akiba_mls::hpke::seal_request(&XWingPublic, &[u8]) -> SealedRequest` (info `akiba/request/v1`).
  - `Requests::offer(&mut self, Knock, now) -> Offer` ; plafonds de la décision 21 ; une seule demande affichée par personne.
  - `Command::Knock { name, owner: Option<Fingerprint> }`, `Command::Admit(PublicIdentity)`, `Command::Deny(PublicIdentity)`.
  - Admettre : un owner ou un modérateur fait l'`Add` avec le KeyPackage de la demande ; Welcome et informations d'entrée scellés vers `reply_key`, envoyés à `reply_to`. Refuser : rien n'est envoyé.
  - Le `Listing` d'un salon visible ne porte ni membres, ni nombre de membres, ni identifiant de groupe.

- [ ] **Étape 1 : tests**

```rust
#[tokio::test(start_paused = true)] async fn a_knock_admitted_by_a_moderator_lets_sam_in()
#[tokio::test(start_paused = true)] async fn a_denied_knock_tells_nothing_to_the_knocker() // only expiry after 1 h
#[test] fn a_knock_without_work_is_dropped()
#[test] fn a_knock_sealed_for_another_key_is_dropped()
#[test] fn knocking_again_shows_one_request() // Review Focus 5
#[test] fn at_most_50_pending_knocks_per_room()
#[test] fn a_listed_room_listing_shows_no_member_nor_count_nor_group_id()
#[tokio::test(start_paused = true)] async fn an_admitted_knocker_is_not_made_a_contact()
#[tokio::test(start_paused = true)] async fn a_listed_room_is_offline_without_owner_nor_moderator()
proptest! { fn sealed_request_decode_never_panics(bytes in vec(any::<u8>(), 0..20000)) }
```

- [ ] **Étape 2 : lancer** `cargo test -q --locked -p akiba-core --test requests`. Attendu : échecs.
- [ ] **Étape 3 : implémenter.**
- [ ] **Étape 4 : vérifier** `akiba-proto`, `akiba-mls`, `akiba-core`, clippy, fmt, fuzzing de `request` 5 min.
- [ ] **Étape 5 : commit** `git commit -m "feat(core): listed private rooms, knock and admit"`

### Task 16: Écran du lobby et commandes

**Fichiers :**
- Créer : `crates/akiba-ui-generated/ui/lobby.slint`, `crates/akiba-ui/src/lobby.rs`
- Modifier : `crates/akiba-ui-generated/ui/{app,room}.slint`, `crates/akiba-ui/src/{commands,main_screen,room_panel,rooms}.rs`
- Test : `crates/akiba-ui/src/{lobby,commands}.rs`

**Interfaces :**
- Consomme : `Directory::entries`, `Command::{Join, Knock, Admit, Deny, CreateRoom, PasteLobbyAddress, CopyLobbyAddress}`, `Event::{SlowDown, Muted, SuggestBan}`.
- Produit :
  - Écran « Lobby » : une ligne par salon (nom, « Public » ou « Private », présents pour un public, sujet, owner `pseudo#empreinte`, « Online » ou « offline »), boutons « Join » ou « Ask to join », « Hide » ; en pied « Copy lobby address » et « Paste address ». Liste vide : « No room is listed yet. Ask a contact, or paste someone's lobby address. »
  - Demandes reçues (owner et modérateurs) : liste dans le salon, menu « Admit » / « Deny ».
  - En-tête d'un salon public : « Not private ».
  - Commandes : `/list`, `/join #nom [empreinte]`, `/knock #nom [empreinte]`, `/admit`, `/deny`, `/mute`, `/ignore`, `/unignore`, `/create [-listed|-private] #nom`.

- [ ] **Étape 1 : tests**

```rust
#[test] fn the_lobby_shows_offline_rooms()
#[test] fn two_rooms_with_the_same_name_show_their_owner_fingerprint() // Review Focus 2
#[test] fn join_with_an_ambiguous_name_asks_which() // "/join #general" -> list with fingerprints; "/join #general a3f9" joins
#[test] fn a_listed_private_room_offers_ask_to_join_not_join()
#[test] fn create_parses_the_three_kinds()
#[test] fn the_public_room_header_says_not_private()
#[test] fn the_empty_lobby_explains_how_to_find_rooms()
```

- [ ] **Étape 2 : lancer** `cargo test -q --locked -p akiba-ui`. Attendu : échecs.
- [ ] **Étape 3 : implémenter.** Couleurs et tailles du thème existant ; texte brut partout ; accessibilité au clavier comme les autres listes.
- [ ] **Étape 4 : vérifier** `akiba-ui`, clippy, fmt.
- [ ] **Étape 5 : commit** `git commit -m "feat(ui): lobby screen, listed rooms and new commands"`

### Task 17: Banc des salons publics et de la liste

**Fichiers :**
- Créer : `crates/akiba-core/tests/public_bench.rs`
- Modifier : `crates/akiba-core/tests/mesh_bench.rs` (modèle commun)
- Test : `crates/akiba-core/tests/public_bench.rs`

**Interfaces :**
- Consomme : `mesh::*`, `Directory`, `PublicChain`, `SlowMode`, le `Bench` du plan 4.
- Produit : `Report` du plan 4, plus `directory_converged: Duration` et `outsider_ids_seen: usize` (identifiants de salons privés, visibles ou non, vus par un nœud non membre).

- [ ] **Étape 1 : tests**

```rust
#[test] fn a_public_room_of_2000_p95_under_10s()
#[test] fn a_listing_reaches_2000_nodes_in_under_60s()
#[test] fn an_invisible_private_room_is_never_seen_by_outsiders() // critère conception 7, ids included
#[test] fn a_listed_private_room_shows_only_its_listing() // no group id, no member identity outside
#[test] fn a_public_flooder_is_held_to_5_per_10s_two_hops_away()
#[test] fn twenty_public_rooms_and_forty_private_ones_on_2000_nodes()
```

- [ ] **Étape 2 : lancer** `cargo test -q --locked -p akiba-core --test public_bench -- --nocapture`. Attendu : échec de compilation, puis des valeurs à comparer aux bornes.
- [ ] **Étape 3 : implémenter.** Si une borne n'est pas tenue, changer un paramètre (décisions 14, 15, 19) et le dire dans l'ADR 0020, jamais la borne.
- [ ] **Étape 4 : vérifier** ; durée du banc sous 60 s en debug sur la CI, sinon `#[ignore]` pour 2 000 et une étape `--ignored --release` dans `ci.yml`.
- [ ] **Étape 5 : commit** `git commit -m "test(core): bench of public rooms and the directory at 2000 nodes"`

### Task 18: Documents, revues, PR B

Écart : les numéros d'ADR de cette partie ont glissé d'un cran (preuve de travail : 0019 ; salons publics et liste : 0020), 0018 ayant été pris par la version en ligne de commande (branche `ui-logo`).

**Fichiers :**
- Créer : `docs/decisions/0020-salons-publics-et-liste.md`
- Modifier : `docs/{securite,plan-realisation}.md`, feuille de route, ADR 0010 et 0011 (renvois), `CLAUDE.md` (« État », « Code » : `directory.rs`, `public_room.rs`, `spam.rs`)

- [ ] **Étape 1 : ADR 0020** : décisions 14 à 20, formats, limites, mesures du banc, limites acceptées (silence automatique non identique partout ; un modérateur se voit en ligne ; un usurpateur de pseudo se distingue par l'empreinte seulement).
- [ ] **Étape 2 : sécurité** : sections « Salons publics et lobby » réécrites d'après l'ADR 0017, service public, liaisons anonymes de la liste, preuve de travail.
- [ ] **Étape 3 : plan de réalisation et feuille de route** à jour.
- [ ] **Étape 4 : vérifier** le workspace entier, clippy, fmt, `cargo deny check`, `cargo audit`, chaque cible de fuzzing 5 min ; nettoyer `target`.
- [ ] **Étape 5 : commit** `git commit -m "docs: close part B of plan 5"`
- [ ] **Étape 6 : `/code-review high`, `/security-review`**, corrections, CI et `tor.yml` (accord pour pousser), PR B.

---

## Partie C - Demandes de contact et contacts autorisés (PR C)

### Task 19: Demande de contact

**Revue sécurité.**

**Fichiers :**
- Modifier : `crates/akiba-proto/src/request.rs` (`ContactRequest`, `RequestAnswer`), `crates/akiba-core/src/{requests,contacts,events}.rs`, `crates/akiba-core/src/runtime/requests.rs`
- Test : `crates/akiba-core/tests/requests.rs`

**Interfaces :**
- Consomme : `SealedRequest`, `seal_request` (15), `Attendance.contact_key` (13), `Beacon.contact_key` (10).
- Produit :
  - `ContactRequest { from, nick, key_package: Vec<u8>, reply_to: OnionAddress, reply_key: XWingPublic, at, work: Option<Work> }`, signé (domaine `akiba/contact/v1`). `work` obligatoire hors salon privé.
  - Entre co-membres d'un salon privé : `RoomBody::ContactRequest(SealedRequest)` par la liaison du salon, sans preuve de travail, 3 par heure et par demandeur.
  - `Command::RequestContact(PublicIdentity)`, `/contact pseudo`, menu d'un membre « Request contact ».
  - `Event::ContactRequested { from, nick, fingerprint, room }`.
  - `Command::AnswerContact { from, answer: Answer }`, `Answer { Accept, AllowSession, Decline }`. `Accept` : contact créé comme après une phrase (groupe MLS à 2, Welcome et carte du service privé scellés vers `reply_key`, autorisations des deux côtés). `Decline` : rien n'est envoyé.
  - Plafonds : une demande en attente par couple, 20 demandes en attente reçues au plus, 1 h.

- [ ] **Étape 1 : tests**

```rust
#[tokio::test(start_paused = true)] async fn a_request_from_a_public_room_accepted_makes_contacts() // cadrage, critère "Lobby"
#[tokio::test(start_paused = true)] async fn a_request_between_co_members_needs_no_work()
#[test] fn a_request_from_a_public_room_without_work_is_dropped()
#[tokio::test(start_paused = true)] async fn a_declined_request_tells_nothing()
#[test] fn requesting_again_shows_one_request() // Review Focus 5
#[test] fn no_contact_without_consent() // nothing written before Accept
#[test] fn every_hpke_key_received_is_1216_bytes()
```

- [ ] **Étape 2 : lancer** `cargo test -q --locked -p akiba-core --test requests`. Attendu : échecs.
- [ ] **Étape 3 : implémenter.**
- [ ] **Étape 4 : vérifier**, clippy, fmt, fuzzing de `request` 5 min.
- [ ] **Étape 5 : commit** `git commit -m "feat(core): contact requests from rooms, sealed with X-Wing"`

### Task 20: Contacts autorisés pour la session

**Revue sécurité.**

**Fichiers :**
- Modifier : `crates/akiba-core/src/{contacts,session,events}.rs`, `crates/akiba-core/src/runtime/{contacts,requests}.rs`, `crates/akiba-mls/src/dm.rs` (groupe en mémoire)
- Test : `crates/akiba-core/tests/{requests,session}.rs`

**Interfaces :**
- Produit :
  - `Answer::AllowSession` et `Command::Allow(PublicIdentity)` (`/allow pseudo`), `Command::Disallow(PublicIdentity)` (`/disallow pseudo`).
  - `AllowedContact` : groupe MLS à 2 en mémoire seulement (`DmGroup::in_memory`), session par les adresses publiques des deux sessions, messages éphémères seulement (`MessageMode::Permanent` refusé), fin à la fermeture de l'une des deux apps ou à `/disallow`.
  - `Event::AllowedEnded { who }`, texte « {nick} is no longer allowed for this session ».

- [ ] **Étape 1 : tests**

```rust
#[tokio::test(start_paused = true)] async fn allow_for_this_session_opens_an_ephemeral_conversation()
#[test] fn an_allowed_contact_is_never_written_to_disk() // profile.redb unchanged byte for byte, MLS state included
#[test] fn a_permanent_message_to_an_allowed_contact_is_refused()
#[tokio::test(start_paused = true)] async fn disallow_ends_the_conversation_on_both_sides()
#[tokio::test(start_paused = true)] async fn closing_the_app_ends_every_allowed_contact()
#[tokio::test(start_paused = true)] async fn an_allowed_contact_can_later_be_accepted()
```

- [ ] **Étape 2 : lancer** `cargo test -q --locked -p akiba-core --test requests`. Attendu : échecs.
- [ ] **Étape 3 : implémenter.**
- [ ] **Étape 4 : vérifier** `akiba-mls` et `akiba-core`, clippy, fmt.
- [ ] **Étape 5 : commit** `git commit -m "feat(core): contacts allowed for the session, memory only"`

### Task 21: Écrans des demandes et de la conversation autorisée

**Fichiers :**
- Modifier : `crates/akiba-ui-generated/ui/{app,members,conversation}.slint`, `crates/akiba-ui/src/{commands,conversations,main_screen}.rs`
- Test : `crates/akiba-ui/src/{conversations,commands}.rs`

**Interfaces :**
- Consomme : `Event::ContactRequested`, `Command::{RequestContact, AnswerContact, Allow, Disallow}`.
- Produit : notification de demande avec « Accept », « Allow for this session », « Decline », pseudo et empreinte toujours visibles ; menu d'un membre « Request contact » ; conversation autorisée marquée « Allowed for this session · ephemeral only » ; commandes `/contact`, `/allow`, `/disallow`.

- [ ] **Étape 1 : tests**

```rust
#[test] fn a_request_shows_three_answers_and_the_fingerprint()
#[test] fn an_allowed_conversation_says_so_and_offers_no_permanent_mode()
#[test] fn contact_allow_and_disallow_parse()
```

- [ ] **Étape 2 : lancer** `cargo test -q --locked -p akiba-ui`. Attendu : échecs.
- [ ] **Étape 3 : implémenter.**
- [ ] **Étape 4 : vérifier**, clippy, fmt.
- [ ] **Étape 5 : commit** `git commit -m "feat(ui): contact requests and allowed conversations"`

### Task 22: Documents, revues finales, PR C

**Fichiers :**
- Modifier : `docs/{securite,plan-realisation,cadrage}.md`, feuille de route, `CLAUDE.md`, ADR 0005 et 0016 (renvois vers 0017 et 0019)

- [ ] **Étape 1 : sécurité** : « Devenir contact » (demande depuis un salon, contacts autorisés, rien sur disque).
- [ ] **Étape 2 : plan de réalisation** : phase 5 cochée ligne par ligne avec le test de chacune ; feuille de route : lignes « Plan 5 » marquées faites, ce qui reste dans « Contraintes reportées du plan 5 ».
- [ ] **Étape 3 : vérifier** le workspace entier, clippy, fmt, `cargo deny check`, `cargo audit`, chaque cible de fuzzing 5 min ; nettoyer `target`.
- [ ] **Étape 4 : commit** `git commit -m "docs: close phase 5"`
- [ ] **Étape 5 : `/code-review high`, `/security-review`**, corrections, CI et `tor.yml` (accord pour pousser), PR C.
- [ ] **Étape 6 : revue finale** de toute la phase, sur le modèle le plus capable ; corrections, remarques mineures reportées au plan 6.
- [ ] **Étape 7 : essai réel du porteur** (tableau des actions du porteur).

## Tableau des contraintes reportées

| Contrainte | Origine | Tâche | Test |
|---|---|---|---|
| Une personne qui a la phrase occupe les 4 places d'appel | Plan 2, « Plan 5 » | 2 | `four_silent_callers_do_not_keep_the_invitee_out`, `the_third_cut_caller_cancels_the_phrase` |
| Preuve de travail | Plan 4, décision 8 ; conception 5.7 | 8, 10, 13, 15, 19 | `a_public_message_without_work_is_not_relayed`, `a_listing_without_work_is_refused` |
| Sujet opaque | Plan 4, décision 9 ; ADR 0010 | 9, 15, 17 | `an_invisible_private_room_is_never_seen_by_outsiders`, `a_listed_room_listing_shows_no_member_nor_count_nor_group_id` |
| Texte de 300 caractères dans les salons publics | ADR 0016, section 2 | 13 | `a_301_character_message_is_refused_in_a_public_room` |
| Images dans les salons publics | ADR 0017, section 5 (remplace l'ADR 0016) | Plan 6 | - |
| Durée par message, rattrapage sur 24 h, nouvelle version | ADR 0016, section 3 | 3, 4 | `the_lifetime_is_signed`, `catch_up_serves_ephemerals_up_to_24h` |
| Quatre paliers, `/mute`, suggestion de ban | ADR 0016, section 4 | 6, 14 | `a_second_overflow_mutes_for_12_h_locally`, `a_ban_is_never_automatic` |
| `/ignore` qui ne relaie plus dans un salon public | ADR 0016, section 5 | 14 | `an_ignored_author_is_not_relayed_in_a_public_room` |
| Salon fermé sans owner ni modérateur en ligne, « Moderator required » | ADR 0016, section 6 ; ADR 0017, section 4 | 6, 10, 13, 15 | `moderator_required_closes_the_room_after_3_min_without_presence`, `a_listed_room_is_offline_without_owner_nor_moderator` |
| Saisie grisée hors ligne | ADR 0016, section 1 | 5 | `a_message_to_an_offline_contact_is_refused_not_queued` |
| Contacts autorisés, `/allow` | ADR 0016, section 7 | 20, 21 | `an_allowed_contact_is_never_written_to_disk` |
| Renouvellement des clés avec les durées de 1 h à 24 h | Conception 6.4 | 7 (décision 8) | Limite écrite dans `securite.md` |
| Messages en avance d'époque non dédoublonnés | Plan 4, revue finale | 1 | `a_liar_cannot_fill_the_early_messages_from_one_link` |
| `RELAY_LIMIT` égal à `ROOM_MESSAGE_LIMIT` | Plan 4, revue finale | 1 | `relay_sending_stays_below_the_receiving_limit` |
| Cache `Seen` trop lourd | Plan 4, revue finale | 1 | `seen_holds_65536_keys_in_under_4_mib` |
| Message scellé de nouveau loin en avant | Plan 4, revue finale ; ADR 0015 | 1 | `a_resealed_message_far_ahead_does_not_lose_the_next_ones` |
| Règle d'admission absente du banc | Plan 4, revue finale | 1 | `bench_a_called_link_is_admitted_before_incoming` |
| Adresse publique renouvelée à chaque session | Conception 7, « Présence » | 9 | `the_public_address_changes_every_session` |
| Bannis jamais relayés dans un salon public | Conception 7, « Bannissement » | 13 | `a_public_message_of_a_banned_author_is_not_relayed` |
| Critère « Lobby » du cadrage (corrigé par l'ADR 0017) | Cadrage 4 | 13, 15, 19 | `a_request_from_a_public_room_accepted_makes_contacts` |
| Annonce de version signée | ADR 0012 | Retirée (ADR 0017, section 9) | - |
