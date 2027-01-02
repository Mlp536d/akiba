# Akiba - consignes du projet

## Langue

- **Anglais** : interface, code, identifiants, commentaires, messages de commit.
- **Français** : documents de projet (`docs/`, README, ce fichier) et échanges avec le porteur du projet.
- **Typographie** (en français) : jamais de tiret demi-cadratin ni cadratin, toujours "-".

## État

- Cadrage : `docs/cadrage.md`, `docs/securite.md`.
- **Conception validée** le 18/12/2026 : `docs/superpowers/specs/2026-12-18-akiba-conception.md`. Elle l'emporte sur le cadrage en cas d'écart.
- Décisions : ADR 0001 à 0020 dans `docs/decisions/` (0016 : règles des espaces, durées des messages, paliers contre le spam, contacts autorisés ; 0017 : le lobby devient la liste des salons, trois sortes de salon, plus de clé du owner du lobby ni de nœud d'amorçage dédié ; 0018 : version CLI, sur `ui-logo`, pas encore fusionné ; 0019 : preuve de travail Equi-X, efforts calibrés, licence LGPL de `equix` ; 0020 : salons publics, liste et demandes d'entrée). 0016, 0017, 0019 et 0020 sont intégrées au plan 5.
- **Code en cours** : phases 0 (spikes) et 1 (socle) terminées. Phase 2 (contacts et conversations privées) fusionnée dans `main` le 23/12/2026, sauf la capture réseau des ponts (tâche 19, amorçage vérifié le 24/12/2026). Phase 3 (salons privés) exécutée le 24/12/2026 et fusionnée dans `main` le 25/12/2026, CI et `tor.yml` verts sur les 3 OS le 25/12/2026, en attente de l'essai réel du porteur. Phase 4 (mesh des salons privés) exécutée le 25/12/2026 sur la branche `plan-4-mesh`, PR 8 fusionnée dans `main` le 26/12/2026, CI et `tor.yml` verts sur les 3 OS, en attente de l'essai réel du porteur. Plan 5 (lobby : liste des salons, salons publics, demandes d'entrée et de contact) rédigé le 26/12/2026 sur la branche `plan-5-lobby`, en trois parties et trois PR, à exécuter en multi-agent. Partie A du plan 5 (règles de l'ADR 0016 dans le code déjà écrit) fusionnée dans `main` le 26/12/2026 (PR 13, CI et `tor.yml` verts sur les 3 OS). Partie B (service public, preuve de travail, liste, salons publics, lobby) : tâches 8 à 18 faites sur la branche `plan-5b-public`, PR B à venir.
- Plans d'implémentation : `docs/superpowers/plans/` (feuille de route, puis un plan par phase).
- Tâche exacte où reprendre : `git log --oneline -10` et le journal local `.superpowers/sdd/<plan>/progress.md` (non versionné : tâches finies, tâches reportées, décisions, points à reprendre). Les cases du plan ne sont pas cochées, ne pas s'y fier.
- Avancement par phase : `docs/plan-realisation.md`.
- Projet personnel, première version pour le porteur et ses proches (ADR 0012). Aspects légaux hors périmètre.

## Stack

- Rust partout : arti (Tor), OpenMLS + `openmls_libcrux_crypto` (X-Wing), redb chiffré par enregistrement, gossip maison, interface native **Slint** (pas de webview).
- Seule exception : lyrebird (Go), lancé par arti uniquement si l'utilisateur active les ponts.
- Maquettes de référence : `docs/maquettes/` (invitation et annuaire, fenêtre adaptative).

## Code

- `crates/akiba-proto` : types et format binaire du protocole, sans entrée-sortie (dont l'état d'un salon et ses règles, `RoomState::apply`, les certificats de commit, la preuve de travail `pow.rs`, les objets de la liste, des salons publics et des demandes : `listing.rs`, `public.rs`, `presence.rs`, `request.rs`).
- `crates/akiba-store` : dérivation de la clé du profil, enregistrements chiffrés (redb).
- `crates/akiba-messages` : messages éphémères en mémoire, journal permanent chiffré (volume, effacement, suppression signée), résumés pour le rattrapage.
- `crates/akiba-mls` : groupes MLS (X-Wing) à deux et des salons, vérification de tout ce qui est reçu, fenêtre de collecte, chaîne de commits et choix de branche.
- `crates/akiba-tor` : seul crate réseau. Trait de transport, réseau en mémoire pour les tests.
- `crates/akiba-core` : échange de contacts, conversations et salons (liaisons, sessions, rattrapage, invitations), `mesh.rs` (voisins, relais, déduplication, limites par auteur, sans entrée-sortie), la liste (`directory.rs`), les salons publics (`public_room.rs`, `public_link.rs`), les demandes d'entrée (`requests.rs`), les paliers contre le spam (`spam.rs`), runtime, au-dessus des précédents. Bancs dans `tests/` (`public_bench.rs`, `public_sim/`, `bench_model/`).
- `crates/akiba-ui-generated` : fichiers `.slint` et code généré par Slint, rien d'autre (ADR 0013).
- `crates/akiba-ui` : code d'interface écrit à la main, binaire `akiba`.
- `crates/akiba-policy` : règles du dépôt vérifiées par des tests.
- `fuzz/` : cibles cargo-fuzz, projet séparé (nightly).

## Commandes

```
cargo build -q
cargo test -q --workspace --locked
cargo clippy -q --all-targets --locked -- -D warnings
cargo fmt --check
cargo audit
cargo deny check
```

**Sorties courtes** : écrire la sortie complète dans un journal, n'afficher que le code de sortie et les erreurs. Exemple (Bash) :

```
LOG=.superpowers/test.log
cargo test -q --workspace --locked > "$LOG" 2>&1; echo "exit=$?"
grep -E -A4 '^error|FAILED|panicked at' "$LOG" | head -60
```

- Le code de sortie fait foi, pas l'absence de ligne affichée. Ne pas le masquer par un `| tail` ou un `| grep` direct sur `cargo`.
- En cas d'échec peu clair, lire la partie utile du journal, pas le journal entier.
- Même méthode pour `cargo deny` et le fuzzing, dont les sorties sont très longues.
- Pendant une tâche, tester le crate modifié (`-p akiba-core`). Le workspace entier : une fois, avant le commit.
- Sans `--locked` juste après un changement de dépendance, le temps de mettre `Cargo.lock` à jour.

## Sessions

But : garder un contexte court, car tout l'historique est relu à chaque appel.

- **Une session = 2 ou 3 tâches du plan**, une seule si elle est grosse. Ne jamais s'arrêter au milieu d'une tâche.
- En fin de session : tests verts, commit, revue de sécurité si la tâche est sensible, `progress.md` à jour (décisions et points à reprendre compris). Puis s'arrêter et proposer une nouvelle session pour la tâche suivante.
- En début de session : lire ce fichier, la fin de `progress.md`, puis dans le plan les contraintes globales et la seule tâche à faire. Ne pas relire tout le plan ni toute la conception.
- Une seule session à la fois modifie un même dossier de travail.

## Règles de sécurité (non négociables)

1. **Réseau** : tout passe par l'abstraction Tor (ADR 0002, 0011). Aucun appel réseau direct en dehors du module de transport.
2. **Crypto** : aucune primitive maison. Uniquement MLS (OpenMLS), HPKE, Ed25519, Argon2id et les bibliothèques validées par ADR (0008, 0009). Toujours en hybride X25519 + ML-KEM.
3. **Disque** :
   - un message éphémère n'est jamais écrit sur disque ;
   - les messages permanents, les contacts, les clés et l'état des groupes ne sont écrits que chiffrés avec la clé du profil (ADR 0004, 0009) ;
   - `zeroize` sur les secrets, aucun contenu de message dans les logs.
4. **Accès** (ADR 0003, 0005, 0017) :
   - seuls le owner et les modérateurs proposent d'ajouter, d'exclure ou de bannir quelqu'un. Personne ne peut exclure ni bannir le owner ;
   - n'importe quel membre peut valider une proposition autorisée, un départ (`/part`) ou le renouvellement de ses propres clés ;
   - seul le owner nomme et retire les modérateurs ;
   - un salon privé invisible n'est jamais annoncé, listé ni relayé hors de ses membres. Un salon privé visible n'est listé que par son owner, avec son nom, son sujet et son owner, jamais ses membres ; ses messages ne sont relayés que par ses membres (ADR 0017) ;
   - pas de contact sans consentement ou phrase code.
5. **Interface** (Slint, ADR 0007) : rien n'est chargé depuis le réseau, polices embarquées, texte des messages toujours affiché brut, images affichées uniquement après ré-encodage par le cœur.
6. **Données reçues** : toutes non fiables. Tailles bornées, parsing strict, fuzzing des parseurs. Signature, preuve de travail, limite de débit et liste des bannis vérifiées avant tout relais.
7. **Médias** : ré-encodage obligatoire, diffusion par annonce puis téléchargement à la demande (ADR 0006). Les types non gérés sont refusés.
8. **`unsafe`** : interdit sans ADR. Seule exception : le code généré par Slint, dans `akiba-ui-generated` (ADR 0013).
9. **Dépendances** : pas de nouvelle dépendance sans `cargo deny`, `cargo audit` et une justification.

## Conventions

- Tests d'abord (TDD). Un test pour chaque critère de succès du cadrage et de la conception.
- Une décision structurante = un ADR dans `docs/decisions/` (numéro, date, statut, contexte, décision, conséquences).
- Un numéro de version de protocole dans chaque message réseau.
- Données d'exemple, maquettes et tests : pseudos inventés, jamais le nom du porteur du projet.
- Police du titre BM Biscuit (`assets/fonts/bm-biscuit/`) : usage personnel non commercial seulement, voir `LICENCE.md`.
