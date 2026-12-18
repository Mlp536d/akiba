# Akiba - consignes du projet

## Langue

- **Anglais** : interface, code, identifiants, commentaires, messages de commit.
- **Français** : documents de projet (`docs/`, README, ce fichier) et échanges avec le porteur du projet.
- **Typographie** (en français) : jamais de tiret demi-cadratin ni cadratin, toujours "-".

## État

- Cadrage : `docs/cadrage.md`, `docs/securite.md`.
- **Conception validée** le 18/12/2026 : `docs/superpowers/specs/2026-12-18-akiba-conception.md`. Elle l'emporte sur le cadrage en cas d'écart.
- Décisions : ADR 0001 à 0012 dans `docs/decisions/`.
- Code pas commencé. Plans d'implémentation : `docs/superpowers/plans/` (feuille de route, plan 0 spikes, plan 1 socle). Prochaine étape : exécuter les plans 0 et 1, puis rédiger le plan 2.
- Avancement : `docs/plan-realisation.md`.
- Projet personnel, première version pour le porteur et ses proches (ADR 0012). Aspects légaux hors périmètre.

## Stack

- Rust partout : arti (Tor), OpenMLS + `openmls_libcrux_crypto` (X-Wing), redb chiffré par enregistrement, gossip maison, interface native **Slint** (pas de webview).
- Seule exception : lyrebird (Go), lancé par arti uniquement si l'utilisateur active les ponts.
- Maquettes de référence : `docs/maquettes/` (invitation et annuaire, fenêtre adaptative).

## Commandes (une fois le workspace Cargo créé)

```
cargo build
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --check
cargo audit
cargo deny check
```

## Règles de sécurité (non négociables)

1. **Réseau** : tout passe par l'abstraction Tor (ADR 0002, 0011). Aucun appel réseau direct en dehors du module de transport.
2. **Crypto** : aucune primitive maison. Uniquement MLS (OpenMLS), HPKE, Ed25519, Argon2id et les bibliothèques validées par ADR (0008, 0009). Toujours en hybride X25519 + ML-KEM.
3. **Disque** :
   - un message éphémère n'est jamais écrit sur disque ;
   - les messages permanents, les contacts, les clés et l'état des groupes ne sont écrits que chiffrés avec la clé du profil (ADR 0004, 0009) ;
   - `zeroize` sur les secrets, aucun contenu de message dans les logs.
4. **Accès** (ADR 0003, 0005) :
   - seuls le owner et les modérateurs proposent d'ajouter, d'exclure ou de bannir quelqu'un. Personne ne peut exclure ni bannir le owner ;
   - n'importe quel membre peut valider une proposition autorisée, un départ (`/part`) ou le renouvellement de ses propres clés ;
   - seul le owner nomme et retire les modérateurs ;
   - un salon privé n'est jamais annoncé, listé ni relayé hors de ses membres ;
   - pas de contact sans consentement ou phrase code.
5. **Interface** (Slint, ADR 0007) : rien n'est chargé depuis le réseau, polices embarquées, texte des messages toujours affiché brut, images affichées uniquement après ré-encodage par le cœur.
6. **Données reçues** : toutes non fiables. Tailles bornées, parsing strict, fuzzing des parseurs. Signature, preuve de travail, limite de débit et liste des bannis vérifiées avant tout relais.
7. **Médias** : ré-encodage obligatoire, diffusion par annonce puis téléchargement à la demande (ADR 0006). Les types non gérés sont refusés.
8. **`unsafe`** : interdit sans ADR.
9. **Dépendances** : pas de nouvelle dépendance sans `cargo deny`, `cargo audit` et une justification.

## Conventions

- Tests d'abord (TDD). Un test pour chaque critère de succès du cadrage et de la conception.
- Une décision structurante = un ADR dans `docs/decisions/` (numéro, date, statut, contexte, décision, conséquences).
- Un numéro de version de protocole dans chaque message réseau.
- Données d'exemple, maquettes et tests : pseudos inventés, jamais le nom du porteur du projet.
- Police du titre BM Biscuit (`assets/fonts/bm-biscuit/`) : usage personnel non commercial seulement, voir `LICENCE.md`.
