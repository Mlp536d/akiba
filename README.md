# Akiba

Une messagerie façon IRC moderne, **sans serveur central** : les pairs sont reliés en mesh par des services onion Tor.

- **Lobby** et **salons publics** ouverts à tous, avec un annuaire (`/list`). On devient **contact** avec le consentement de l'autre ou une phrase code.
- **Salons privés**, invisibles pour les non-membres : on y entre sur invitation d'un contact, ou avec une phrase code donnée par le owner ou un modérateur.
- Chiffrement de bout en bout **hybride post-quantique** dans les salons privés et les conversations privées (MLS avec X25519 + ML-KEM-768).
- Chaque message est **éphémère** (effacé après 1 h, 4 h, 8 h, 12 h ou 24 h, jamais écrit sur disque) ou **permanent** (chiffré sur disque), au choix.
- Images envoyées **sans métadonnées**, téléchargées à la demande.
- **Indicateur de capacité** : estimation du nombre maximal de membres selon la machine et la connexion.

## Statut

Phases 1 (socle), 2 (contacts par phrase et conversations privées) et 3 (salons privés) codées, sauf une partie des ponts Tor : une première application se compile et se lance, essayée sous Windows seulement. Les salons privés sont sur une branche pas encore fusionnée. Le lobby, les salons publics et les images ne sont pas encore là. **Projet personnel et prototype : ne pas l'utiliser pour des échanges sensibles avant une revue de sécurité externe.**

## Plateformes et langue

Application de bureau entièrement en Rust (interface native Slint, Tor avec arti) pour Windows, macOS et Linux. L'interface et le code sont en anglais, les documents de projet en français.

## Documents

- [Cadrage](docs/cadrage.md) : objectif, benchmark, périmètre, sécurité, interface, réseau, architecture, coûts, risques.
- [Conception](docs/superpowers/specs/2026-12-18-akiba-conception.md) : fonctionnement détaillé et choix techniques. Elle l'emporte sur le cadrage en cas d'écart.
- [Sécurité](docs/securite.md) : modèle de menaces et mesures.
- [Décisions (ADR)](docs/decisions/)
- [Plan de réalisation](docs/plan-realisation.md)

## Installation et usage

Pas encore d'installateur. Depuis les sources, avec Rust :

```
cargo run --release --locked -p akiba-ui --bin akiba
```

Sous Linux, il faut aussi les en-têtes de fontconfig (`libfontconfig-dev` sous Debian et Ubuntu). Les deux personnes doivent avoir l'application ouverte en même temps pour que les messages arrivent. Dans un salon, un message arrive quand on est en ligne en même temps qu'un membre qui l'a (le relais par le mesh vient à la phase 4).

- Tests : `cargo test --workspace --locked`.
- Ponts Tor (obfs4, Snowflake, WebTunnel) : il faut poser lyrebird, non fourni, à côté de l'exécutable et coller ses propres lignes de ponts.

## Crédits

- Interface : faite avec [Slint](https://slint.dev).
- Police à chasse fixe : JetBrains Mono, licence OFL (voir [la licence](assets/fonts/jetbrains-mono/OFL.txt)).
- Police du titre : BM Biscuit, BitmapMania / cooz (usage personnel, voir [la licence](assets/fonts/bm-biscuit/LICENCE.md)).
