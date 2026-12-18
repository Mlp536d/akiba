# 0002 - Transport Tor : arti, derrière une abstraction

- **Date** : 18/12/2026
- **Statut** : acceptée (décision du porteur : approche « tout en Rust »). Le spike de la phase 0 confirme le fonctionnement sur les 3 OS. Le Tor en C n'est qu'un plan B si ce spike échoue.

## Contexte

Chaque membre est joignable par un service onion, ce qui suppose de **l'héberger** et pas seulement de s'y connecter.

- **arti**, la réimplémentation de Tor en Rust, s'embarque dans le binaire. Il protège les services onion avec les vanguards depuis la version 1.2.2 (juillet 2024). En revanche, aucune version, jusqu'à la 2.5.1 (août 2026), ne déclare l'hébergement onion prêt pour la production.
- **Le Tor de référence en C** est mûr, mais il faut l'embarquer et le piloter sur 3 OS.

## Décision

- **arti** (`arti-client`, `tor-hsservice`) derrière une **abstraction mince** (un trait Rust). La bibliothèque `tor-interface` (Blueprint for Free Speech) est évaluée au spike comme abstraction existante.
- **Vanguards** : mode « lite » pour les utilisateurs, « full » pour les nœuds d'amorçage.
- **Ponts** : arti lance lyrebird (Go, livré avec l'app) pour obfs4, Snowflake et WebTunnel, uniquement si l'utilisateur active les ponts.
  - Ponts intégrés à l'app ou collés par l'utilisateur. Pas de récupération automatique (Moat) dans le MVP.
  - Snowflake et WebTunnel font par conception du trafic hors de Tor pour atteindre le pont. L'interface le signale, et le test de capture réseau ne l'autorise que lorsqu'ils sont actifs.
- Organisation des services onion : [ADR 0011](0011-services-onion-par-utilisateur.md).

## Critères du spike

- Hébergement onion fiable sur Windows, macOS et Linux, avec « restricted discovery ».
- Latence et débit mesurés, nombre de connexions onion simultanées tenables.
- Ponts fonctionnels avec lyrebird.

## Conséquences

- Aucun appel réseau direct hors du module de transport (règle dans `CLAUDE.md`).
- Changer de moteur Tor ne touche pas au reste du code.
- lyrebird est la seule exception au « tout en Rust ».
