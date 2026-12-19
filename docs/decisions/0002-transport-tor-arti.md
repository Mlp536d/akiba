# 0002 - Transport Tor : arti, derrière une abstraction

- **Date** : 18/12/2026, mise à jour le 19/12/2026 après le spike Tor
- **Statut** : acceptée (décision du porteur : approche « tout en Rust »). Le spike de la phase 0 ([rapport](../spikes/tor.md)) confirme l'hébergement onion avec arti **sous Windows** ; Linux et macOS restent à vérifier, comme l'amorçage par les ponts (lyrebird pas encore récupéré). Le Tor en C n'est qu'un plan B si ces vérifications échouent.

## Contexte

Chaque membre est joignable par un service onion, ce qui suppose de **l'héberger** et pas seulement de s'y connecter.

- **arti**, la réimplémentation de Tor en Rust, s'embarque dans le binaire. Il protège les services onion avec les vanguards depuis la version 1.2.2 (juillet 2024). En revanche, au relevé du 18/12/2026, aucune version jusqu'à la 2.5.1 (août 2026) ne déclarait l'hébergement onion prêt pour la production ; les versions suivantes n'ont pas été revérifiées (le spike utilise la bibliothèque arti-client 0.49.0, publiée le 01/12/2026).
- **Le Tor de référence en C** est mûr, mais il faut l'embarquer et le piloter sur 3 OS.

## Décision

- **arti** (`arti-client`, `tor-hsservice`, version 0.49.0 au spike) derrière une **abstraction mince : un trait maison** du module de transport, écrit directement sur `arti-client`.
  - La bibliothèque `tor-interface` (Blueprint for Free Speech) est **écartée** : elle fige arti-client 0.33.0 (août 2025), ne compile plus avec Rust 1.100 (dépendance `domain` bornée à 0.10.0), traîne 6 vulnérabilités connues, n'offre pas les ponts en mode arti, et fait passer chaque flux par une socket TCP locale.
- **Vanguards** : mode « lite » pour les utilisateurs, « full » pour les nœuds d'amorçage. Le mode est fixé explicitement dans la configuration d'arti.
- **Reconnexion** : chaque nouvel essai vers un pair, après un échec ou un délai dépassé, part dans un nouveau groupe d'isolation (`StreamPrefs::new_isolation_group()`), sur la même instance arti. Les journaux du spike montrent qu'arti télécharge alors un nouveau descripteur et monte un nouveau rendez-vous à chaque essai. Mesures sur 10 redémarrages d'un pair : 10/10 de cette façon ; 18/20 avec une poignée `isolated_client()` neuve par redémarrage, car une tentative bloquée bloque les essais suivants de la même isolation ; 4/10 en gardant l'état, arti envoyant alors ses flux sur le circuit de rendez-vous mort. Le délai par essai (60 s au spike) est à régler au plan 2.
- **Joignabilité** : l'état `Running` d'arti peut arriver plusieurs minutes après que le service est joignable (184 s contre 31 s pour le premier hôte du spike) ; il ne sert pas d'indicateur pour l'interface.
- **Ponts** : arti lance lyrebird (Go, livré avec l'app, à côté de l'exécutable) pour obfs4, Snowflake et WebTunnel, uniquement si l'utilisateur active les ponts.
  - Ponts intégrés à l'app ou collés par l'utilisateur. Pas de récupération automatique (Moat) dans le MVP.
  - Si lyrebird manque, l'app le dit clairement au lieu de laisser arti bloqué à 0 %. Au spike, sans lyrebird, arti ne s'est pas rabattu sur une connexion directe (un essai de 60 s, resté bloqué à 0 %) ; à revérifier avec lyrebird, en contrôlant que les connexions ne vont qu'aux adresses IP des ponts.
  - Snowflake et WebTunnel font par conception du trafic hors de Tor pour atteindre le pont. L'interface le signale, et le test de capture réseau ne l'autorise que lorsqu'ils sont actifs.
- Organisation des services onion : [ADR 0011](0011-services-onion-par-utilisateur.md).

## Critères du spike et résultats (Windows, 19/12/2026)

- Hébergement onion fiable, avec « restricted discovery » : **oui sous Windows** (service joignable, 10 redémarrages sur 10 en moins de 2 min avec un nouveau groupe d'isolation à chaque essai, P50 de 2,7 s au rang le plus proche, « restricted discovery » publiée jusqu'à 365 clés). Linux et macOS : non vérifiés.
- Latence et débit mesurés : aller-retour de 1 Ko en 241 à 513 ms (P50) et 304 à 549 ms (P95) ; environ 800 Kio/s en envoi et 1 000 Kio/s en réception sur 1 Mo ; démarrage à froid 1,7 à 4,9 s, à chaud 0,76 s.
- Connexions onion simultanées : 100 flux entrants tenus en même temps par un service.
- Ponts fonctionnels avec lyrebird : **non vérifié**, en attente de l'accord du porteur pour récupérer lyrebird. Le chemin de configuration est écrit et échoue proprement sans le binaire.
- Aucune fuite : toutes les connexions observées vont vers des relais Tor, aucun appel au résolveur DNS du système (relevé sans droits administrateur, capture pktmon à faire).

## Conséquences

- Aucun appel réseau direct hors du module de transport (règle dans `CLAUDE.md`).
- Changer de moteur Tor ne touche pas au reste du code.
- lyrebird est la seule exception au « tout en Rust ».
- La « restricted discovery » et l'ajout de clés côté client sont encore des API expérimentales d'arti-client (fonctionnalités `restricted-discovery` et `experimental-api`) : le trait les isole, et chaque montée de version d'arti repasse les tests du transport.
- arti apporte `rsa` 0.9.10 (avis RUSTSEC-2023-0071, sans effet pour un usage en vérification de signature) : à justifier dans `deny.toml` quand arti entrera dans le workspace.
