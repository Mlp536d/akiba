# 0002 - Transport Tor : arti, derrière une abstraction

- **Date** : 18/12/2026, mise à jour le 19/12/2026 après le spike Tor le 23/12/2026 (plan 2, tâche 12 : transport arti) et le 24/12/2026 (plan 2, tâche 19 : ponts avec le vrai lyrebird), puis le 25/12/2026 (lyrebird lancé par Akiba, sans console)
- **Statut** : acceptée (décision du porteur : approche « tout en Rust »). Le spike de la phase 0 ([rapport](../spikes/tor.md)) confirme l'hébergement onion avec arti **sous Windows** ; Linux et macOS restent à vérifier. L'amorçage par les ponts obfs4 et Snowflake est vérifié sous Windows le 24/12/2026 ; les connexions pendant cet amorçage sont capturées dans l'application le 25/12/2026. Le Tor en C n'est qu'un plan B si ces vérifications échouent.

## Contexte

Chaque membre est joignable par un service onion, ce qui suppose de **l'héberger** et pas seulement de s'y connecter.

- **arti**, la réimplémentation de Tor en Rust, s'embarque dans le binaire. Il protège les services onion avec les vanguards depuis la version 1.2.2 (juillet 2024). En revanche, au relevé du 18/12/2026, aucune version jusqu'à la 2.5.1 (août 2026) ne déclarait l'hébergement onion prêt pour la production ; les versions suivantes n'ont pas été revérifiées (le spike utilise la bibliothèque arti-client 0.49.0, publiée le 01/12/2026).
- **Le Tor de référence en C** est mûr, mais il faut l'embarquer et le piloter sur 3 OS.

## Décision

- **arti** (`arti-client`, `tor-hsservice`, version 0.49.0 au spike) derrière une **abstraction mince : un trait maison** du module de transport, écrit directement sur `arti-client`.
  - La bibliothèque `tor-interface` (Blueprint for Free Speech) est **écartée** : elle fige arti-client 0.33.0 (août 2025), ne compile plus avec Rust 1.100 (dépendance `domain` bornée à 0.10.0), traîne 6 vulnérabilités connues, n'offre pas les ponts en mode arti, et fait passer chaque flux par une socket TCP locale.
- **Vanguards** : mode « lite » pour les utilisateurs, « full » pour les nœuds d'amorçage. Le mode est fixé explicitement dans la configuration d'arti.
- **Reconnexion** : chaque nouvel essai vers un pair, après un échec ou un délai dépassé, part dans un nouveau groupe d'isolation (`StreamPrefs::new_isolation_group()`), sur la même instance arti. Les journaux du spike montrent qu'arti télécharge alors un nouveau descripteur et monte un nouveau rendez-vous à chaque essai. Mesures sur 10 redémarrages d'un pair : 10/10 de cette façon ; 18/20 avec une poignée `isolated_client()` neuve par redémarrage, car une tentative bloquée bloque les essais suivants de la même isolation ; 4/10 en gardant l'état, arti envoyant alors ses flux sur le circuit de rendez-vous mort. Délai par essai retenu : **20 s** (voir « Mesures du transport »).
- **Délai de construction des circuits** : plancher de 1,5 s (`cbtmintimeout`, 10 ms par défaut). arti apprend ce délai des circuits réussis ; sur une connexion rapide il est descendu à 181 ms, et presque tous les circuits vers les services onion étaient alors abandonnés, pendant plusieurs minutes.
- **Clés** : magasin de clés d'arti **éphémère**, en mémoire. Les clés durables sont dans la base chiffrée et données à arti à chaque démarrage. Conséquence : les points d'introduction changent à chaque redémarrage, et un pair qui a l'ancien descripteur attend la publication du nouveau (10 à 40 s mesurées).
- **Disque** : arti ne garde dans `<profil>/tor/` que ses gardes, ses délais mesurés et l'annuaire du réseau. Ses dossiers de services portent un simple numéro (jamais l'adresse) et sont effacés à chaque démarrage.
- **TLS** : `rustls` avec le moteur `ring`, pour ne pas dépendre de l'OpenSSL du système. rustls marque `ring` déprécié, faute d'échange de clés post-quantique ; TLS ne protège ici que le lien vers le premier relais, les messages gardent X-Wing. aws-lc-rs (C, CMake), que recommande arti, reste possible en changeant une ligne.
- **Un flux par circuit** : un service donne un seul flux par circuit de rendez-vous, pour toute la vie du circuit. Un contact retiré ne peut rien rouvrir sur un circuit déjà établi. S'il a gardé l'ancien descripteur, il peut encore joindre le service tant que les points d'introduction n'ont pas changé : c'est la session qui le refuse, après l'avoir authentifié. 512 circuits au plus par service.
- **Liste des clés autorisées, publiée à nouveau après chaque changement** : au bout de 125 s, puis de 310 s. arti 0.49 peut perdre un changement (`tor-hsservice`, `publish/reactor.rs`, leur TODO #1098). Si un envoi commencé avant le changement se termine après, arti croit les répertoires à jour, et la nouvelle liste ne part qu'une à deux heures plus tard. Un contact retiré gardait donc l'accès au descripteur, et un nouveau contact ne pouvait pas nous joindre. arti ignore une configuration identique : les noms internes des clés changent donc à chaque envoi. 125 s dépasse deux fois la minute qu'arti attend entre deux envois ; 310 s dépasse les 5 minutes qu'il laisse à un envoi. Coût : deux publications de plus par changement. À revoir à chaque mise à jour d'arti.
- **Joignabilité** : une sonde de l'application se connecte au service par Tor ([ADR 0011](0011-services-onion-par-utilisateur.md)). L'état `Running` d'arti peut arriver plusieurs minutes après que le service est joignable (184 s contre 31 s pour le premier hôte du spike) ; il ne sert pas d'indicateur pour l'interface.
- **Ponts** : Akiba lance lyrebird (Go, livré avec l'app, à côté de l'exécutable) pour obfs4, Snowflake et WebTunnel, uniquement si l'utilisateur active les ponts, et le donne à arti comme transport non géré.
  - **Pourquoi pas arti** (décision du porteur, 25/12/2026, solution A) : arti 0.49 lance le programme d'un transport géré sans `CREATE_NO_WINDOW`. L'application compilée en mode release n'a pas de console (`windows_subsystem = "windows"`), donc Windows en ouvre une pour lyrebird, et la fermer coupe les ponts.
  - `crates/akiba-tor/src/lyrebird.rs` lance lyrebird avec `CREATE_NO_WINDOW` (option de `tokio::process`, sans `unsafe` ni nouvelle dépendance), sa sortie d'erreur jetée, et parle le côté client de la spécification pt-spec de Tor : `TOR_PT_MANAGED_TRANSPORT_VER=1`, `TOR_PT_CLIENT_TRANSPORTS` (une seule sorte), `TOR_PT_STATE_LOCATION` (le même dossier qu'arti lui donnait, `<profil>/tor/state/pt_state/lyrebird`), `TOR_PT_EXIT_ON_STDIN_CLOSE=1` avec l'entrée standard gardée ouverte : lyrebird s'arrête si Akiba meurt. Les variables `TOR_PT_*` héritées sont retirées.
  - Ce que lyrebird écrit est traité comme non fiable : lignes de 1 024 octets au plus, 64 lignes au plus jusqu'à `CMETHODS DONE`, 30 s au plus, `VERSION-ERROR`, `ENV-ERROR` et `CMETHOD-ERROR` arrêtent tout, seule une adresse SOCKS 5 en boucle locale est acceptée. Rien de ce qu'il écrit ne va dans les journaux : seulement la cause, en mots d'Akiba.
  - arti joint lyrebird par un relais local (`127.0.0.1`, port choisi par le système) qui passe les octets tels quels. L'adresse donnée à arti (`proxy_addr`) ne change donc pas quand lyrebird est relancé. Les paramètres des ponts passent dans la négociation SOCKS 5, comme pour un transport géré (vérifié dans le code d'arti et par un test).
  - **Si lyrebird meurt** : il est relancé, après 1, 2, 4 puis 8 s, soit 4 relances de suite au plus ; une session de plus de 60 s remet le compte à zéro. Ensuite Akiba abandonne : l'avancement de Tor affiche « lyrebird ended » (ou une autre cause), l'interface propose alors de choisir des ponts, et un nouveau choix relance lyrebird. Jamais de repli direct. lyrebird est tué quand les ponts changent, sont retirés, ou quand le transport se ferme.
  - Le relais ajoute un saut local par connexion à un pont : négligeable devant Tor.
  - Ponts intégrés à l'app ou collés par l'utilisateur. Pas de récupération automatique (Moat) dans le MVP.
  - Si lyrebird manque, l'app le dit clairement au lieu de laisser arti bloqué à 0 %. Au spike, sans lyrebird, arti ne s'est pas rabattu sur une connexion directe (un essai de 60 s, resté bloqué à 0 %) ; à revérifier avec lyrebird, en contrôlant que les connexions ne vont qu'aux adresses IP des ponts.
  - **Demander d'abord** (décision du porteur, 23/12/2026) : au premier lancement, l'app demande « direct ou pont » avant toute connexion à Tor, et garde la réponse dans le profil. Avant, elle essayait d'abord Tor directement, ce que le fournisseur d'accès pouvait voir.
  - **Jamais de repli direct** : avec des ponts, l'app ne joint aucun relais directement, dès la première connexion. Si les ponts gardés dans le profil sont illisibles ou si lyrebird manque, elle le dit et attend un choix.
  - Les ponts se changent pendant que Tor tourne, sans fermer le profil. Une seule sorte à la fois : une ligne d'une autre sorte est refusée, sinon l'avertissement affiché serait faux.
  - Le choix est gardé chiffré dans le profil. Mais arti écrit en clair, dans `<profil>/tor/`, l'adresse des ponts utilisés, comme celle de ses gardes : la saisie du disque les montre.
  - Snowflake et WebTunnel font par conception du trafic hors de Tor pour atteindre le pont. L'interface le signale, et le test de capture réseau ne l'autorise que lorsqu'ils sont actifs.
- Organisation des services onion : [ADR 0011](0011-services-onion-par-utilisateur.md).

## Critères du spike et résultats (Windows, 19/12/2026)

- Hébergement onion fiable, avec « restricted discovery » : **oui sous Windows** (service joignable, 10 redémarrages sur 10 en moins de 2 min avec un nouveau groupe d'isolation à chaque essai, P50 de 2,7 s au rang le plus proche, « restricted discovery » publiée jusqu'à 365 clés). Linux et macOS : non vérifiés.
- Latence et débit mesurés : aller-retour de 1 Ko en 241 à 513 ms (P50) et 304 à 549 ms (P95) ; environ 800 Kio/s en envoi et 1 000 Kio/s en réception sur 1 Mo ; démarrage à froid 1,7 à 4,9 s, à chaud 0,76 s.
- Connexions onion simultanées : 100 flux entrants tenus en même temps par un service.
- Ponts fonctionnels avec lyrebird : **vérifié** le 24/12/2026 pour obfs4 et Snowflake. lyrebird 0.10.0 (Tor Expert Bundle 16.0.4, signature vérifiée par le porteur, 18,2 Mo) ; amorçage complet depuis un dossier neuf en 13 s par obfs4 et 33 s par Snowflake, compilation comprise. Les ponts intégrés sont ceux du `pt_config.json` de ce bundle : 7 obfs4 et 2 Snowflake. Il n'en donne aucun en WebTunnel, qui reste possible avec des ponts collés.
  - Déjà vérifié le 23/12/2026 avec un faux lyrebird : arti le lance, lui confie les ponts des trois sortes, en change en marche, et ne joint alors aucun relais directement.
  - **Mesuré** le 25/12/2026 avec le vrai lyrebird, dans l'application : obfs4 ne joint que les 7 adresses des ponts, sans aucune requête DNS ; Snowflake joint le CDN du courtier, des serveurs STUN et des pairs WebRTC, et demande au résolveur DNS du système les noms des façades et des 8 serveurs STUN (le fournisseur d'accès les voit). Akiba lui-même ne parle qu'à lyrebird, en local. Sous Windows, une console noire s'ouvrait (vu par le porteur le 25/12/2026) : arti 0.49 (`tor-ptmgr`, `ipc.rs`) lance lyrebird sans `CREATE_NO_WINDOW`, et l'application compilée en mode release n'a pas de console à lui prêter. La fermer coupait les ponts. Corrigé le 25/12/2026 : Akiba lance lyrebird lui-même (voir plus haut) ; les deux tests ignorés repassent avec le vrai lyrebird, et une nouvelle capture de l'application en mode release (25/12/2026) ne montre aucune fenêtre, les mêmes destinations qu'avant, et un seul processus lyrebird par passage.
  - Les lignes intégrées sont à reprendre quand Tor Browser les change. Un choix de ponts intégrés n'est gardé dans le profil que par sa sorte : la mise à jour d'Akiba suffit.
- Aucune fuite : toutes les connexions observées vont vers des relais Tor, aucun appel au résolveur DNS du système ; confirmé par une capture complète le 23/12/2026 ([rapport](../spikes/tor.md)), puis sur l'application le 25/12/2026.

## Mesures du transport (Windows, 23/12/2026)

Tests de `crates/akiba-tor/tests/arti.rs` sur le vrai réseau Tor, essais de 20 s chacun dans son groupe d'isolation :

| Mesure | Résultat |
|---|---|
| 10 redémarrages d'un service restreint, sans plancher de circuit | 9 sur 10 (3,8 à 41 s) avec dépendances optimisées ; 4 sur 8 puis arrêt à 15 min sans optimisation |
| Les mêmes, avec le plancher de 1,5 s | **20 sur 20**, 4,8 à 39,3 s (deux séries) |
| Premier accès à un nouveau service | 3 à 25 s |
| Clé ajoutée à un service en marche | utilisable après 76 à 79 s (arti publie au plus une fois par minute) |
| Clé retirée | nouvel accès refusé après 66 à 150 s |
| Clé ajoutée ou retirée peu après un autre changement, avant le renvoi automatique | changement perdu 3 fois sur 10 |
| Clé ajoutée ou retirée pendant un envoi, avec le renvoi automatique | **8 sur 8** : 4 ajouts en 63 à 129 s, 4 retraits en 134 à 138 s ; perte, au moins partielle, vue dans les journaux d'arti puis rattrapée à 125 s pour un ajout et les 4 retraits |
| Descripteur de 150 clés | publié, accès avec la clé, refus sans |
| Descripteur de 375 clés | refusé par arti, signalé par la couche `problems` |
| Refus HTTP 400 par des répertoires | aucun dans la plupart des séries ; vus dans une seule, pendant un redémarrage |
| Deux applications complètes : phrase, codes, contact, un message dans chaque sens | réussi en 139 à 154 s |

**Linux et macOS** : `.github/workflows/tor.yml`, lancé deux fois le 23/12/2026. Les deux applications complètes ont réussi les deux fois sur les trois systèmes (contacts en 146 à 289 s). Avec le renvoi automatique, clé ajoutée en 66 à 76 s et retirée en 65 à 138 s sur les trois. Un test, celui du flux unique par circuit, a échoué une fois sous Windows puis une fois sous macOS : ouverture de connexion trop lente sous macOS ; cause non prouvée sous Windows. Il change maintenant de circuit, comme l'application.

## Conséquences

- Écarts au « tout en Rust » imposés par arti : SQLite (C) pour son cache, `ring` (C et assembleur) pour TLS.

- Aucun appel réseau direct hors du module de transport (règle dans `CLAUDE.md`).
- Changer de moteur Tor ne touche pas au reste du code.
- lyrebird est la seule exception au « tout en Rust ».
- La « restricted discovery » et l'ajout de clés côté client sont encore des API expérimentales d'arti-client (fonctionnalités `restricted-discovery` et `experimental-api`) : le trait les isole, et chaque montée de version d'arti repasse les tests du transport.
- arti apporte `rsa` 0.9.10 (avis RUSTSEC-2023-0071, sans effet pour un usage en vérification de signature) : justifié dans `deny.toml`.
