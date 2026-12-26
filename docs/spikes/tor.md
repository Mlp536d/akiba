# Spike Tor - hébergement onion avec arti

- **Date** : 19/12/2026
- **Plan** : plan 0, tâche 1 (ADR 0002 et 0011)
- **Code** : `spikes/tor-onion/` (programme `spike-tor`), `spikes/tor-onion/tor-interface-check/` (programme `ti-check`), scripts de capture dans `spikes/tor-onion/scripts/`
- **Machine** : PC de développement sous Windows 11 Pro (10.0.26300), 16 cœurs, connexion directe à Internet, sans droits administrateur
- **Conclusion** : critère de succès atteint sous Windows, à une condition côté client (chaque nouvel essai dans un nouveau groupe d'isolation, voir « Redémarrages »). Linux et macOS non vérifiés. On garde arti derrière un **trait maison** ; `tor-interface` est écarté.

## Versions

| Élément | Version |
|---|---|
| Rust | 1.100.1 (`rust-toolchain.toml` du dépôt) pour `spike-tor` ; 1.85.0 pour `ti-check` (voir étape 7) |
| arti-client, tor-hsservice, tor-hscrypto, tor-llcrypto, tor-cell, tor-proto, tor-keymgr, tor-config, tor-guardmgr, tor-rtcompat | 0.49.0 (arti-client publié le 01/12/2026) |
| safelog | 0.10.2 |
| tokio | 1.54.2 |
| futures | 0.3.34 |
| clap | 4.6.10 |
| anyhow | 1.0.105 |
| data-encoding | 2.11.1 |
| tracing-subscriber | 0.3.24 |
| tor-interface (étape 7) | 0.6.8, qui impose arti-client 0.33.0 (publié le 05/08/2025) |

Fonctionnalités d'arti-client activées : `onion-service-client`, `onion-service-service`, `experimental-api`, `restricted-discovery`, `vanguards`, `pt-client`, `bridge-client`, `static-sqlite` (SQLite embarqué, nécessaire pour lier sous Windows).

## Le programme

`spike-tor` embarque arti dans le processus. Chaque instance a son propre dossier d'état et de cache (`--data-dir`, sous `spikes/tor-onion/run/`, ignoré par git). Sous-commandes :

- `bootstrap` : démarre arti et affiche le temps jusqu'à « bootstrapped » ;
- `host [--restricted N] [--nickname n] [--key-out f]` : publie un service onion, vanguards en mode « lite » (fixé explicitement dans la configuration), affiche l'adresse, renvoie chaque ligne reçue précédée de l'heure de réception. Avec `--restricted N`, génère N clés client x25519, active la « restricted discovery » et écrit la première clé dans `client-key.txt` (format C Tor `<adresse>:descriptor:x25519:<secret base32>`) ;
- `ping <adresse> [--count 100] [--size 1024] [--client-key f] [--parallel N] [--hold-secs s]` : mesure l'aller-retour (P50, P95, max ; centiles au rang le plus proche). `--parallel N` ouvre N connexions simultanées, chacune sur son propre circuit (isolation par flux), puis vérifie qu'elles répondent encore après `--hold-secs` ;
- `bulk <adresse> --bytes 1048576` : envoie N octets, attend l'accusé, puis reçoit N octets ; mesure les deux sens ;
- `restarts --runs 10` : relance un `host` en processus fils et mesure le temps jusqu'au premier aller-retour réussi ; `--fresh-identity` crée un nouveau service à chaque essai (mesure de la publication), `--fresh-client` donne au client une poignée `isolated_client()` neuve à chaque redémarrage, `--new-group` met chaque essai dans un nouveau groupe d'isolation ;
- `rd-sweep --sizes 50,100,...` : pour chaque N, lance un `host --restricted N`, essaie un client sans clé puis un client avec la première clé ;
- options globales `--bridges obfs4|snowflake`, `--pt-dir`, `--no-pt-precheck` pour les ponts (étape 4).

Le service ne journalise jamais le contenu des messages, seulement des compteurs.

Construction : `cd spikes/tor-onion && cargo build --release` (2 min 32 s la première fois, binaire de 19,9 Mo). `cargo clippy --all-targets -- -D warnings` et `cargo fmt --check` passent. Aucun `unsafe`.

## Étape 2 - Mesures sous Windows

Deux instances sur le même PC (dossiers d'état et de cache séparés : `run/host` pour le service, `run/client` ou `run/orch` pour le client). Toutes les commandes sont lancées depuis `spikes/tor-onion` avec `E=target/release/spike-tor.exe`. Les journaux `run/*.log` cités dans ce rapport sont des fichiers locaux, ignorés par git : ils ne sont pas dans le dépôt.

| Mesure | Valeur |
|---|---|
| Démarrage à froid (premier lancement) jusqu'à « bootstrapped » | 1,7 s / 2,5 s / 4,9 s sur 3 lancements avec un dossier vide |
| Démarrage à chaud | 0,76 s (3 lancements : 756, 756, 763 ms) |
| Publication du service jusqu'à la première connexion réussie | médiane 5,6 s, de 1,7 s à 46,9 s sur 5 nouveaux services (lancement du service jusqu'au premier flux reçu) |
| Aller-retour 1 Ko, P50 / P95 / max sur 100 messages | 513 / 549 / 757 ms (1re série) ; 266 / 304 / 612 ms (2e) ; 241 / 446 / 527 ms (3e) |
| Débit sur 1 Mo | médiane 807 Kio/s en envoi et 994 Kio/s en réception sur 9 transferts (de 57 à 1 039 Kio/s en envoi, de 156 à 1 218 Kio/s en réception) ; 1 transfert sur 10 n'a pas pu se connecter en 60 s |
| Connexions entrantes simultanées tenues (10, 50, 100) | 10 : 10/10 ; 50 : 50/50 ; 100 : 100 connectées, 99 encore actives après 30 s (pic côté service : 100 flux ouverts en même temps) |
| Redémarrages réussis sur 10 (service joignable en moins de 2 min) | 10/10 avec un nouveau groupe d'isolation à chaque essai (P50 de 2,7 s au rang le plus proche, max 64,2 s) ; 18/20 sur deux séries avec une poignée `isolated_client()` neuve à chaque redémarrage ; 4/10 si le client garde son état (voir ci-dessous) |

### Détail et commandes

**Démarrage à froid** : `rm -rf run/cold-$i; $E --data-dir run/cold-$i bootstrap` pour i = 1, 2, 3 (résultats `RESULT bootstrap_ms=1736`, `2496`, `4924`). Le cache fait ensuite 11 Mo (consensus microdesc et microdescripteurs). **À chaud** : `$E --data-dir run/cold-1 bootstrap` trois fois (756, 756, 763 ms). Sur les 71 démarrages relevés pendant les étapes suivantes (hôtes et clients), la plupart prennent 0,78 à 0,9 s ; 12 prennent de 1 à 3,9 s, surtout les premiers lancements d'un dossier neuf ou peu rempli.

**Publication** : `$E --data-dir run/orch restarts --runs 5 --fresh-identity --host-dir run/host --deadline-secs 300`. Chaque essai crée un service neuf (nouveau surnom, donc nouvelle adresse) dans une instance au cache chaud ; le client, déjà amorcé, réessaie toutes les 2 s. Lancement du service jusqu'au premier flux reçu : 5 870, 5 617, 46 945, 1 695, 2 064 ms. Vu du client (du lancement du processus jusqu'au premier écho) : 7 040, 6 838, 48 195, 2 881, 3 142 ms. Les premiers échecs du client sont « Onion Service not found » (descripteur pas encore publié).

Remarque : l'état du service rapporté par arti (`status().state()`) reste longtemps à `Bootstrapping` alors que le service est déjà joignable (premier hôte : `Running` au bout de 184 s, premier flux reçu à 31 s). Cet état n'est donc pas un bon indicateur de joignabilité.

**Aller-retour** : `$E --data-dir run/client ping <adresse> --count 100 --size 1024 --retry-secs 180 --connect-timeout 60`, trois fois. Connexion : 2,1 s (1 essai), 8,6 s (3 essais), 11,2 s (4 essais). Les essais ratés échouent avec « Unable to download hidden service descriptor ».

**Débit** : `$E --data-dir run/client bulk <adresse> --bytes 1048576 --connect-timeout 60 --retry-secs 60`, dix fois. Envoi en Kio/s : 653,9 ; 57,0 ; 1 038,9 ; 806,6 ; 886,8 ; 847,8 ; 698,0 ; 850,1 ; 700,7. Réception : 1 093,4 ; 156,1 ; 1 217,9 ; 835,9 ; 1 116,4 ; 810,7 ; 825,5 ; 1 025,4 ; 994,1. Le transfert lent (57 et 156 Kio/s) tombe sur un mauvais circuit. Le dixième a échoué : « connection attempt timed out after 60 s ».

**Connexions simultanées** : service lancé seul (`$E --data-dir run/host host --nickname spike`), puis `$E --data-dir run/client ping <adresse> --parallel N --count 5 --size 1024 --hold-secs 30 --retry-secs 120` (240 pour N = 100). Chaque connexion a son propre circuit de rendez-vous.

| N | Connectées | Écho complet et vivantes après 30 s | Essais de connexion | Connexion P50 / P95 / max | Aller-retour pendant la charge P50 / P95 / max | Pic côté service |
|---|---|---|---|---|---|---|
| 10 | 10 | 10 | 15 | 8,0 / 14,0 / 14,0 s | 170 / 470 / 529 ms | 11 (10 + une connexion restée ouverte d'un test précédent) |
| 50 | 50 | 50 | 218 | 12,3 / 49,9 / 70,0 s | 197 / 389 / 521 ms | 50 |
| 100 | 100 | 99 (1 « Stream not connected ») | 128 | 6,4 / 21,2 / 66,8 s | 214 / 440 / 915 ms | 100 |

Le service tient 100 flux simultanés sans erreur de son côté. Les nombreux essais viennent du client : un seul processus qui ouvre 50 ou 100 circuits isolés télécharge le descripteur 50 ou 100 fois, et beaucoup de ces téléchargements échouent (« Unable to download hidden service descriptor »), avec l'avertissement « Too many preemptive onion service circuits failed ». Dans Akiba, ces connexions viendront de pairs différents.

**Redémarrages** : l'hôte (identité persistante `spike` dans `run/host`) est tué (arrêt brutal du processus), on attend 5 s, on le relance ; le client, déjà amorcé, essaie de le joindre pendant 120 s au plus.

Trois façons de réessayer côté client, chacune sur 10 redémarrages. Le client garde la même instance arti (un seul `TorClient`) pendant toute la série ; seule change la façon d'isoler les connexions vers le service.

| Mode | Commande | Joignables en moins de 2 min | Temps jusqu'au premier écho (lancement de l'hôte compris) |
|---|---|---|---|
| Même état d'un redémarrage à l'autre, même isolation pour tous les essais | `restarts --runs 10` | **4/10** | 2,4 s ; 43,2 s ; 107,8 s ; 110,3 s, et 6 échecs |
| Poignée `TorClient::isolated_client()` neuve à chaque redémarrage, réutilisée pour les essais d'un même redémarrage | `restarts --runs 10 --fresh-client` | **10/10** (1re série), **8/10** (2e série, avec journaux) : **18/20** | 1re série : P50 (rang le plus proche) 6,4 s, max 13,6 s ; 2e série : 2,2 à 3,4 s pour 7 redémarrages, 42,2 s pour 1 |
| Nouveau groupe d'isolation à **chaque essai** (`StreamPrefs::new_isolation_group()`), même poignée | `restarts --runs 10 --new-group` | **10/10** | 1,9 à 3,3 s pour 8 redémarrages, 43,0 s et 64,2 s pour 2 (P50 de 2,7 s au rang le plus proche) |

Toutes les séries : `$E --data-dir <dossier client> restarts --runs 10 --host-dir run/host --deadline-secs 120 --pause-secs 5 [--fresh-client | --new-group] --attempt-timeout 60` ; un essai dure 60 s au plus et on réessaie 2 s après un échec. Les deux dernières séries ont tourné l'une après l'autre avec les journaux du client en trace (`RUST_LOG=warn,tor_hsclient=trace`, fichiers `run/restarts-newgroup.log` et `run/restarts-fresh2.log`) ; la série à état conservé avait les journaux en debug seulement (`restarts --runs 4`, `run/restarts-diag.log`), ce qui ne montre pas les téléchargements de descripteur réussis.

Ce que montrent les journaux :

- **Même état conservé** (debug) : pour les redémarrages qui échouent, aucune nouvelle mise en place de point de rendez-vous (« setting up rendezvous point ») n'apparaît, et chaque essai finit par « Timed out while waiting for answer from exit », l'erreur d'un flux envoyé sur un circuit déjà ouvert. Le client envoie donc ses flux sur le circuit de rendez-vous de la session précédente, mort. Les téléchargements de descripteur n'étant journalisés qu'en trace, on ne peut pas dire s'il en a refait.
- **Nouveau groupe à chaque essai** (trace) : 11 essais en tout, 11 jetons d'isolation distincts sous le même propriétaire, **11 téléchargements de descripteur** (« HS desc fetch ») et 12 mises en place de point de rendez-vous. Chaque essai repart donc d'un état neuf : nouveau descripteur, nouveau circuit de rendez-vous. Les deux essais lents : au 2e redémarrage, le premier point d'introduction répond « NOT_RECOGNIZED » (sans doute un descripteur encore à jour de l'instance précédente), arti refait un rendez-vous, puis la construction du circuit vers le point d'introduction suivant prend 40 s ; au 4e, le premier essai envoie son introduction, qui est acceptée, mais le rendez-vous n'aboutit jamais (« awaiting rendezvous completion » sans suite pendant 60 s) ; l'essai suivant, dans un nouveau groupe, télécharge un descripteur et passe tout de suite.
- **Poignée neuve à chaque redémarrage** (trace) : 10 poignées (10 jetons propriétaires distincts), un téléchargement de descripteur au premier essai de chaque redémarrage (10 en tout). Les 2 échecs (4e et 5e redémarrages) ont la même cause que l'essai bloqué ci-dessus : introduction acceptée, rendez-vous jamais terminé. Mais le deuxième essai, sur la même poignée, ne télécharge rien et ne refait aucun rendez-vous : il attend la même tentative bloquée et expire à son tour. Les deux redémarrages sont perdus.

Conséquence pour le plan 2 : le module de transport doit mettre **chaque nouvel essai** vers un pair (après un échec ou un délai dépassé) dans un nouveau groupe d'isolation (`StreamPrefs::new_isolation_group()`), sur la même instance arti. C'est la façon qui a donné 10/10 et dont les journaux montrent un descripteur et un rendez-vous neufs à chaque essai. Une poignée neuve par redémarrage ne suffit pas : une tentative bloquée bloque tous les essais de la même isolation. Le délai par essai reste à régler (60 s ici : les deux essais bloqués ont coûté 60 s chacun) ; un délai plus court, de l'ordre de 15 à 20 s, est à valider au plan 2.

**Rejets de descripteur** : certains HSDirs ont refusé nos dépôts de descripteur avec « HTTP status code 400: Invalid HS descriptor. Rejected. », qu'arti signale comme un bogue possible, chez lui ou chez le relais. Le premier hôte en a reçu 4 en 2 minutes (l'état du service a affiché un moment 4 refus de ce type sur 8 tentatives vers un même HSDir, les 4 autres en échec de circuit) ; les 14 hôtes de `restarts` dont le journal est conservé (série `--fresh-client` et série de diagnostic, chaque série écrasant les journaux de la précédente) n'en ont reçu aucun ; parmi les hôtes de l'étape 3, celui à 300 clés en a reçu 11, celui à 390 clés 6, celui à 360 clés 1. Les autres HSDirs ont accepté et les services sont restés joignables. Les gros descripteurs semblent plus souvent refusés, sans qu'on puisse l'affirmer sur si peu d'essais.

## Étape 3 - « Restricted discovery »

Deux méthodes :

- **Balayage avec clients** : `$E --data-dir run/sweep rd-sweep --sizes 50,100,200,400,800 --host-dir run/host --publish-wait-secs 30`, puis cinq séries d'affinage avec un autre dossier d'hôte (`--host-dir run/host3`, dossiers `run/sweep2` à `run/sweep6`). Pour chaque N : un hôte neuf avec N clés ; on attend que son état passe à `Running` (30 s au plus) ; un client qui n'a jamais eu de clé essaie une fois pendant 90 s (`ping --count 3`) ; puis un client avec la première clé essaie pendant 180 s (`ping --count 5 --client-key ... --retry-secs 180`).
- **Taille du descripteur complet** : cinq hôtes lancés en même temps pendant 130 s, sans client, avec les journaux de publication (`RUST_LOG=warn,tor_hsservice::ipt_mgr=debug,tor_hsservice::publish=debug $E --data-dir run/lim-N host --restricted N`, N = 340, 355, 365, 375, 390). On lit si le descripteur avec les 3 points d'introduction est déposé (« descriptor uploaded successfully to 8/8 HSDirs ») ou refusé (« HsDesc was too large »).

Balayage avec clients :

| N | Essais | Client avec la clé (durée du `ping`, amorçage compris) | Client sans clé |
|---|---|---|---|
| 50 | 1 | joint, 7,0 s | refusé (« required authentication ») |
| 100 | 1 | joint, 3,6 s | refusé (« required authentication ») |
| 200 | 1 | joint, 5,4 s | refusé (« required authentication ») |
| 250 | 1 | joint, 6,7 s | refusé (« required authentication ») |
| 300 | 1 | joint, 4,5 s | refusé (délai de 90 s dépassé) |
| 350 | 1 | joint, 5,8 s | refusé (« required authentication ») |
| 360 | 1 | joint, 10,1 s | refusé (« required authentication ») |
| 365 | 1 | joint, 8,7 s | refusé (« required authentication ») |
| 375 | 2 | 1er essai : injoignable en 180 s ; 2e : joint, 7,2 s | refusé (« not found » puis « required authentication ») |
| 390 | 3 | joint 2 fois (8,4 s et 26,5 s), injoignable 1 fois | refusé (« required authentication » ou « not found ») |
| 400 | 2 | injoignable en 180 s | refusé (« not found ») |
| 800 | 1 | injoignable en 180 s | refusé (« not found ») |

Descripteur complet (3 points d'introduction) :

| N | Résultat |
|---|---|
| 340 | déposé (8/8 HSDirs) |
| 355 | déposé (8/8) |
| 365 | déposé (8/8) |
| 375 | refusé, « HsDesc was too large » (et dans la série `run/sweep3`) |
| 390 | refusé (et dans la série `run/sweep6`) |

**Plus grand N publié de façon durable : 365** (avec 3 points d'introduction, le nombre par défaut). 375 et au-delà : le descripteur complet est refusé.

Entre 375 et 390 environ, les résultats du balayage semblent contradictoires, et les journaux l'expliquent : arti publie d'abord un descripteur provisoire avec les points d'introduction déjà prêts (« 1 good IPTs, < target 3, publishing what we have »), puis le descripteur complet quand les 3 sont prêts, au plus une fois par minute. Avec 1 ou 2 points d'introduction, le descripteur provisoire tient sous la limite, il est déposé et le service est joignable ; le descripteur complet, lui, est refusé ensuite (série `run/sweep3`, 390 clés : joint, puis « HsDesc was too large » 81 s après le lancement). Le service reste alors sur un descripteur provisoire qu'il ne peut plus mettre à jour. Non mesuré, mais attendu : dès qu'un des points d'introduction de ce descripteur disparaît, ou quand il expire (3 h), le service devient injoignable sans que rien ne le signale.

La cause est dans le code d'arti (tor-netdoc, `SUPERENCRYPTED_ALIGN`) : la couche intermédiaire du descripteur, qui contient une ligne `auth-client` de 75 octets par clé et la couche interne chiffrée (les points d'introduction), est complétée par des zéros jusqu'à un multiple de 10 Kio, et le descripteur encodé ne doit pas dépasser 50 000 octets (`HSV3MaxDescriptorSize`). La place laissée aux clés dépend donc du nombre de points d'introduction et de leur taille. arti annonce 160 clés au plus (`MAX_RESTRICTED_DISCOVERY_CLIENTS`), valeur calculée pour le pire cas de 20 points d'introduction.

Les 5 allers-retours avec la clé ont un P50 de 259 à 748 ms selon les essais : le nombre de clés ne change pas la latence une fois connecté.

- **Client sans clé** : refusé à chaque fois. Quand le descripteur est publié, l'erreur est claire et immédiate : « Onion service required authentication, but none was provided ». Quand il ne l'est pas, c'est « Onion Service not found ».
- **Au-delà de la limite**, le descripteur n'est publié nulle part et le service est injoignable, même avec la clé. arti écrit un avertissement au lancement dès 161 clés (« You have configured over 160 restricted discovery clients. Your service's descriptor is likely to exceed the 50kB limit ») et une erreur à chaque tentative de dépôt (« descriptor upload failed ... HsDesc was too large to upload: try fewer authorized clients or introduction points »). En revanche l'**état du service** (`status_events()`) ne le dit pas : il reste `Bootstrapping` sans problème signalé pendant toute la durée des essais (de 130 s à 5 min). Pour l'application, l'échec est donc silencieux : il faut compter les clés soi-même.
- Dans arti-client 0.49.0, la « restricted discovery » est encore derrière une fonctionnalité marquée expérimentale (`restricted-discovery`, qui active `__is_experimental`), et l'ajout d'une clé côté client (`insert_service_discovery_key`) demande `experimental-api`. Ces API peuvent changer sans préavis de version. La conception parlait d'une fonction stabilisée dans arti 1.7.0 (corrigée le 19/12/2026) ; dans la bibliothèque arti-client 0.49.0, elle reste marquée expérimentale.

## Étape 4 - Ponts

**Amorçage vérifié le 24/12/2026 dans l'app, avec le vrai lyrebird ; connexions capturées le 25/12/2026** (voir plus bas). Le spike lui-même n'a pas été relancé avec lyrebird : l'essai a porté sur `akiba-tor`, qui reprend son code.

lyrebird 0.10.0 vient du Tor Expert Bundle 16.0.4 (Windows x86_64), récupéré par le porteur, signature vérifiée par lui. Les lignes de ponts intégrées viennent du `pt_config.json` de ce même bundle : 7 obfs4 et 2 Snowflake, recopiées à l'identique (comparées par script). Le bundle n'a aucune ligne WebTunnel : ces ponts-là doivent être collés.

Avant lyrebird (19/12/2026), ce qui était écrit et vérifié sans lui :

- le chemin de configuration : `--bridges obfs4` ajoute 5 ponts obfs4 intégrés à Tor Browser, `--bridges snowflake` les 2 ponts Snowflake intégrés, avec un transport géré (`TransportConfigBuilder`, protocole `obfs4` ou `snowflake`, `run_on_startup`) dont le binaire est `lyrebird.exe` (Windows) ou `lyrebird` à côté de l'exécutable, ou dans `--pt-dir`. Les lignes de ponts sont analysées par arti sans erreur. Elles ont été recopiées le 19/12/2026 depuis la liste de Tor Browser (reprise dans `brave-core`, `components/tor/tor_utils.cc`) et seront à reprendre de la source officielle ;
- sans lyrebird, `spike-tor --bridges obfs4 bootstrap` s'arrête tout de suite avec un message clair : « bridges need lyrebird, not found at C:\Dev\akiba\spikes\tor-onion\target\release\lyrebird.exe (it must ship next to the executable) ». Même chose pour Snowflake ;
- sans notre vérification (`--no-pt-precheck --bootstrap-timeout 60`), arti ne plante pas et ne se rabat pas sur une connexion directe : il réessaie (« Pluggable transport error: Couldn't execute PT binary at ...lyrebird.exe: Le fichier spécifié est introuvable. (os error 2) ») et l'amorçage reste bloqué à 0 % (« Stuck at 0%: Can't bootstrap a Tor directory » pour obfs4).

| Mesure | Valeur |
|---|---|
| Amorçage par un pont obfs4 intégré | **vérifié** : `bootstrap_through_obfs4` passe, 13 s compilation comprise, dossier de données neuf (7 ponts) |
| Chemin de lyrebird | à côté de l'exécutable : `<dossier de l'exe>\lyrebird.exe` sous Windows, `lyrebird` ailleurs. Avec cargo 1.100, un binaire de test tourne depuis `target/debug/build/<crate>/<empreinte>/out/`, pas depuis `target/debug/deps/` : lyrebird doit y être copié, et l'empreinte change quand le test est recompilé autrement |
| Taille de lyrebird | 19 087 360 octets (18,2 Mo), SHA-256 `a4db7e0d98079297231b804dee9f530face815bc1127b19636a158eef77a417c` |
| Amorçage par Snowflake | **vérifié** : `bootstrap_through_snowflake` passe, 33 s compilation comprise, dossier de données neuf (2 ponts) |
| Destinations hors Tor de Snowflake | **mesuré** le 25/12/2026 (voir plus bas) ; d'après les lignes du 24/12/2026 : le courtier `https://1098762253.rsc.cdn77.org/` avec les façades `app.datapacket.com` et `www.datapacket.com`, 8 serveurs STUN (`stun.epygi.com`, `stun.uls.co.za`, `stun.voipgate.com`, `stun.mixvoip.com`, `stun.telnyx.com`, `stun.hot-chilli.net`, `stun.fitauto.ru`, `stun.m-online.net`, tous sur le port 3478), puis les pairs WebRTC donnés par le courtier. Les adresses des lignes (`192.0.2.3`, `192.0.2.4`) ne sont pas jointes : ce sont des adresses de documentation |
| obfs4 ne joint que les adresses des ponts | **vérifié** le 25/12/2026 : les 7 adresses des ponts, rien d'autre, aucune requête DNS |
| Console ouverte par lyrebird sous Windows | **oui** avant le correctif (25/12/2026, application en mode release) : arti 0.49 lance lyrebird sans `CREATE_NO_WINDOW` (`tor-ptmgr`, `ipc.rs`). Les tests ne la montrent pas : ils tournent dans une console, dont lyrebird hérite. **Corrigé** le 25/12/2026 : Akiba lance lui-même lyrebird avec `CREATE_NO_WINDOW` et le donne à arti comme transport non géré (`crates/akiba-tor/src/lyrebird.rs`, voir l'ADR 0002). **Constaté** le 25/12/2026 par le porteur, application en mode release : aucune fenêtre pendant les passages obfs4 et Snowflake |

**Dans l'app (23/12/2026)** : `crates/akiba-tor/src/bridges.rs`, testé avec un faux lyrebird qui parle à arti comme le vrai (`src/arti.rs`). Restent à faire avec le vrai : les deux tests ignorés de `crates/akiba-tor/tests/bridges.rs`, les destinations, et sous Windows vérifier que lyrebird n'ouvre pas de console (arti le lance sans l'interdire).

**Dans l'app (25/12/2026, console)** : arti ne lance plus lyrebird. `crates/akiba-tor/src/lyrebird.rs` le lance sans console, lui parle selon la spécification pt-spec de Tor (`TOR_PT_*`, lecture bornée de `VERSION`, `CMETHOD` et `CMETHODS DONE`, adresse en boucle locale exigée), et arti le joint par un relais local en transport non géré (`proxy_addr`). Les paramètres des ponts (`cert=`, `url=`, `fronts=`, `ice=`) passent toujours dans la négociation SOCKS 5 : arti traite de la même façon un transport géré ou non (`tor-ptmgr`, `lib.rs`, `ExternalProxyPlugin`), et un test le vérifie. Les deux tests ignorés de `crates/akiba-tor/tests/bridges.rs` repassent avec le vrai lyrebird. Leur durée varie beaucoup d'un essai à l'autre : pour obfs4, de 5 à 85 s avec l'ancien code (arti lance lyrebird) et de 6 à 171 s avec le nouveau, en huit essais alternés le 25/12/2026, sans écart net entre les deux. Le relais coupe l'algorithme de Nagle (`TCP_NODELAY`), comme lyrebird.

**Dans l'app (24/12/2026)** : les 9 lignes sont dans `bridges::builtin()`, et les deux tests ignorés passent avec le vrai lyrebird. Un choix de ponts intégrés n'est gardé dans le profil que par sa sorte : une mise à jour d'Akiba apporte les nouvelles lignes.

Pour finir l'étape : la capture des connexions, dans un PowerShell administrateur. Depuis le 25/12/2026, `scripts/capture-app.ps1` la fait sur la vraie application, en trois passages avec des profils neufs (direct à deux profils, puis ponts obfs4 et Snowflake intégrés), et refait au passage la capture complète de l'étape 5. `watch-conns.ps1` prend maintenant `-Names` pour surveiller le binaire de test (`bridges-*`) et `lyrebird`. Attendu : pour obfs4, aucune adresse distante en dehors des 7 adresses des ponts ; pour Snowflake, seulement le CDN du courtier, les serveurs STUN et des pairs WebRTC.

**Capture du 25/12/2026** (`scripts/capture-app.ps1`, PowerShell administrateur, carte Wi-Fi, 50 561 paquets ; les connexions de l'application Claude ouverte pendant la capture sont écartées) :

- **Sans pont** : un seul profil (kenji), sans échange de contact. Akiba joint 5 adresses, toutes dans le consensus. Aucune requête DNS, aucun point UDP, aucun module de résolution de noms chargé.
- **obfs4** : Akiba ne parle qu'à lyrebird, en local. lyrebird joint exactement les 7 adresses des ponts intégrés. Aucune requête DNS.
- **Snowflake** : Akiba ne parle qu'à lyrebird, en local. lyrebird joint le courtier par le CDN (`185.93.2.196:443`), 7 serveurs STUN (port 3478) et 18 pairs WebRTC en UDP, dont un qui porte presque tout le trafic. lyrebird charge `dnsapi.dll` et demande au résolveur DNS du système `app.datapacket.com`, `www.datapacket.com` et les 8 noms des serveurs STUN : le fournisseur d'accès voit ces noms, comme avec Tor Browser. Deux processus lyrebird se sont suivis pendant ce passage, à 17 s d'écart (cause non élucidée : relance par arti ou nouveau choix à l'écran).
- Limite : le passage sans pont n'a pas couvert l'échange d'une phrase ni les messages ; la capture du spike (23/12/2026) couvrait l'hébergement et les échanges.

**Capture après le correctif** (25/12/2026, 17:20 à 17:22, `scripts/capture-app.ps1 -Passes obfs4,snowflake`, application en mode release, lyrebird lancé par Akiba, 60 589 paquets ; le trafic des autres applications, absent de `conns.csv`, est écarté) :

- **Aucune fenêtre noire** (vu par le porteur).
- **obfs4** : Akiba ne parle qu'en boucle locale, à son relais et à lyrebird ; aucun point UDP, aucun module de résolution de noms. Un seul processus lyrebird. Il joint 4 des 7 ponts intégrés (passage d'une minute), rien d'autre.
- **Snowflake** : même chose pour Akiba. Un seul processus lyrebird : les deux processus à 17 s d'écart du matin ne se reproduisent pas. lyrebird joint le courtier par le CDN (`185.93.2.196:443`), des serveurs STUN (ports 3478 et 3479) et des pairs WebRTC en UDP, dont un qui porte presque tout le trafic, et demande comme avant au résolveur DNS du système les noms des façades et des serveurs STUN.
- Dans les deux profils, le consensus est téléchargé par les ponts ; avec Snowflake, le service onion démarre.

## Étape 5 - Aucune fuite

Méthode, sans droits administrateur (pas de `pktmon`) :

- `scripts/watch-conns.ps1` a tourné pendant les étapes 2, 3, 4 (essais sans lyrebird) et 7, de 09:24 à 10:30 ; seules les deux dernières séries de l'étape 3 (`run/sweep6` et `run/lim-*`, lancées après) n'ont pas été surveillées. Toutes les 500 ms, il relève pour chaque processus `spike-tor`, `ti-check` et `lyrebird` : les connexions TCP (`Get-NetTCPConnection -OwningProcess`), les points UDP (`Get-NetUDPEndpoint -OwningProcess`), et la présence des modules que Windows charge au premier appel au résolveur DNS du système (`dnsapi.dll`, `rasadhlp.dll`, `napinsp.dll`, etc.) ;
- `scripts/check-conns.ps1` compare chaque adresse distante aux relais des consensus en cache de toutes les instances (`cache/dir_blobs/con_microdesc_*`, lignes `r`) et aux autorités et répertoires de secours compilés dans arti (`fallback_dirs.rs`, `authority.rs` de tor-dircommon 0.49.0, et de tor-guardmgr et tor-dirmgr 0.33.0 pour `ti-check`).

Commande : `pwsh -File scripts/check-conns.ps1 -Csv run/conns.csv -RunDir run -CrateDirs "<registre>/tor-dircommon-0.49.0;<registre>/tor-guardmgr-0.33.0;<registre>/tor-dirmgr-0.33.0"`.

Résultat :

```
consensus files: 17, relay IPv4 addresses: 7250, built-in authority/fallback addresses: 601
processes observed: 106
distinct remote TCP endpoints: 96
  in a cached consensus: 74
  built-in authorities or fallbacks only: 8
  loopback: 14
  OTHER (not a known relay): 0
remote ports used: 80,443,587,853,993,1025,1337,1984,2038,4433,8055,8080,8082,8089,8443,9000,9001,9002,9003,9004,9005,9050,9091,9100,9300,9443,10039,10137
connections to port 53: 0
UDP endpoints opened: 0
name-resolution modules seen loaded: none
```

- Toutes les connexions vont vers des relais Tor : relais du consensus, ou répertoires de secours intégrés à arti (utilisés au premier lancement, cache vide). Les 8 adresses absentes des consensus sont toutes dans ces listes intégrées ; 7 n'ont jamais répondu (« SynSent »), dont 2 de la liste d'arti 0.33 utilisée par `ti-check`, et 1 a répondu (45.133.73.6:9001).
- Aucun point UDP, aucune connexion vers le port 53. Le port 853 vu dans la liste est l'ORPort d'un relais (`1Grelay`, 195.69.173.199), pas du DNS sur TLS.
- **Aucun processus `spike-tor` ou `ti-check` n'a chargé `dnsapi.dll`** : aucun appel au résolveur DNS de Windows. Contrôle de la méthode : la même lecture des modules, sur un processus PowerShell qui résout `localhost`, voit `DNSAPI.dll` et `rasadhlp.dll` apparaître juste après l'appel.
- Les 14 connexions locales (127.0.0.1) viennent toutes de `ti-check` : `tor-interface` fait passer chaque flux onion par une socket TCP locale (voir étape 7). `spike-tor` n'en ouvre aucune.
- Limites : un relevé toutes les 500 ms peut manquer une connexion très brève ; le cache DNS de Windows n'est pas lisible ici (`Get-DnsClientCache` renvoie 0 entrée), il n'a donc pas servi.

Capture complète, faite par le porteur le 23/12/2026 : `spikes/tor-onion/scripts/capture.ps1`, dans un PowerShell 7 **administrateur** (1 min 30 à 5 min, navigateur et autres applications fermés). Le script capture tout le trafic des cartes réseau (pktmon ne sait pas filtrer par processus, 256 octets au plus par paquet), garde 30 s de référence sans Akiba, puis lance `host`, `ping`, `bulk` et `rd-sweep` avec `watch-conns.ps1`. Tout reste sur le PC, dans `run/capture-<date>/`, ignoré par git : `all.pcapng`, `conns.csv`, `phases.csv` (heure de chaque essai).

```
pwsh -File spikes/tor-onion/scripts/capture.ps1
```

Résultat (41 420 paquets sur la carte Wi-Fi, 07:00:37 à 07:02:04, `host`, `ping`, `bulk` et `rd-sweep --sizes 50` réussis) :

- **Aucune requête DNS, mDNS, LLMNR ou NetBIOS pendant les essais.** La seule requête DNS de la capture date de la période de référence, avant le lancement d'Akiba (`applytics.nordvpn.com`, application NordVPN).
- **Les 29 destinations relevées par `watch-conns.ps1` sont toutes dans la capture, et ce sont toutes des relais Tor** : 28 dans un consensus, 1 dans les répertoires de secours intégrés à arti. Aucun trafic UDP de `spike-tor`.
- Les autres connexions viennent d'autres applications : `160.79.104.10` (application Claude, déjà active avant les essais), `ecs.office.com` (Microsoft Office), serveurs web sur le port 80 pendant la référence.
- Cas examiné : à 07:01:53, six connexions de moins de 200 ms vers `1.1.1.1`, `185.93.2.9` et `79.127.178.53`, trop brèves pour qu'un relevé toutes les 500 ms suffise à les écarter. Elles ne viennent pas de `spike-tor` : l'une demande `downloads77-windows.napps-1.com` (téléchargements NordVPN), et leurs listes de chiffrements TLS (9 et 3 suites) diffèrent de celle des 29 connexions de `spike-tor` (20 suites, identique partout).
- Limites : la capture porte sur les cartes réseau, pas sur la boucle locale ; elle vaut pour la construction du spike (TLS de Windows), à refaire sur l'application avec `rustls`.

L'option `-NoCapture` lance les mêmes essais sans droits administrateur (vérifié le 23/12/2026). Supprimer le dossier après l'analyse : il contient aussi le trafic des autres applications.

Sous Linux ou macOS : `sudo tcpdump -i any -n -w akiba.pcap 'not (src net 127.0.0.0/8 and dst net 127.0.0.0/8)'`.

## Étape 6 - Linux et macOS

**Non vérifié.** WSL n'est pas installé sur le PC de développement (`wsl --status`), il n'y a pas de Mac, et la consigne de cette tâche était de ne rien pousser, donc pas d'essai sur GitHub Actions. Le code n'a rien de propre à Windows en dehors du nom `lyrebird.exe` ; les scripts de relevé des connexions, eux, sont propres à Windows (PowerShell et `Get-NetTCPConnection`).

## Étape 7 - `tor-interface`

`ti-check` refait `host` et `ping` avec `tor-interface` 0.6.8 en mode arti dans le processus (`ArtiClientTorClient`).

Mesures (deux instances, `run/ti-host` et `run/ti-client`) :

- service publié 2,5 s après son lancement (événement `OnionServicePublished`) ;
- trois séries de 100 allers-retours de 1 Ko : 218 / 320 / 349 ms, 183 / 221 / 238 ms, 125 / 150 / 181 ms (P50 / P95 / max), connexion en 1,5 à 2,2 s ;
- « restricted discovery » avec 10 clés : sans clé, « Onion service required authentication, but none was provided » ; avec la clé, 20 allers-retours à 93 / 161 / 170 ms.

| Question | `tor-interface` 0.6.8 |
|---|---|
| Version d'arti | **arti-client 0.33.0** (août 2025), figée par la crate : 16 versions de retard sur la 0.49.0 |
| Compile avec Rust 1.100.1 | **Non** : sa dépendance `domain` est bornée à `<= 0.10.0`, qui ne compile plus (erreur E0277 sur le type `!`). Il a fallu le compilateur 1.85.0 et `rust-version = "1.85"` |
| `cargo audit` | **6 vulnérabilités** : `domain` 0.10.0 (RUSTSEC-2026-0310, paniques et mémoire), `libsqlite3-sys` 0.35.0 (RUSTSEC-2026-0459, CVE de SQLite), `curve25519-dalek` 4.1.3 (RUSTSEC-2026-0620), `time` 0.3.45 (RUSTSEC-2026-0009), `rsa` 0.9.10 (RUSTSEC-2023-0071), `crypto-bigint` 0.5.5 (RUSTSEC-2026-0387) ; plus 4 crates non maintenues |
| « Restricted discovery » | Oui (clés autorisées passées à `listener`, `add_client_auth` côté client) |
| Ponts | **Non** en mode arti : la configuration des transports enfichables (`censorship_circumvention`) n'existe que pour le Tor en C (`legacy-tor-provider`) |
| Vanguards | Non configurables (valeur par défaut d'arti) |
| État du service | Un seul événement « publié » ; pas d'accès aux problèmes ni à l'état |
| Modèle d'E/S | API bloquante (`std::net::TcpStream`) et boucle `update()` ; **chaque flux onion passe par une socket TCP locale sur 127.0.0.1** (pompe de 1 Ko avec délai de 100 ms), visible de tout processus local. Le flux rendu au client est encore en mode non bloquant (premier essai : erreur 10035), il faut appeler `set_nonblocking(false)` |
| Clés | Magasin de clés éphémère imposé : l'identité du service est fournie par l'appelant à chaque lancement |

**Conclusion : trait maison.** Le trait du module de transport (plan 2) s'appuiera directement sur `arti-client` et `tor-hsservice`. Il couvre ce que le spike a utilisé : amorçage avec ponts optionnels, lancement d'un service avec ou sans clés autorisées, état du service, connexion avec isolation, flux asynchrones sans passer par une socket locale. `tor-interface` apporte surtout l'interface commune avec le Tor en C, qui n'est qu'un plan B ; il reste une bonne référence de lecture.

## Étape 8 - Décision

Critère de succès : service joignable sur chaque OS vérifié, au moins 9 redémarrages sur 10, aller-retour P95 sous 5 s.

| Critère | Windows | Linux | macOS |
|---|---|---|---|
| Service joignable | oui | non vérifié | non vérifié |
| Au moins 9 redémarrages sur 10 en moins de 2 min | oui, 10/10 avec un nouveau groupe d'isolation à chaque essai ; 18/20 avec une poignée neuve par redémarrage ; 4/10 avec l'état conservé | non vérifié | non vérifié |
| Aller-retour P95 sous 5 s | oui, 304 à 549 ms | non vérifié | non vérifié |

- **ADR 0002** : arti confirmé sous Windows ; abstraction = trait maison ; chaque nouvel essai vers un pair dans un nouveau groupe d'isolation, obligatoire dans le transport.
- **ADR 0011** : limite mesurée de 365 clés avec 3 points d'introduction (375 refusé), descripteur provisoire trompeur jusqu'à 390, plafond retenu de 150 clés par service privé.

## Écarts par rapport au plan

- **Deux instances sur le même PC** au lieu de deux machines (décision du contrôleur).
- **Ponts non vérifiés** : lyrebird n'a pas été récupéré (décision du contrôleur) ; le code est prêt.
- **pktmon fait après coup** (23/12/2026, par le porteur, droits administrateur) ; le 19/12, relevé des connexions par processus et contrôle du chargement de `dnsapi.dll`.
- **Linux et macOS non vérifiés.**
- **`ti-check` compilé avec Rust 1.85.0** : `tor-interface` ne compile pas avec 1.100.1.
- **Sous-commandes ajoutées** (`bootstrap`, `restarts`, `rd-sweep`, options `--parallel`, `--fresh-client`, `--new-group`) pour automatiser les mesures. Le fichier de clé est écrit par défaut dans le dossier de l'instance (`<data-dir>/client-key.txt`), ignoré par git, plutôt qu'à la racine.

## `cargo audit` de `spike-tor`

`cargo audit` sur `spikes/tor-onion/Cargo.lock` (533 crates) : 2 vulnérabilités, 4 avertissements.

- `rsa` 0.9.10 (RUSTSEC-2023-0071, attaque Marvin, canal auxiliaire temporel sur le **déchiffrement** RSA) : compilée, via `tor-llcrypto` et `tor-key-forge`. arti n'utilise RSA que pour vérifier des signatures de relais (opérations publiques), pas pour déchiffrer avec une clé privée. Pas de correctif dans la branche 0.9.
- `crypto-bigint` 0.5.5 (RUSTSEC-2026-0387) : présente dans `Cargo.lock` via `elliptic-curve`, mais **pas compilée** (`cargo tree -i crypto-bigint --target all` ne la trouve pas, fonctionnalité optionnelle non activée).
- Non maintenues : `bincode` 2.0.1 et `chrono` 0.4.46 (dans `Cargo.lock` mais pas compilées), `humantime` 2.4.0 et `paste` 1.0.15 (compilées, via arti).

Pour le plan 2 : passer ces avis dans `deny.toml` avec leur justification au moment d'ajouter arti au workspace.

## Points à suivre

1. Récupérer lyrebird (avec l'accord du porteur) et finir l'étape 4.
2. Exécuter les étapes 2 et 3 sous Linux et macOS (WSL2, Mac d'un proche ou GitHub Actions).
3. Capture pktmon : faite le 23/12/2026 (étape 5), à refaire sur l'application.
4. Plan 2 : nouveau groupe d'isolation à chaque nouvel essai vers un pair, délai par essai à régler, compte des clés autorisées côté application, ne pas se fier à `State::Running` pour savoir si le service est joignable. Les erreurs de dépôt de descripteur trop grand ne sont visibles que dans les journaux d'arti : plafonner les clés en amont, et au besoin capter ces erreurs par une couche `tracing` du transport.

## Six services privés ensemble (24/12/2026, plan 3, tâche 12)

Un service privé par salon (ADR 0011) : le coût d'un service arti de plus est mesuré avant d'en dépendre.

- **Test** : `six_private_services_run_together` (`crates/akiba-tor/tests/arti.rs`), sur le vrai réseau Tor, sous Windows 11, profil de compilation « test » (sans optimisation).
- **Montage** : un même processus avec un transport hôte et un transport client ; six services lancés d'un coup, chacun avec 150 clés autorisées (le plafond) ; le client a une clé par adresse.
- **Joignabilité** : les six services joints entre 5,6 s et 8,4 s après leur lancement. Aucun échec d'essai.
- **Mémoire** (ensemble de travail du processus) : 70 Mio les deux transports connectés, 89 Mio une fois les six services joints, 18 Mio de plus qu'au départ 90 s plus tard. Ce chiffre comprend les circuits du client.
- **Dépôts de descripteurs** : 5 refus par des annuaires, sans effet sur la joignabilité ; aucun descripteur jugé trop grand.
- **Conclusion** : très en dessous des seuils d'arrêt (5 min, 200 Mo). On garde un service par salon. Vingt salons (le plafond) resteraient dans le même ordre, par extrapolation : non mesuré. Linux et macOS non mesurés (le test tourne dans le flux « Tor » de la CI, lancé à la main).

## Délai d'un saut dans un salon (25/12/2026, plan 4, tâche 9)

Le banc simulé du mesh (`crates/akiba-core/tests/mesh_bench.rs`) a besoin du délai d'un saut : d'un membre à un voisin, sur une liaison de salon déjà établie.

- **Test** : `three_runtimes_in_a_room_over_real_tor` (`crates/akiba-core/tests/room_runtime.rs`), sur le vrai réseau Tor, sous Windows 11, profil « test ». Chaque message est attendu en même temps par les deux autres membres, et le test affiche le délai entre l'envoi et chaque réception (lignes `hop:`, avec `--nocapture`, déjà passé par `tor.yml`).
- **Deux séries**, trois messages chacune, deux réceptions par message : 12 sauts. Série 1 : 0,20 ; 0,37 ; 0,12 ; 0,20 ; 0,27 ; 0,23 s. Série 2 : 0,17 ; 0,29 ; 0,12 ; 0,17 ; 0,18 ; 0,17 s. Médiane 0,18 s, de 0,12 à 0,37 s.
- **Le reste du test** : salon prêt pour trois membres en 173 s et 306 s (amorçage, phrases, invitation), exclusion vue en 11 s environ.
- **Limites** : trois profils sur un seul PC, liaisons déjà établies (le coût de l'appel n'est pas compté), 12 sauts seulement. Aucun mauvais circuit n'est tombé dans ces séries ; l'étape 2 en montre (débit de 57 Kio/s sur un transfert).
- **Modèle retenu pour le banc** : `HopModel { low: 0,1 s, high: 2,5 s }`, délai tiré uniformément. Le bas vient de la mesure ; le haut reste la valeur prévue faute de mesure, sept fois le saut le plus lent mesuré, pour couvrir les circuits lents. Le banc est donc pessimiste : délai moyen de 1,3 s par saut contre 0,2 s mesuré.
- **Linux et macOS** : non mesurés ici ; le flux « Tor » de la CI affiche les mêmes lignes.
