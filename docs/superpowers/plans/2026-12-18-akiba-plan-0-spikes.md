# Akiba plan 0 - Spikes de la phase 0

> **Pour les agents :** sous-skill requise : superpowers:subagent-driven-development ou superpowers:executing-plans, tâche par tâche. Les étapes se cochent (`- [ ]`).

**Objectif :** lever les trois incertitudes techniques qui conditionnent les plans 2 à 8 (hébergement onion avec arti, MLS X-Wing sans serveur, interface Slint), mesures à l'appui, et consigner les décisions dans les ADR.

**Architecture :** trois programmes jetables, chacun dans son propre projet Cargo sous `spikes/`, hors du workspace. Pas de TDD : ce sont des expériences. Chaque spike produit un rapport en français dans `docs/spikes/` et met à jour son ADR.

**Stack :** arti (`arti-client`, `tor-hsservice`), lyrebird, OpenMLS + `openmls_libcrux_crypto`, Slint.

**Conception :** [2026-12-18-akiba-conception.md](../specs/2026-12-18-akiba-conception.md), sections 6.1 à 6.4 et 9.

## Contraintes globales

- Code, identifiants, commentaires et commits en anglais. Rapports en français, sans tiret demi-cadratin ni cadratin.
- Code jetable : jamais importé par `crates/`. Il reste dans `spikes/` comme référence et sera supprimé quand la brique réelle existera.
- Chaque projet de spike déclare un `[workspace]` vide dans son `Cargo.toml`, pour rester hors du workspace principal.
- Pseudos inventés (kenji, lina, noor, sam, yuki), jamais le nom du porteur.
- Aucune connexion hors Tor, sauf le trafic propre aux ponts Snowflake et WebTunnel quand ils sont activés (conception, section 2).
- Versions des crates : la dernière version stable au moment du `cargo add`, notée dans le rapport.

## Prérequis à régler avec le porteur

Le PC de développement est sous Windows 11, sans WSL. Les critères « 3 OS » demandent :
- **Linux** : WSL2 (`wsl --install`, droits administrateur et redémarrage) ou une autre machine ;
- **macOS** : le Mac d'un proche, ou les machines macOS de GitHub Actions (dépôt privé à créer par le porteur).

Sans ces accès, les spikes tournent sous Windows et le rapport marque Linux et macOS « non vérifiés ».

## Points d'attention

- **Machine éteinte ou réseau qui bloque Tor** : le spike Tor note le temps de démarrage à froid et vérifie l'amorçage par un pont obfs4.
- **Mise à l'échelle de Windows à 125 % ou 150 %** : une taille de 36 px logiques devient 45 ou 54 px physiques. BM Biscuit n'est nette qu'à des multiples de 9 px physiques : le spike Slint vérifie chaque facteur d'échelle et fixe la règle.
- **Membre qui valide un changement non autorisé** : le spike MLS vérifie qu'on peut inspecter une validation avant de l'appliquer et la refuser.
- **Plus de clés autorisées que le descripteur n'en accepte** : le spike Tor cherche la limite réelle et le comportement au-delà (erreur claire ou échec silencieux).

---

### Tâche 1 : Spike Tor (ADR 0002, 0011)

**Fichiers :**
- Créer : `spikes/tor-onion/Cargo.toml`, `spikes/tor-onion/src/main.rs`
- Créer : `docs/spikes/tor.md`
- Modifier : `docs/decisions/0002-transport-tor-arti.md`, `docs/decisions/0011-services-onion-par-utilisateur.md`

- [ ] **Étape 1 : programme `spike-tor`** avec trois sous-commandes :
  - `host [--restricted N]` : démarre arti, publie un service onion (vanguards « lite »), affiche son adresse, renvoie en écho chaque ligne reçue avec l'heure de réception. Avec `--restricted N`, active la « restricted discovery » avec N clés client générées, et écrit la première dans `client-key.txt` ;
  - `ping <adresse> [--count 100] [--size 1024] [--client-key fichier]` : envoie les messages, mesure l'aller-retour, affiche P50, P95 et maximum ;
  - `bulk <adresse> --bytes 1048576` : mesure le débit.
- [ ] **Étape 2 : mesures sous Windows**, deux machines ou deux instances. Remplir dans `docs/spikes/tor.md` :

  | Mesure | Valeur |
  |---|---|
  | Démarrage à froid (premier lancement) jusqu'à « bootstrapped » | |
  | Démarrage à chaud | |
  | Publication du service jusqu'à la première connexion réussie | |
  | Aller-retour 1 Ko, P50 / P95 / max sur 100 messages | |
  | Débit sur 1 Mo | |
  | Connexions entrantes simultanées tenues (10, 50, 100) | |
  | Redémarrages réussis sur 10 (service joignable en moins de 2 min) | |

- [ ] **Étape 3 : « restricted discovery »**. Essayer N = 50, 100, 200, 400, 800. Noter le plus grand N publié, et ce qui se passe au-delà. Vérifier qu'un client sans clé ne joint pas le service.
- [ ] **Étape 4 : ponts**. Livrer lyrebird à côté du binaire, configurer un pont obfs4 intégré, vérifier l'amorçage. Noter le chemin et la taille de lyrebird. Snowflake : vérifier l'amorçage et noter les destinations hors Tor observées.
- [ ] **Étape 5 : aucune fuite**. Pendant les étapes 2 et 3, capturer le trafic (`pktmon` sous Windows, `tcpdump` ailleurs) : aucune requête DNS, et seulement des connexions vers des relais Tor. Joindre le résumé au rapport.
- [ ] **Étape 6 : Linux et macOS**, selon les prérequis : étapes 2 (démarrage, publication, aller-retour, 10 redémarrages) et 3.
- [ ] **Étape 7 : `tor-interface`**. Refaire `host` et `ping` avec `tor-interface` en mode arti. Noter si la « restricted discovery » et les ponts y sont accessibles. Conclure : `tor-interface` ou trait maison.
- [ ] **Étape 8 : décision**. Critère de succès : service joignable sur chaque OS vérifié, au moins 9 redémarrages sur 10, aller-retour P95 sous 5 s. Mettre à jour l'ADR 0002 (statut, choix de l'abstraction) et l'ADR 0011 (limite mesurée de clés autorisées).
- [ ] **Étape 9 : commit**

```bash
git add spikes/tor-onion docs/spikes/tor.md docs/decisions/0002-transport-tor-arti.md docs/decisions/0011-services-onion-par-utilisateur.md
git commit -m "spike: arti onion hosting, restricted discovery and bridges"
```

### Tâche 2 : Spike MLS X-Wing (ADR 0003, 0008)

**Fichiers :**
- Créer : `spikes/mls-xwing/Cargo.toml`, `spikes/mls-xwing/src/main.rs` (scénarios en tests `#[test]`)
- Créer : `docs/spikes/mls.md`
- Modifier : `docs/decisions/0003-chiffrement-groupe-mls-hybride.md`, `docs/decisions/0008-bibliotheque-ml-kem-libcrux.md`

- [ ] **Étape 1 : groupe de 3** avec OpenMLS, `openmls_libcrux_crypto` et la suite X-Wing (code 0x004D) : kenji (owner) crée, ajoute lina (modératrice) et noor. Messages applicatifs dans les deux sens, retrait, renouvellement des clés.
- [ ] **Étape 2 : validation par un simple membre**. lina émet une proposition de retrait de sam. noor, simple membre, la valide (commit par référence). Vérifier que tous passent à la même époque.
- [ ] **Étape 3 : refus d'une validation non autorisée**. noor valide un commit qui contient sa propre proposition de retrait de kenji. Trouver l'API qui expose les propositions d'un commit reçu avant de l'appliquer (commit « préparé »), et montrer qu'un membre peut le rejeter selon la règle : seules les propositions d'ajout, de retrait ou de bannissement venant du owner ou d'un modérateur sont acceptées, plus le départ et le renouvellement de ses propres clés.
- [ ] **Étape 4 : validations simultanées**. kenji et lina valident chacun un changement à la même époque. Appliquer la règle (owner, puis modérateur le plus ancien, puis plus petite empreinte) : tous gardent celui de kenji, lina repropose le sien sur la nouvelle époque. Noter comment on se débarrasse proprement de la validation écartée.
- [ ] **Étape 5 : tailles et temps**. Groupes de 20 et 100 membres : taille d'un KeyPackage, d'un Welcome, d'un commit d'ajout et de retrait, d'un message applicatif de 1 Ko, temps de chaque opération.
- [ ] **Étape 6 : HPKE X-Wing** avec le même fournisseur (futures demandes de contact) : chiffrer et déchiffrer 2 Ko.
- [ ] **Étape 7 : versions et avis**. Noter les versions d'OpenMLS et de libcrux, et l'état des avis de sécurité (RustSec, GitHub) à la date du spike.
- [ ] **Étape 8 : décision**. Critère de succès : étapes 1 à 4 réussies, commit d'ajout à 100 membres sous 1 Mo. Mettre à jour les ADR 0003 et 0008.
- [ ] **Étape 9 : commit**

```bash
git add spikes/mls-xwing docs/spikes/mls.md docs/decisions/0003-chiffrement-groupe-mls-hybride.md docs/decisions/0008-bibliotheque-ml-kem-libcrux.md
git commit -m "spike: OpenMLS X-Wing groups, member commits and tie-break"
```

### Tâche 3 : Spike interface Slint (ADR 0007)

**Fichiers :**
- Créer : `spikes/ui-slint/Cargo.toml`, `spikes/ui-slint/build.rs`, `spikes/ui-slint/ui/main.slint`, `spikes/ui-slint/src/main.rs`
- Créer : `docs/spikes/interface.md`
- Modifier : `docs/decisions/0007-interface-native-slint.md`

- [ ] **Étape 1 : fenêtre de la maquette 4** (`docs/maquettes/maquette-4-fenetre-adaptative.html`) : colonne de gauche avec le titre « Akiba » en BM Biscuit (`assets/fonts/bm-biscuit/BMBIA___.TTF`, embarquée), liste des messages au centre, membres à droite (`~` owner, `@` modérateurs), zone de saisie avec le bouton de mode, barre d'état. Fond sombre, police à chasse fixe, accent ambre.
- [ ] **Étape 2 : paliers** par propriétés conditionnelles : titre à 27 px sous 900 px de large (membres repliés derrière « Members (n) »), 36 px de 900 à 1 279, 45 px de 1 280 à 1 679, 54 px au-delà. Largeur minimale 640 px.
- [ ] **Étape 3 : netteté du titre** aux facteurs d'échelle 100 %, 125 % et 150 % (réglage d'affichage de Windows). Capture zoomée à chaque palier. Si la taille physique n'est pas un multiple de 9, essayer de calculer la taille logique à partir du facteur d'échelle de la fenêtre. Noter la règle retenue.
- [ ] **Étape 4 : 10 000 messages** générés (pseudos inventés, marges « EPH 11h » et « PERM » encadré). Défilement fluide, temps de démarrage, mémoire utilisée.
- [ ] **Étape 5 : saisie** : accents par touches mortes (é, ñ), méthode de saisie japonaise de Windows, collage. Le texte reste brut : une chaîne comme `<b>x</b>` s'affiche telle quelle.
- [ ] **Étape 6 : copie de texte** depuis la liste des messages : sélection à la souris et Ctrl+C. Si `Text` ne le permet pas, essayer un `TextInput` en lecture seule et noter le résultat.
- [ ] **Étape 7 : accessibilité** : tout au clavier (Tab, Entrée, Échap), lecture par le Narrateur de Windows des boutons, des messages et de l'état du mode.
- [ ] **Étape 8 : fenêtre « About »** avec `AboutSlint`. Paquets : exécutable Windows (taille), et selon les prérequis `.app` macOS et AppImage ou `.deb` Linux. Noter l'outil d'empaquetage retenu.
- [ ] **Étape 9 : décision**. Critère de succès : étapes 2 à 8 réussies, sinon plan B Iced pour le point qui bloque. Mettre à jour l'ADR 0007.
- [ ] **Étape 10 : commit**

```bash
git add spikes/ui-slint docs/spikes/interface.md docs/decisions/0007-interface-native-slint.md
git commit -m "spike: Slint main window, breakpoints, bitmap title, accessibility"
```
