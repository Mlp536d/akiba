# Spike interface - fenêtre principale en Slint

- **Date** : 19/12/2026
- **Plan** : plan 0, tâche 3 (ADR 0007)
- **Code** : `spikes/ui-slint/` (programme `spike-ui`, interface dans `ui/main.slint`, scénarios en tests `#[test]` dans `src/main.rs`, scripts PowerShell dans `scripts/`)
- **Machine** : PC de développement sous Windows 11 Pro (10.0.26300), AMD Ryzen 7 5800X (8 cœurs, 16 fils), 64 Go de mémoire, NVIDIA GeForce RTX 4060 Ti, écran 2560x1440 à 100 % (96 ppp) et 180 Hz. Linux et macOS : non vérifiés.
- **Conclusion** : critère de succès atteint sous Windows pour tout ce qu'un programme peut vérifier, aucun point bloquant, pas de plan B. Slint est **retenu à titre provisoire** : il sera confirmé quand la liste de vérifications du porteur (en fin de document) sera passée, et cette liste conditionne le premier écran du plan 2. Le titre BM Biscuit n'est net à 125 % et 150 % qu'avec une taille calculée à partir du facteur d'échelle (règle de l'étape 3). Restent à vérifier par le porteur, à l'œil, à l'oreille et au clavier : affichage réel à 125 et 150 %, touches mortes et IME japonais, presse-papiers du système, Narrateur, fluidité perçue (liste en fin de document). Point d'attention : `AboutSlint`, obligatoire avec la licence gratuite, ouvre `https://slint.dev` dans le navigateur au clic, donc hors Tor ; le spike bloque ce clic, et ni le clavier ni l'action d'accessibilité ne mènent au lien.

## Versions

| Élément | Version |
|---|---|
| Rust | 1.100.1 (`rust-toolchain.toml` du dépôt) |
| slint | 1.19.1 (fonctionnalités par défaut : `std`, `backend-default`, `renderer-femtovg`, `renderer-software`, `accessibility`, `compat-1-2`, `system-tray`) |
| slint-build | 1.19.1 |
| i-slint-backend-testing (tests seulement) | 1.19.1 (`=1.19.1`), fonctionnalité `renderer-software` |
| png (écriture des captures) | 0.18.1, déjà présent dans l'arbre de Slint par `image` 0.25.10 |
| i-slint-backend-winit, winit | 1.19.1, 0.30.13 |
| i-slint-renderer-femtovg, femtovg, glutin | 1.19.1, 0.28.0, 0.32.3 (OpenGL) |
| parley, fontique (mise en page du texte, polices du système) | 0.12.0 |
| accesskit, accesskit_windows | 0.25.2, 0.35.3 |
| arboard (presse-papiers) | 3.7.0 |
| webbrowser (pour `Platform.open-url`) | 1.2.8 |

Dépendances directes : `slint`, `png` ; `slint-build` à la compilation ; `i-slint-backend-testing` pour les tests. `Cargo.lock` : 553 crates (toutes plateformes confondues).

## Le programme

`spikes/ui-slint/` :

- `ui/main.slint` : la fenêtre de la maquette 4 (`MainWindow`), la fenêtre About (`AboutWindow`), et deux composants réservés aux tests (`RawProbe`, `BareAbout`).
- `build.rs` : copie la police BM Biscuit dans le dossier de compilation sous un nom en minuscules (le compilateur Slint refuse l'extension `.TTF`), compile l'interface avec le style `fluent-dark`, embarque les ressources dans l'exécutable, et ajoute les informations de débogage aux seules compilations de test.
- `src/main.rs` : messages générés (pseudos kenji, lina, noor, sam, yuki, orin ; un message sur cinq permanent), sous-commandes `run` (par défaut), `capture`, `bench`, `probe`, et 10 tests.
- `scripts/capture.ps1`, `scripts/bench.ps1`, `scripts/probe.ps1` : lancent les mesures dans de vraies fenêtres. Toutes les fenêtres se ferment seules.

Les tests utilisent le backend de test de Slint avec son moteur de rendu logiciel (pas de fenêtre). Ils doivent tourner en profil debug : la recherche d'éléments par rôle ou libellé a besoin des informations de débogage.

```
cd spikes/ui-slint
cargo build --release
cargo test -- --nocapture --test-threads 1        # 10 tests, 10 réussis
cargo run --release                                # la fenêtre, pour regarder
```

## Étape 1 - Fenêtre de la maquette 4

Captures : [fenêtre à 1000 px](interface/window-1000-100.png), [fenêtre à 760 px](interface/window-760-100.png), [lignes de messages](interface/messages-1000-100.png).

- Colonne de gauche : titre « Akiba » en BM Biscuit (police embarquée, ambre), groupes LOBBY, PUBLIC ROOMS, MY PRIVATE ROOMS, DIRECT, lien « Join or create a room ».
- Centre : barre du salon (`#akiba-dev`, sujet, « Room settings », « About »), liste des messages (marge « EPH 11h50 » en texte ou « PERM » encadré, heure, pseudo, texte), barre de saisie avec le bouton de mode (« Ephemeral · 12h ▾ » ou « Permanent ▾ ») et le champ.
- Droite : membres, `~orin` (owner), `@kenji` et `@lina` (modérateurs), puis noor, sam, yuki.
- Barre d'état : Tor, service onion, pairs, capacité, profil.
- Couleurs de la maquette (fond `#16181a`, ambre `#f0c674`). Police à chasse fixe : **Consolas du système**, pas de police téléchargée (décision du contrôleur). Le plan UI choisira une police libre (OFL) à embarquer, JetBrains Mono ou DejaVu Sans Mono, avec l'accord du porteur pour la récupérer.
- Contraste (calculé selon WCAG 2.1 à partir des couleurs du thème) : texte 12,2:1, gris secondaire `#8f8d86` 4,9:1 sur la colonne de gauche et 5,4:1 sur le fond, ambre 11,1:1. Tout dépasse 4,5:1 (niveau AA).
- Aucun état n'est donné par la couleur seule : éphémère et permanent se distinguent par le texte ou le cadre, le focus clavier par un cadre ambre, les nouveaux messages par « 2 new ».

## Étape 2 - Paliers

Test `step2_breakpoints_follow_the_logical_width` (largeur logique de la fenêtre) :

| Largeur | Titre | Colonne de gauche | Membres |
|---|---|---|---|
| 640, 760, 899 | 27 px | 150 px | repliés, bouton « Members (6) » |
| 900, 1000, 1279 | 36 px | 170 px | 140 px |
| 1280, 1300, 1679 | 45 px | 200 px | 160 px |
| 1680, 1700, 2400 | 54 px | 240 px | 180 px |

- Sous 900 px, « Members (6) » ouvre le panneau des membres par-dessus la liste ; Escape le ferme (étape 7).
- **Largeur minimale 640** : déclarée par `min-width: 640px`, Slint la transmet à winit, qui la donne à Windows. Dans `scripts/probe.ps1`, un redimensionnement de l'extérieur à 400 px (UI Automation, `TransformPattern.Resize`) donne une fenêtre de **640 px**. En revanche `Window::set_size(500)` appelé par le programme lui-même n'est pas borné (fenêtre de 500 px) : le code de l'interface ne doit jamais demander moins de 640.

## Étape 3 - Netteté du titre

### Mesure

BM Biscuit est une police bitmap vectorisée : 900 unités par cadratin, un pixel de la police vaut 100 unités, donc le titre est net quand sa taille physique est un multiple de 9 px (1 pixel de police = 1 module de n pixels physiques). « Akiba » mesure 37 x 8 pixels de police.

Le facteur d'échelle est simulé par `SLINT_SCALE_FACTOR` (1, 1,25, 1,5) ; `capture` prend une image de la fenêtre réelle (`Window::take_snapshot`, moteur femtovg) à 760, 1000, 1300 et 1700 px de large, puis mesure le titre pixel par pixel : boîte de l'encre, longueur des segments horizontaux, nombre de pixels pleins et à moitié couverts (couverture entre 25 et 75 % entre le fond et l'ambre). Net = boîte d'encre de 37m x 8m pixels, segments multiples de m, au plus 0,5 % de pixels à moitié couverts.

```
cd spikes/ui-slint
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/capture.ps1
```

### Règle retenue

Taille calée sur la grille physique :

- module m = min(arrondi(T × s / 9), plancher((L - 12) × s / 37)), au moins 1, l'arrondi allant vers le bas quand la partie décimale vaut exactement 0,5 ;
- taille du titre = 9 × m pixels physiques, soit 9 × m / s px logiques ;
- marges du titre (12 px à gauche, 6 px en haut) arrondies au pixel physique.

T est la taille du palier (27, 36, 45, 54 px logiques), L la largeur logique de la colonne de gauche (150, 170, 200, 240), s le facteur d'échelle. La seconde borne garde le titre dans sa colonne. En Slint : `1px / 1phx` donne le facteur d'échelle, et `round`, `floor`, `min` suffisent (`ui/main.slint`, propriétés `title-module` et `title-size`).

À 100 % et à 200 %, la règle donne exactement les tailles de la maquette. À 125, 150 et 175 %, le titre s'écarte d'au plus 11 % de la taille logique prévue pour rester net.

### Avant et après

Avant : tailles logiques fixes ([125 %](interface/title-fixed-125.png), [150 %](interface/title-fixed-150.png)). Après : tailles calées ([125 %](interface/title-snapped-125.png), [150 %](interface/title-snapped-150.png)). À 100 %, les deux sont identiques ([fixe](interface/title-fixed-100.png), [calée](interface/title-snapped-100.png)). Chaque image empile les titres à 760, 1000, 1300 et 1700 px, agrandis 4 fois.

| Échelle, largeur | Taille fixe : px physiques, encre, px à moitié couverts | Taille calée : px logiques, px physiques (module), encre, px à moitié couverts |
|---|---|---|
| 100 %, toutes | 27, 36, 45, 54 ; encre 111x24 à 222x48 ; 0 ; nette | identique |
| 125 %, 760 | 33,75 ; 139x30 ; 234 ; floue | 28,8 ; 36 (4) ; 148x32 ; 0 ; nette |
| 125 %, 1000 | 45 ; 185x40 ; 0 ; nette | 36 ; 45 (5) ; 185x40 ; 0 ; nette |
| 125 %, 1300 | 56,25 ; 231x50 ; 431 ; floue | 43,2 ; 54 (6) ; 222x48 ; 0 ; nette |
| 125 %, 1700 | 67,5 ; 277x60 ; 562 ; floue | 50,4 ; 63 (7) ; 259x56 ; 0 ; nette |
| 150 %, 760 | 40,5 ; 166x36 ; 334 ; floue | 24 ; 36 (4) ; 148x32 ; 0 ; nette |
| 150 %, 1000 | 54 ; 222x48 ; 0 ; nette | 36 ; 54 (6) ; 222x48 ; 0 ; nette |
| 150 %, 1300 | 67,5 ; 277x60 ; 562 ; floue | 42 ; 63 (7) ; 259x56 ; 0 ; nette |
| 150 %, 1700 | 81 ; 333x72 ; 4 sur 10 593 pleins ; nette | 54 ; 81 (9) ; identique |

- Les 4 pixels à 26 % de couverture à 81 px physiques sont des coins isolés. Il reste aussi une frange légère (couverture sous 20 % ou au-dessus de 80 %) le long de certains bords, sans doute parce que les contours des glyphes sont décalés d'une unité (1/100 de pixel de police) dans le fichier TTF ; elle ne se voit pas à taille réelle.
- Le test `step3_snapped_title_is_a_multiple_of_9_physical_pixels_and_fits` vérifie la règle de 100 à 200 % (1, 1,25, 1,5, 1,75, 2) : taille physique multiple de 9, titre dans sa colonne. À 175 % : 45, 63, 72, 90 px physiques.
- **Moteur logiciel** (`SLINT_BACKEND=winit-software`, même commande `capture`) : mêmes conclusions. Tailles fixes floues aux mêmes 6 combinaisons (544 à 898 pixels à moitié couverts), tailles calées sur la grille partout, avec au plus 9 pixels à moitié couverts à 63 px physiques et 44 à 81 px.
- L'affichage réel avec le réglage d'échelle de Windows reste à vérifier par le porteur (ici, écran à 100 %).

## Étape 4 - 10 000 messages

Fenêtre de 1000 x 600 à 100 %, liste de 502 px de haut. La sous-commande `bench` génère les messages, ouvre la fenêtre, attend 2 s, puis envoie pendant 10 s un cran de molette (120) toutes les 16 ms au-dessus de la liste, puis saute au milieu, à la fin et au début. Temps de rendu = temps processeur entre les rappels « avant » et « après » rendu de Slint (`set_rendering_notifier`), pas le temps du GPU. Mémoire = `WorkingSet64` et `PrivateMemorySize64` de `Get-Process`.

```
cd spikes/ui-slint
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/bench.ps1 -Runs 3
target/release/spike-ui.exe bench --messages 100
target/release/spike-ui.exe bench --messages 100000
target/release/spike-ui.exe bench --messages 10000 --tick-ms 2
SLINT_BACKEND=winit-software target/release/spike-ui.exe bench --messages 10000
```

| Mesure (10 000 messages, 3 lancements) | Résultat |
|---|---|
| Génération des messages | 4,7 à 4,9 ms |
| `MainWindow::new` | 147 à 158 ms |
| Lancement du processus jusqu'à la première image | 239, 244, 251 ms |
| Mémoire après le démarrage (working set, privée) | 85,3 à 85,5 Mio, 88 à 89 Mio |
| Mémoire après le défilement | 90,3 à 90,9 Mio, 93 à 94 Mio |
| Défilement : images en 10 s | 632 à 633 (63,4 par s, cadencées par les 615 crans) |
| Temps de rendu p50, p99, max | 0,74 ms, 0,85 à 0,90 ms, 1,14 à 1,39 ms |
| Intervalle entre images p50, max | 16,3 ms, 16,6 à 16,7 ms ; aucun au-dessus de 25 ms |
| Distance parcourue | 66 690 à 66 810 px |
| Saut au milieu, à la fin, au début | 1,0 à 1,2 ms de rendu, 2,6 à 3,3 ms de l'ordre à la fin de l'image |

- **Molette à 2 ms** : 4 152 crans, 1 876 images en 10 s (187,7 par s, la fréquence de l'écran), rendu p99 1,47 ms, max 3,45 ms, intervalle max 7,9 ms ; toute la liste parcourue (225 585 px).
- **100 messages** : première image à 236 ms, 82,8 Mio. **100 000 messages** : génération 47 ms, première image à 270 ms, 108,7 Mio au démarrage, 114,4 Mio après défilement. La liste ne crée que les lignes visibles (24 lignes réelles dans l'arbre d'accessibilité pour 10 000 messages).
- **Moteur logiciel** : 29,8 Mio au démarrage (10,2 Mio privés) ; le contexte OpenGL du moteur femtovg coûte donc environ 55 Mio. Pas de mesure des images : ce moteur n'a pas de rappel de rendu.
- **Non jugé sans yeux** : la fluidité perçue, l'absence de saccade et de déchirure, le défilement à la souris par la barre.

## Étape 5 - Saisie

```
cd spikes/ui-slint
pwsh -NoProfile -File scripts/probe.ps1
```

- **Texte brut** : test `step5_message_text_is_drawn_raw`. Largeur d'encre de `<b>x</b>` : 84 px en `Text` et en `StyledText` ; `**x**` interpolé dans `@markdown` : 51 px (brut), alors que `**x**` écrit dans le format donne 9 px (un x en gras). Dans la vraie fenêtre, `<b>x</b> stays as typed, so do **stars** and [brackets](x)` s'affiche tel quel ([capture](interface/raw-text-1000-100.png)). Envoyer ce texte par Entrée le stocke sans changement (`SEND raw_unchanged=true`).
- **Accents et IME** : les caractères arrivent dans l'application comme winit les livre après une touche morte ou une validation de l'IME (un événement par caractère ou par chaîne). Événements « é », « ñ », « 日本語 » dans la vraie fenêtre : le champ contient `éñ 日本語` (octets vérifiés dans le journal). Le japonais s'affiche grâce à une police de repli du système (Consolas n'a pas ces caractères). Dans le code, le texte indicatif du champ est masqué tant que `preedit-text` (la composition en cours) n'est pas vide ; non testé. Non vérifiables ici : la vraie touche morte du clavier, la fenêtre de candidats de l'IME japonais et sa position.
- **Collage** : vérifié par le test de l'étape 6 (Ctrl+V dans le champ, avec le presse-papiers du backend de test). Le presse-papiers du système n'est pas accessible depuis l'environnement du spike (`clip.exe` : « Accès refusé », `Set-Clipboard` puis `Get-Clipboard` ne rendent rien) : collage réel à vérifier par le porteur. Le script ne touche au presse-papiers que s'il répond, et remet alors le texte d'origine.

## Étape 6 - Copie depuis la liste des messages

Trois éléments essayés pour le texte des messages (propriété `copy-mode`) : `Text`, `TextInput` en lecture seule, `StyledText` avec `selectable: true` (nouveau dans Slint 1.19).

| Élément | Sélection à la souris et Ctrl+C (test) | Dans la vraie fenêtre | Tab |
|---|---|---|---|
| `Text` | rien copié | le clic donne seulement le focus à la liste | ignoré |
| `TextInput` lecture seule | « pushed the onion spik » | sélection dessinée | **chaque message devient un arrêt de Tab** |
| `StyledText` sélectionnable | « pushed the onion spik » | sélection dessinée ([capture](interface/selection-1000-100.png)) | ignoré |

- Test `step6_mouse_selection_and_ctrl_c_copy_from_the_message_list` : glisser de 150 px sur le premier message, Ctrl+C, puis Ctrl+V dans le champ.
- Vraie fenêtre (`probe`) : même glisser, la liste ne défile pas pendant la sélection, et la sélection est dessinée (2 352 pixels changés sur la première ligne pour les deux éléments sélectionnables). Le contenu du presse-papiers du système n'a pas pu être lu (étape 5).
- Avec `TextInput`, Tab reste bloqué dans les messages (test `step7_read_only_text_input_puts_every_message_in_the_tab_order`) : à écarter.
- **Choix : `StyledText` sélectionnable**, avec le texte du message passé en argument interpolé (`@markdown("\{text}")`) : seul le format est interprété, la valeur interpolée reste du texte brut. Le texte d'un message ne doit jamais devenir le format lui-même. `slint::StyledText::from_plain_text` fait la même chose côté Rust.

## Étape 7 - Accessibilité

Clavier (tests `step7_tab_order_reaches_every_control_once` et `step7_enter_activates_escape_closes_and_focus_returns`, et vraie fenêtre) :

- Ordre de Tab : #lobby, #rust-fr, #tor-help, #akiba-dev, #family, kenji, lina, Join or create a room, (Members (6) sous 900 px), Room settings, About, liste des messages, bouton de mode, champ, puis retour à #lobby. Shift+Tab depuis le champ ramène au bouton de mode. Même ordre dans la vraie fenêtre.
- Entrée et Espace activent les boutons. « Members (6) » ouvre le panneau et met le focus sur « Close » ; Escape le ferme et rend le focus au bouton. Espace sur le bouton de mode bascule éphémère et permanent, le libellé suit. Entrée sur « About » ouvre la fenêtre, Escape la ferme.
- Liste des messages : la `ListView` de Slint ne prend pas le focus clavier. Le spike l'enveloppe dans un `FocusScope` : flèches, Page précédente et suivante (10 messages), Début, Fin, et `accessible-delegate-focus` pour que le lecteur d'écran suive le message courant.

Lecteur d'écran (UI Automation, ce que lit le Narrateur, dans `scripts/probe.ps1`) :

- 11 boutons, tous atteignables au clavier, avec le motif Invoke : « #lobby, 214 », « #family, 2 new », « lina, 1 new », « Join or create a room », « Room settings », « About Akiba », « Message mode: ephemeral, 12 hours »…
- Une liste « Messages in #akiba-dev » ; chaque ligne est lue en entier, par exemple « kenji, 13:58, ephemeral, 11h50 left: pushed the onion spike results, p95 is around 3.1 s » ou « lina, 14:01, permanent: Decision: we keep arti, bridges only through lyrebird ».
- Un champ « Message #akiba-dev », et 3 groupes : les zones « Rooms », « Members » et « Status » du code (rôles navigation, complementary, content-info).
- Invoke sur le bouton de mode : son nom passe de « Message mode: ephemeral, 12 hours » à « Message mode: permanent ». Le bouton est une région vivante polie (test), pour que le changement soit annoncé ; « Members (6) » expose son état replié ou déplié.
- Non vérifié : ce que le Narrateur dit vraiment, et s'il annonce le changement de mode.
- Aucune connexion réseau pendant toute la sonde : `Get-NetTCPConnection` et `Get-NetUDPEndpoint` sur le processus ne rendent rien (0 et 0).

## Étape 8 - About et paquets

- **About** ([capture](interface/about-100.png)) : titre en BM Biscuit, crédit de la police, composant `AboutSlint`, bouton « Close », Escape ferme. Ouverte par le bouton « About » de la barre du haut.
- **`AboutSlint` ouvre le navigateur** : son code appelle `Platform.open-url("https://slint.dev")` au clic, et le backend winit lance le navigateur par défaut, hors Tor. Test `step8_about_window_shows_aboutslint_without_opening_the_browser` : un `AboutSlint` seul ouvre `https://slint.dev` au clic ; dans la fenêtre About d'Akiba, une `TouchArea` posée par-dessus absorbe le clic et rien ne s'ouvre. Le composant reste affiché tel quel.
- **Clavier et lecteur d'écran** : le même test appelle l'action d'accessibilité par défaut (celle qu'UI Automation déclenche par Invoke) sur chaque élément de l'`AboutSlint` seul et de la fenêtre About, bouton « Close » excepté (22 éléments, dont le logo « #MadeWithSlint »), puis envoie Tab, Entrée et Espace dans les deux fenêtres : rien ne s'ouvre, même sans la `TouchArea`. Le logo n'a ni action d'accessibilité ni focus clavier ; seule la zone tactile interne d'`AboutSlint` appelle le lien. Dans la vraie fenêtre (`scripts/probe.ps1`, fenêtre About ouverte), UI Automation ne trouve qu'un élément avec le motif Invoke, le bouton « Close About » ; le logo est une image sans motif, hors de l'ordre de Tab. Aucune connexion du processus pendant ce temps (0 TCP, 0 UDP). Le script n'invoque rien dans la vraie fenêtre : un lien actif lancerait le navigateur hors Tor.
- **Police embarquée** : le fichier BM Biscuit (21 220 octets) se retrouve en entier dans `spike-ui.exe` ; Consolas n'y est pas (police du système).
- **Taille de l'exécutable Windows** : 16 416 256 octets (15,7 Mio) en `--release` ; 14 338 560 octets (13,7 Mio) avec `strip`, LTO complète et une seule unité de compilation :

```
CARGO_PROFILE_RELEASE_STRIP=true CARGO_PROFILE_RELEASE_LTO=fat CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1 cargo build --release --target-dir target/small
```

- Un seul fichier. Il importe des DLL de Windows (dont `opengl32.dll`, `uiautomationcore.dll`, `dwrite.dll`) et `VCRUNTIME140.dll`, le runtime Visual C++, absent de certains Windows : l'installateur devra le fournir, ou l'exécutable être lié en statique (`-C target-feature=+crt-static`, non essayé).
- **Paquets** : aucun installateur construit. Pas de téléchargement de WiX, NSIS ni d'outil qui récupère des binaires (décision du contrôleur). Recommandation pour plus tard : **cargo-packager**, une seule configuration pour `.msi` ou installateur NSIS, `.app` et `.dmg`, `.deb` et AppImage, lancé sur chaque OS dans GitHub Actions (runners hébergés). À vérifier au moment de l'adopter : les outils qu'il télécharge lui-même (WiX, NSIS, linuxdeploy), à accepter par le porteur. Repli : cargo-bundle.
- macOS (`.app`) et Linux (AppImage, `.deb`) : non vérifiés.

## Étape 9 - Décision

Critère de succès : étapes 2 à 8 réussies, sinon plan B Iced pour le point bloquant.

| Étape | Résultat sous Windows |
|---|---|
| 2. Paliers, membres repliés, 640 px minimum | oui |
| 3. Titre net à 100, 125, 150 % | oui avec la règle de taille calée ; les tailles fixes sont floues à 125 et 150 % sauf quand elles tombent sur un multiple de 9 |
| 4. 10 000 messages | oui : rendu sous 1,4 ms (molette à 16 ms), 3,5 ms au plus sous 2 ms, temps processeur seulement ; aucun intervalle entre images au-dessus de 25 ms ; première image en 0,24 s, 85 à 91 Mio |
| 5. Saisie | oui pour le texte brut et les caractères composés ; IME, touches mortes et collage réels à vérifier par le porteur |
| 6. Copie depuis la liste | oui avec `StyledText` sélectionnable (test) ; presse-papiers réel à vérifier par le porteur |
| 7. Clavier et lecteur d'écran | oui au clavier et dans l'arbre UI Automation ; écoute du Narrateur à vérifier par le porteur |
| 8. About, exécutable | oui (`AboutSlint` affiché, clic souris bloqué, ni touche ni action d'accessibilité vers le lien, 15,7 Mio) ; installateurs et paquets macOS et Linux non vérifiés |

**Slint est retenu à titre provisoire**, aucun point bloquant, pas de recours à Iced à ce stade. Il sera confirmé quand la liste « À vérifier par le porteur » sera passée (presse-papiers du système, écoute du Narrateur, touches mortes, IME japonais, vrai réglage d'échelle de Windows, état déplié exposé à UI Automation) ; cette liste conditionne le premier écran du plan 2. ADR 0007 mise à jour.

## Autres constats (pour le plan UI)

- **`unsafe_code = "forbid"` impossible** dans une crate qui compile du Slint : le code généré développe des macros de vtable marquées `#[allow(unsafe_code)]`, ce que `forbid` refuse (erreur E0453). `deny` fonctionne, mais sous `deny` un `#[allow(unsafe_code)]` local suffit aussi à exempter du code écrit à la main : seul `forbid` l'empêche. Le workspace déclare `forbid`, et une crate ne peut pas combiner `[lints] workspace = true` avec la surcharge d'un seul lint : la crate d'interface aura sa propre table `[lints]`. Garde-fou pour le plan 2 : `slint::include_modules!()` dans une toute petite crate en `deny` qui réexporte les types générés, et tout le code écrit à la main dans une crate en `forbid` (à vérifier avec Slint), ou une vérification de la CI qui refuse `allow(unsafe_code)` et `unsafe` dans les sources écrites à la main. C'est une exception à la règle 8 de `CLAUDE.md`, à formaliser par un ADR au plan 2.
- **Extension de police** : le compilateur Slint n'importe que `.ttf`, `.ttc`, `.otf` en minuscules ; `BMBIA___.TTF` doit être renommé ou copié (le spike le copie dans `build.rs`).
- **Police à chasse fixe** : Consolas n'existe que sous Windows ; il faut une police libre embarquée (plan UI, avec l'accord du porteur). Les caractères absents (japonais, emoji) viennent des polices du système par fontique : la règle « polices embarquées » vaut pour les polices de l'interface, pas pour ce repli.
- **Liens** : `Platform.open-url` lance le navigateur hors Tor. Le plan UI doit l'interdire partout (vérification dans les `.slint`) et garder la `TouchArea` au-dessus d'`AboutSlint`. La crate `webbrowser` est compilée dans l'exécutable.
- **Fonctionnalités de Slint** : `system-tray` (par défaut) tire `ksni` sous Linux. Le plan UI désactivera les fonctionnalités par défaut inutiles.
- **Salon courant** : il n'est montré que par la couleur et le fond. Le plan UI doit aussi l'exposer au lecteur d'écran (état sélectionné).
- **Tests d'interface** : le backend de test de Slint suffit pour l'ordre de Tab, les rôles, les libellés, les régions vivantes, les clics et le rendu en pixels, sans fenêtre, en profil debug (informations de débogage nécessaires).

## À vérifier par le porteur

**Résultat du 23/12/2026 : les 9 points sont validés par le porteur**, sous Windows. Slint est confirmé (ADR 0007). Deux défauts du spike, sans effet sur ce choix, à ne pas reprendre :

- à 640 px, « Join or create a room » dépasse de la colonne de gauche, et son soulignement est décalé ;
- le premier clic sur un bouton ne fait que lui donner le focus : le `FocusScope` posé sur la `TouchArea` prend le clic. Il faut `focus-on-click: false` (corrigé et testé dans `akiba-ui`).

Préparer : `cd spikes/ui-slint`, `cargo build --release`, puis `target/release/spike-ui.exe` (10 000 messages, mode de copie `StyledText`).

1. **Netteté à 125 et 150 %** : Paramètres de Windows > Système > Écran > Échelle, choisir 125 %, lancer le programme, regarder le titre « Akiba » en élargissant la fenêtre de 760 à plus de 1700 px (4 paliers). Les bords doivent être francs, sans gris. Recommencer à 150 %, puis remettre l'échelle d'origine. Les images `title-fixed-125.png` et `title-fixed-150.png` montrent à quoi ressemble un titre flou.
2. **Touches mortes** : dans le champ du bas, taper ^ puis e, ¨ puis u, puis avec un clavier ou une disposition qui le permet ~ puis n. Attendu : ê, ü, ñ. Entrée envoie le message, qui apparaît en bas de la liste.
3. **IME japonais** : ajouter le clavier japonais (Paramètres > Heure et langue > Langue et région), basculer avec Win+Espace, taper « nihongo » dans le champ, Espace pour convertir, Entrée pour valider. Attendu : texte souligné pendant la composition, fenêtre de candidats près du champ, 日本語 dans le champ après validation, texte indicatif masqué pendant la composition.
4. **Copie et collage** : sélectionner à la souris une partie d'un message, Ctrl+C, coller dans le Bloc-notes : le texte doit être identique. Copier `<b>x</b>` depuis le Bloc-notes, Ctrl+V dans le champ, Entrée : le message doit montrer `<b>x</b>` tel quel.
5. **Narrateur** (Ctrl+Win+Entrée) : Tab de bouton en bouton (les noms doivent être lus, par exemple « #family, 2 new »), Tab jusqu'à la liste puis flèches haut et bas (chaque message lu en entier, avec « ephemeral » ou « permanent »), Tab jusqu'au bouton de mode puis Espace (le nouveau mode doit être annoncé). Réduire la fenêtre sous 900 px, Tab jusqu'à « Members (6) », Entrée (état déplié annoncé), Escape.
6. **Fluidité** : faire défiler la liste à la molette, vite et lentement, et par la barre de défilement ; Tab jusqu'à la liste, puis Fin et Début pour sauter au dernier et au premier message. Attendu : pas de saccade ni de déchirure.
7. **Aspect** : comparer à la maquette `docs/maquettes/maquette-4-fenetre-adaptative.html` (ouverte en fichier) aux quatre paliers.
8. **About** : bouton « About », vérifier qu'un clic sur le logo Slint n'ouvre pas le navigateur, Escape pour fermer.
9. **Largeur minimale** : réduire la fenêtre à la souris, elle doit s'arrêter à 640 px.

## Écarts par rapport au plan

- **Échelles simulées** par `SLINT_SCALE_FACTOR` et captures par programme, au lieu du réglage d'échelle de Windows (décision du contrôleur) ; le réglage réel est dans la liste du porteur.
- **Police à chasse fixe du système** (Consolas), pas de police libre téléchargée (décision du contrôleur).
- **Presse-papiers du système inaccessible** depuis l'environnement d'exécution : copie et collage vérifiés avec le presse-papiers du backend de test, sélection vérifiée à l'image dans la vraie fenêtre.
- **Pas d'installateur** (WiX, NSIS) ni de paquet macOS et Linux ; taille de l'exécutable Windows seulement (décision du contrôleur).
- **Captures ajoutées au dépôt** : `docs/spikes/interface/` (12 images PNG, 400 Kio au total), pas prévu dans la liste de fichiers du plan.
- **Ajouts** : composants de test `RawProbe` et `BareAbout`, scripts PowerShell, sous-commandes `capture`, `bench`, `probe`, comparaison avec le moteur logiciel, mesures à 100 et 100 000 messages.
- `unsafe_code = "deny"` au lieu de `forbid` dans la crate du spike (voir « Autres constats »).

## `cargo audit` et `cargo deny` de `spike-ui`

`cargo audit --no-fetch` (cargo-audit 0.23.0, base RustSec au commit `5b2b7853b` du 19/12/2026 à 08:11, 1 662 avis) sur `spikes/ui-slint/Cargo.lock` (553 crates) : **aucune vulnérabilité**, 7 crates non maintenues.

- Compilées sous Windows : `chrono` 0.4.46 (RUSTSEC-2026-0543), par `i-slint-core` ; `pin-utils` 0.1.1 (RUSTSEC-2026-0441), par `spin_on` dans la macro `slint!` (à la compilation seulement).
- Pas compilées sous Windows : `ttf-parser` 0.25.1 (RUSTSEC-2026-0192, décorations de fenêtre Wayland), `zvariant`, `zvariant_derive`, `zbus_names` (RUSTSEC-2026-0370, 0372, 0371, accessibilité sous Linux), `bincode` 2.0.1 (RUSTSEC-2025-0141, dans `Cargo.lock` mais compilée nulle part).

`cargo deny --config ../../deny.toml check` (cargo-deny 0.22.3, configuration du dépôt) : avis, interdictions et sources : OK. **Licences refusées** : les 12 crates de Slint (`GPL-3.0-only OR LicenseRef-Slint-Royalty-free-2.0 OR LicenseRef-Slint-Software-3.0`), `clipboard-win` et `error-code` (BSL-1.0), `ksni` (Unlicense). Le plan UI devra les autoriser dans `deny.toml`, avec la licence choisie pour Slint.

Contrôles du code du spike : `cargo clippy --all-targets -- -D warnings` et `cargo fmt --check` sans remarque.

## Points à suivre

1. Faire passer au porteur la liste « À vérifier par le porteur ».
2. Plan UI : crate d'interface en `unsafe_code = "deny"` avec le garde-fou décrit dans « Autres constats », police à chasse fixe libre embarquée, `StyledText` sélectionnable pour les messages, règle de taille calée pour le titre, `TouchArea` au-dessus d'`AboutSlint` et interdiction de `Platform.open-url`, fonctionnalités par défaut de Slint réduites, licences dans `deny.toml`, état « salon courant » exposé au lecteur d'écran.
3. Linux et macOS : rendu, accessibilité (AT-SPI, VoiceOver) et paquets, sur un poste ou dans GitHub Actions.
4. Choisir et essayer l'outil de paquets (cargo-packager recommandé) avec l'accord du porteur pour les outils qu'il télécharge.
