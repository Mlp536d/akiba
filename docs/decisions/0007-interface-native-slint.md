# 0007 - Interface native en Rust avec Slint, sans webview

- **Date** : 18/12/2026, mise à jour le 19/12/2026 après le spike interface et le 23/12/2026 (vérifications du porteur)
- **Statut** : acceptée (décision du porteur : interface en Rust natif). Slint est **confirmé** plutôt qu'Iced : le spike de la phase 0 ([rapport](../spikes/interface.md)) ne trouve aucun point bloquant sous Windows, et le porteur a validé les 9 points de sa liste de vérifications le 23/12/2026 (échelle réelle à 125 et 150 %, touches mortes, IME japonais, presse-papiers, Narrateur, fluidité, aspect, fenêtre « About », largeur minimale). Linux et macOS restent à vérifier. Remplace la partie interface de l'ADR 0001.

## Contexte

L'ADR 0001 prévoyait Tauri, donc une interface web dans la webview du système. Le porteur a choisi le « tout en Rust ». Trois options ont été comparées :

| Option | Pour | Contre |
|---|---|---|
| TypeScript dans Tauri | Outils web les plus riches | Node.js et npm, et leur chaîne de dépendances |
| Rust en WebAssembly dans Tauri (Leptos) | Tout en Rust | La webview reste, la CSP doit autoriser WebAssembly |
| Rust natif, sans webview | Plus de webview : plus de fuite d'IP par elle, plus de faille de type XSS, un seul processus | Style des maquettes à refaire, copie de texte et accessibilité moins mûres |

## Décision

- **Interface native en Rust avec Slint**, dans le même processus que le cœur. Interface sur son propre fil d'exécution, cœur sur tokio, échanges par canaux.
- **Pourquoi Slint plutôt qu'Iced** : description d'interface déclarative, proche des maquettes, et accessibilité annoncée. La version officielle d'Iced (0.14, décembre 2025) n'a pas d'accessibilité, seulement des forks. Sous Windows, le spike voit les noms, les rôles et les états de l'interface Slint dans l'arbre UI Automation ; le porteur a validé à l'écoute ce que le Narrateur en lit.
- **Licence** : licence gratuite de Slint (« Royalty-free 2.0 ») pour les applications de bureau. Sa condition d'attribution : afficher le composant `AboutSlint` dans un écran « About » accessible depuis le haut de l'application (sinon dans l'écran de démarrage), ou publier le badge Slint sur une page web publique. Akiba prend la première option : bouton « About » de la barre du haut. L'autre licence possible est la GPL 3.
- **Cible visuelle** : maquettes validées dans `docs/maquettes/` (ambiance sombre, police à chasse fixe, titre BM Biscuit par paliers de 9 px selon la largeur, largeur minimale 640 px).
- **Règles** : rien n'est chargé depuis le réseau, polices embarquées, texte des messages toujours brut, images affichées seulement après ré-encodage par le cœur.

### Précisions issues du spike (19/12/2026)

- **Titre** : taille calée sur la grille physique, pas une taille logique fixe. Module m = min(arrondi(T × s / 9), plancher((L - 12) × s / 37)), titre de 9 × m pixels physiques (T : taille du palier, L : largeur de la colonne de gauche, s : facteur d'échelle). À 100 % et 200 %, ce sont les tailles de la maquette ; à 125 et 150 %, les tailles fixes donnent un titre flou.
- **Texte des messages** : `StyledText` avec `selectable: true`, texte passé en argument interpolé de `@markdown` (ou `StyledText::from_plain_text`), jamais comme format. Sélection à la souris et Ctrl+C, et les messages ne deviennent pas des arrêts de Tab (contrairement à un `TextInput` en lecture seule).
- **Liste des messages** : `ListView` enveloppée dans un `FocusScope` (flèches, pages, début, fin, `accessible-delegate-focus`), car la `ListView` seule ne prend pas le focus clavier.
- **`AboutSlint` ouvre `https://slint.dev` dans le navigateur au clic**, donc hors Tor : une `TouchArea` posée par-dessus absorbe le clic, le composant reste affiché tel quel. Ni le clavier ni l'action d'accessibilité (Invoke d'UI Automation) ne mènent au lien : le logo n'a ni focus ni action (vérifié par test et dans l'arbre UI Automation, Slint 1.19.1). Ailleurs, les liens ne sont pas cliquables dans le MVP et `Platform.open-url` est interdit ; si l'ouverture d'un lien dans le navigateur du système arrive plus tard, elle passera seulement par l'avertissement explicite décrit dans [securite.md](../securite.md), jamais automatiquement.
- **`unsafe_code`** : la crate d'interface passe de `forbid` à `deny`. Le code généré par Slint contient des macros marquées `#[allow(unsafe_code)]`, que `forbid` refuse. Mais sous `deny`, le code écrit à la main peut lui aussi s'exempter par un `#[allow(unsafe_code)]` local : seul `forbid` l'empêche. Une crate ne peut pas non plus combiner `[lints] workspace = true` avec la surcharge d'un seul lint : la crate d'interface a donc sa propre table `[lints]`. Garde-fou pour le plan 2 : garder `slint::include_modules!()` dans une toute petite crate en `deny` qui ne fait que réexporter les types générés, et mettre tout le code d'interface écrit à la main dans une crate en `forbid` (à vérifier avec Slint), ou bien faire refuser par la CI `allow(unsafe_code)` et `unsafe` dans les sources écrites à la main. C'est une exception à la règle 8 de `CLAUDE.md` (`unsafe` interdit sans ADR), formalisée par l'[ADR 0013](0013-exception-unsafe-code-interface.md), qui retient les deux crates.
- **Moteur de rendu** : femtovg (OpenGL), celui par défaut. Le moteur logiciel sert aux tests (backend de test de Slint, sans fenêtre).
- **Police à chasse fixe** : le spike utilise Consolas du système ; l'application embarque JetBrains Mono 2.304 (OFL, `assets/fonts/jetbrains-mono/`). Les caractères absents des polices embarquées (japonais, emoji) viennent des polices du système.
- **Paquets** : outil recommandé cargo-packager (`.msi` ou NSIS, `.app` et `.dmg`, `.deb` et AppImage), à essayer avec l'accord du porteur pour les outils qu'il télécharge. L'exécutable Windows dépend du runtime Visual C++ (`VCRUNTIME140.dll`).

## Versions (spike du 19/12/2026)

- slint, slint-build et i-slint-backend-testing 1.19.1 (Rust 1.100.1). Backend winit 0.30.13, moteur femtovg 0.28.0, accessibilité accesskit_windows 0.35.3, texte parley et fontique 0.12.0.
- `cargo audit` (base RustSec du 19/12/2026) : aucune vulnérabilité ; crates non maintenues compilées sous Windows : `chrono` et `pin-utils`.
- `cargo deny` avec la configuration du dépôt : licences à ajouter, celle de Slint (`LicenseRef-Slint-Royalty-free-2.0`), BSL-1.0 (`clipboard-win`, `error-code`), et Unlicense (`ksni`, que la fonctionnalité `system-tray` tire sous Linux).

## Critères du spike

| Critère | Résultat sous Windows (19/12/2026) |
|---|---|
| BM Biscuit nette à 27, 36, 45 et 54 px | oui à 100 % ; à 125 et 150 % (échelle simulée), seulement avec la taille calée |
| Liste de 10 000 messages fluide | rendu sous 1,4 ms (molette à 16 ms), 3,5 ms au plus sous 2 ms, temps processeur seulement ; aucun intervalle entre images au-dessus de 25 ms ; première image en 0,24 s, 85 à 91 Mio |
| Paliers selon la largeur, membres repliés sous 900 px | oui, largeur minimale de 640 px appliquée par Windows |
| Saisie avec accents et méthodes de saisie, copie de texte depuis la liste | oui par programme (caractères composés, texte brut, copie avec `StyledText`) ; touches mortes, IME japonais et presse-papiers réels validés par le porteur le 23/12/2026 |
| Accessibilité (lecteur d'écran) sur au moins un OS | tout au clavier ; noms, rôles et états exposés à UI Automation ; écoute du Narrateur validée par le porteur le 23/12/2026 |
| Paquets pour Windows, macOS et Linux | exécutable Windows de 15,7 Mio (13,7 avec strip et LTO) ; installateurs, macOS et Linux non vérifiés |

## Conséquences

- Le risque « fuite d'IP par la webview », classé critique dans le cadrage, disparaît, ainsi que la CSP et l'IPC. Il reste un chemin vers le réseau hors Tor : `Platform.open-url`, dont `AboutSlint` se sert. Le clic souris est bloqué, et ni le clavier ni l'accessibilité n'y mènent ; à revérifier à chaque mise à jour de Slint.
- Plan B : Iced, si Slint bloque au spike. **Non retenu** : aucun point bloquant.
- Plan UI : fonctionnalités par défaut de Slint réduites au nécessaire, licences dans `deny.toml`, état « salon courant » exposé au lecteur d'écran, et la liste de vérifications du porteur (rapport du spike) refaite sur la vraie interface. Linux et macOS restent à vérifier (rendu, AT-SPI et VoiceOver, paquets).
