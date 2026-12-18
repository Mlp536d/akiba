# 0007 - Interface native en Rust avec Slint, sans webview

- **Date** : 18/12/2026
- **Statut** : acceptée (décision du porteur : interface en Rust natif. Choix de Slint plutôt qu'Iced, à confirmer au spike). Remplace la partie interface de l'ADR 0001.

## Contexte

L'ADR 0001 prévoyait Tauri, donc une interface web dans la webview du système. Le porteur a choisi le « tout en Rust ». Trois options ont été comparées :

| Option | Pour | Contre |
|---|---|---|
| TypeScript dans Tauri | Outils web les plus riches | Node.js et npm, et leur chaîne de dépendances |
| Rust en WebAssembly dans Tauri (Leptos) | Tout en Rust | La webview reste, la CSP doit autoriser WebAssembly |
| Rust natif, sans webview | Plus de webview : plus de fuite d'IP par elle, plus de faille de type XSS, un seul processus | Style des maquettes à refaire, copie de texte et accessibilité moins mûres |

## Décision

- **Interface native en Rust avec Slint**, dans le même processus que le cœur. Interface sur son propre fil d'exécution, cœur sur tokio, échanges par canaux.
- **Pourquoi Slint plutôt qu'Iced** : description d'interface déclarative, proche des maquettes, et accessibilité annoncée. La version officielle d'Iced (0.14, décembre 2025) n'a pas d'accessibilité, seulement des forks.
- **Licence** : licence gratuite de Slint pour les applications de bureau, avec la mention « Made with Slint » dans la fenêtre « About » (composant `AboutSlint`).
- **Cible visuelle** : maquettes validées dans `docs/maquettes/` (ambiance sombre, police à chasse fixe, titre BM Biscuit par paliers de 9 px selon la largeur, largeur minimale 640 px).
- **Règles** : rien n'est chargé depuis le réseau, polices embarquées, texte des messages toujours brut, images affichées seulement après ré-encodage par le cœur.

## Critères du spike

- BM Biscuit nette à 27, 36, 45 et 54 px.
- Liste de 10 000 messages fluide.
- Paliers selon la largeur, membres repliés sous 900 px.
- Saisie avec accents et méthodes de saisie, copie de texte depuis la liste des messages.
- Accessibilité (lecteur d'écran) sur au moins un OS.
- Paquets pour Windows, macOS et Linux.

## Conséquences

- Le risque « fuite d'IP par la webview », classé critique dans le cadrage, disparaît, ainsi que la CSP et l'IPC.
- Plan B : Iced, si Slint bloque au spike.
