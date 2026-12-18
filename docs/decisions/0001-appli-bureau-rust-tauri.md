# 0001 - Application de bureau en Rust, plutôt qu'une web app navigateur

- **Date** : 18/12/2026
- **Statut** : acceptée pour une application de bureau en Rust sur Windows, macOS et Linux. **Le choix de Tauri pour l'interface est remplacé par l'[ADR 0007](0007-interface-native-slint.md)** (interface native Slint, sans webview), le 18/12/2026.

## Contexte

Le projet visait d'abord une web app. Dans un navigateur, une page ne peut ni ouvrir de connexion réseau brute, ni faire tourner Tor, ni héberger de service onion. WebRTC, seule voie P2P du navigateur, passe en UDP hors de Tor et révèle l'adresse IP.

## Décision

Une application de bureau écrite en Rust, pour Windows, macOS et Linux.

La première version de cet ADR prévoyait une interface en HTML/TS dans la webview du système, via Tauri 2. Elle a été abandonnée en conception au profit d'une interface native en Rust (ADR 0007).

## Conséquences

- Tor est embarqué dans l'application, et tout le réseau passe par le cœur Rust.
- Diffusion et signature des binaires : voir l'ADR 0012.
- Interface en anglais.
