# Registre des dépendances

Une ligne par crate ajoutée, avec sa justification (règle : pas de nouvelle dépendance sans `cargo deny`, `cargo audit` et une justification).

| Crate | Rôle | Justification | ADR |
|---|---|---|---|
| ed25519-dalek | Identité et signatures Ed25519 | Bibliothèque validée, signature stricte (`verify_strict`) et rejet des clés d'ordre faible | 0003 |
| sha2 | Empreinte courte (SHA-256) | Bibliothèque RustCrypto validée, séparation de domaine pour l'empreinte | 0009, 0012 |
| zeroize | Effacement des secrets en mémoire | Règle 3 de CLAUDE.md : `zeroize` sur les secrets | - |
| getrandom | Aléa du système | Seule source d'aléa du projet (graines de clés) | - |
| thiserror | Types d'erreur | Dérivation des erreurs, sans code à l'exécution | - |
