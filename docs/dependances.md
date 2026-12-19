# Registre des dépendances

Une ligne par crate ajoutée, avec sa justification (règle : pas de nouvelle dépendance sans `cargo deny`, `cargo audit` et une justification).

La crate `akiba-policy` n'a aucune dépendance : ses tests lisent les fichiers du dépôt avec la bibliothèque standard et vérifient les règles que la revue seule laisserait passer (pas d'`unsafe` écrit à la main, avis ignorés identiques dans `deny.toml` et `.cargo/audit.toml`, pas de `panic = "abort"`, liens et texte brut dans les `.slint`, pas de tiret long dans les documents).

| Crate | Rôle | Justification | ADR |
|---|---|---|---|
| ed25519-dalek | Identité et signatures Ed25519 | Bibliothèque validée, signature stricte (`verify_strict`) et rejet des clés d'ordre faible | 0003 |
| sha2 | Empreinte courte (SHA-256) ; dans akiba-store, base de HKDF et de HMAC | Bibliothèque RustCrypto validée, séparation de domaine pour l'empreinte ; `zeroize` activée | 0009, 0012 |
| zeroize | Effacement des secrets en mémoire (dérivation `ZeroizeOnDrop` pour le texte des messages ; clés du profil, sous-clés et tampons de dérivation dans akiba-store) | Règle 3 de CLAUDE.md : `zeroize` sur les secrets | - |
| getrandom | Aléa du système | Seule source d'aléa du projet (graines de clés, sel du profil, nonces de chiffrement authentifié) | - |
| thiserror | Types d'erreur | Dérivation des erreurs, sans code à l'exécution | - |
| serde | Sérialisation des types du protocole | Standard de fait, dérivation sans code à l'exécution, requis par postcard | - (conception 6.1) |
| postcard | Format binaire des messages | Format binaire strict et borné, sans auto-description (conception 6.1) ; fonctionnalités par défaut désactivées pour éviter `heapless` (avis cargo audit) | - |
| proptest | Tests par propriétés (développement) | Vérifie que le décodage ne panique sur aucune entrée ; dépendance de développement seulement | - |
| argon2 | Dérivation de la clé du profil (Argon2id) | Bibliothèque RustCrypto, Argon2id version 0x13 ; fonctionnalités par défaut désactivées (pas de format PHC), `zeroize` activée : la crate efface le hachage initial et le hachage final ; la mémoire de travail (blocs dérivés du mot de passe) est un tampon `Zeroizing` appartenant à `derive_master_key`, effacé à sa destruction | 0009 |
| hkdf | Sous-clés du profil (HKDF-SHA256) | Bibliothèque RustCrypto, une sous-clé par usage (chiffrement, index) | 0009 |
| hmac | Clés d'enregistrement (HMAC-SHA256) | Bibliothèque RustCrypto, identifiants illisibles dans le fichier ; `zeroize` activée | 0009 |
| chacha20poly1305 | Chiffrement des enregistrements (XChaCha20-Poly1305) | Bibliothèque RustCrypto (audit NCC Group de 2020 sur la version de l'époque), nonce aléatoire de 24 octets ; `zeroize` activée | 0009 |
| redb | Base locale du profil | Base clé-valeur embarquée en Rust pur, transactionnelle ; voit des clés opaques et des valeurs scellées dans la table `r`, plus la table `meta` en clair (version, sel, coûts de dérivation, enregistrement de contrôle scellé) | 0009 |
| tempfile | Tests (développement) | Dossiers temporaires pour les tests de la base ; dépendance de développement seulement | - |
| libfuzzer-sys | Fuzzing des parseurs réseau (développement) | Moteur libFuzzer de LLVM pour cargo-fuzz ; seulement dans `fuzz/`, projet hors workspace compilé en nightly, jamais livré ; licence (MIT ou Apache-2.0) et NCSA, cette dernière autorisée pour cette seule crate dans `deny.toml` ; tire `arbitrary` (MIT ou Apache-2.0) | - |
| unicode-normalization | Normalisation NFC du mot de passe du profil | Un même mot de passe saisi en caractères composés ou décomposés doit donner la même clé ; crate de l'équipe unicode-rs, (MIT ou Apache-2.0) et Unicode-3.0, tire `tinyvec` (Zlib, MIT ou Apache-2.0), sans code `unsafe` à nous | 0009 |
