# Registre des dépendances

Une ligne par crate ajoutée, avec sa justification (règle : pas de nouvelle dépendance sans `cargo deny`, `cargo audit` et une justification).

La crate `akiba-policy` n'a aucune dépendance : ses tests lisent les fichiers du dépôt avec la bibliothèque standard et vérifient les règles que la revue seule laisserait passer (pas d'`unsafe` écrit à la main, avis ignorés identiques dans `deny.toml` et `.cargo/audit.toml`, pas de `panic = "abort"`, liens et texte brut dans les `.slint`, pas de tiret long dans les documents).

| Crate | Rôle | Justification | ADR |
|---|---|---|---|
| ed25519-dalek | Identité et signatures Ed25519 | Bibliothèque validée, signature stricte (`verify_strict`) et rejet des clés d'ordre faible | 0003 |
| sha2 | Empreinte courte (SHA-256) ; dans akiba-store, base de HKDF et de HMAC ; dans akiba-mls, empreinte des commits pour le départage | Bibliothèque RustCrypto validée, séparation de domaine pour l'empreinte ; `zeroize` activée | 0009, 0012 |
| zeroize | Effacement des secrets en mémoire (dérivation `ZeroizeOnDrop` pour le texte des messages ; clés du profil, sous-clés et tampons de dérivation dans akiba-store) | Règle 3 de CLAUDE.md : `zeroize` sur les secrets | - |
| getrandom | Aléa du système | Seule source d'aléa du projet (graines de clés, sel du profil, nonces de chiffrement authentifié) | - |
| thiserror | Types d'erreur | Dérivation des erreurs, sans code à l'exécution | - |
| serde | Sérialisation des types du protocole | Standard de fait, dérivation sans code à l'exécution, requis par postcard | - (conception 6.1) |
| postcard | Format binaire des messages | Format binaire strict et borné, sans auto-description (conception 6.1) ; fonctionnalités par défaut désactivées pour éviter `heapless` (avis cargo audit) | - |
| proptest | Tests par propriétés (développement) | Vérifie que le décodage ne panique sur aucune entrée ; dépendance de développement seulement | - |
| argon2 | Dérivation de la clé du profil (Argon2id) | Bibliothèque RustCrypto, Argon2id version 0x13 ; fonctionnalités par défaut désactivées (pas de format PHC), `zeroize` activée : la crate efface le hachage initial et le hachage final ; la mémoire de travail (blocs dérivés du mot de passe) est un tampon `Zeroizing` appartenant à `derive_master_key`, effacé à sa destruction | 0009 |
| hkdf | Sous-clés du profil et de la phrase de contact (HKDF-SHA256) | Bibliothèque RustCrypto, une sous-clé par usage (chiffrement, index ; adresse, autorisation, poignée de main, code) | 0009, 0011 |
| hmac | Clés d'enregistrement (HMAC-SHA256) | Bibliothèque RustCrypto, identifiants illisibles dans le fichier ; `zeroize` activée | 0009 |
| chacha20poly1305 | Chiffrement des enregistrements et des trames de l'échange par phrase (XChaCha20-Poly1305) | Bibliothèque RustCrypto (audit NCC Group de 2020 sur la version de l'époque), nonce aléatoire de 24 octets ; `zeroize` activée | 0009 |
| redb | Base locale du profil | Base clé-valeur embarquée en Rust pur, transactionnelle ; voit des clés opaques et des valeurs scellées dans la table `r`, plus la table `meta` en clair (version, sel, coûts de dérivation, enregistrement de contrôle scellé) | 0009 |
| tempfile | Tests (développement) | Dossiers temporaires pour les tests de la base ; dépendance de développement seulement | - |
| openmls | Groupes MLS (conversations privées, puis salons privés) | Implémentation de référence de MLS (RFC 9420) ; épinglée en `=0.10.0-rc.3` sur décision du porteur du 19/12/2026 (la 0.10 stable n'est pas sortie ; la 0.9.2 traîne RUSTSEC-2026-0329, -0330 et -0331), à remplacer par la 0.10.0 dès sa sortie ; fonctionnalité `draft-ietf-mls-pq-ciphersuites` pour la suite X-Wing | 0008 |
| openmls_libcrux_crypto | Fournisseur cryptographique d'OpenMLS (X-Wing, ChaCha20-Poly1305, SHA-256, Ed25519, HPKE) | Seul fournisseur qui propose la suite 0x004D ; épinglé en `=0.5.0-rc.3` avec OpenMLS ; tire libcrux (Cryspen, code en partie vérifié formellement) et hpke-rs (MPL-2.0, autorisée pour ces seules crates dans `deny.toml`, utilisées sans modification) ; `cargo audit` signale `proc-macro-error2` non maintenue (RUSTSEC-2026-0173), macro de compilation tirée par hax-lib-macros, sans code à l'exécution | 0008 |
| openmls_traits | Interfaces d'OpenMLS (`Signer`, `OpenMlsProvider`) | Nécessaire pour l'adaptateur de signature sur la clé d'identité (sans `openmls_basic_credential`) ; épinglé en `=0.7.0-rc.3` avec OpenMLS | 0008 |
| libfuzzer-sys | Fuzzing des parseurs réseau (développement) | Moteur libFuzzer de LLVM pour cargo-fuzz ; seulement dans `fuzz/`, projet hors workspace compilé en nightly, jamais livré ; licence (MIT ou Apache-2.0) et NCSA, cette dernière autorisée pour cette seule crate dans `deny.toml` ; tire `arbitrary` (MIT ou Apache-2.0) | - |
| unicode-normalization | Normalisation NFC du mot de passe du profil | Un même mot de passe saisi en caractères composés ou décomposés doit donner la même clé ; crate de l'équipe unicode-rs, (MIT ou Apache-2.0) et Unicode-3.0, tire `tinyvec` (Zlib, MIT ou Apache-2.0), sans code `unsafe` à nous | 0009 |
| tokio | Flux asynchrones, minuteries et canaux d'akiba-tor ; tâches du runtime dans akiba-core | Moteur asynchrone de référence, déjà imposé par arti ; fonctionnalités limitées à `io-util`, `sync` et `time`, plus `rt` (tâches) et `macros` (`select!`) dans akiba-tor et akiba-core ; `net` n'est activée que par arti | 0002 |
| tracing | Journaux du runtime d'akiba-core et du transport | Déjà tirée par arti, qui écrit ses propres journaux avec ; fonctionnalités par défaut désactivées (`std` seule). N'écrit rien sans abonné ; un test vérifie que ni message, ni phrase, ni code, ni adresse n'y passe | - |
| arti-client, tor-hsservice, tor-rtcompat, tor-cell, tor-config, tor-guardmgr, tor-keymgr, tor-proto | Client Tor embarqué : services onion, connexions, « restricted discovery », vanguards | Seule implémentation de Tor en Rust, projet Tor (ADR 0002) ; les crates `tor-*` ne servent qu'aux types que `arti-client` ne réexporte pas. API expérimentales activées (`experimental-api`, `restricted-discovery`, `ephemeral-keystore`) : version à remonter avec les tests du transport. Embarque SQLite (C, `static-sqlite`) pour le cache de l'annuaire | 0002, 0011 |
| rustls | Choix du moteur cryptographique de TLS pour arti : `ring` | arti ne choisit pas de moteur et ne démarre pas sans ; `ring` (Rust, C et assembleur, sans CMake) plutôt qu'aws-lc-rs. rustls le marque déprécié faute d'échange de clés post-quantique : TLS ne couvre ici que le lien vers le premier relais, les messages gardent X-Wing | 0002 |
| futures | Lecture des flux d'arti (`StreamExt`) | Déjà tirée par arti, dont l'API rend des `futures::Stream` | 0002 |
| tracing-subscriber | Couche qui relève dans les journaux d'arti les descripteurs trop grands ou refusés | arti ne signale ces échecs que dans ses journaux ; fonctionnalité `registry` seule | 0011 |
| tor-hscrypto | Clés et adresses des services onion | Crate du projet arti : même dérivation et même format d'adresse que le client Tor utilisé, rien de réécrit | 0002, 0011 |
| tor-llcrypto | Clés Ed25519 et X25519 au format d'arti | Crate du projet arti, enveloppe de dalek ; tire `rsa` (RUSTSEC-2023-0071, avis ignoré : arti ne fait que vérifier des signatures RSA de relais, l'attaque vise les opérations sur la clé privée), inscrit `crypto-bigint` 0.5.5 dans `Cargo.lock` sans jamais la compiler (RUSTSEC-2026-0387, avis ignoré avec l'accord du porteur du 22/12/2026, à revérifier à chaque montée de version d'arti), et tire `humantime`, `paste`, non maintenues (RUSTSEC-2026-0542, RUSTSEC-2024-0436), simples avertissements | 0002, 0011 |
| safelog | Affichage explicite d'une adresse onion complète | Crate du projet arti, déjà tirée par tor-hscrypto : seul moyen d'accéder au format complet, arti masquant les adresses par défaut | 0002 |

## Données embarquées

| Donnée | Rôle | Justification | Licence |
|---|---|---|---|
| Liste de mots de l'EFF (7 776 mots) | Phrases de contact de six mots | Liste publique conçue pour être lue et dictée sans erreur, 77 bits pour six mots ; SHA-256 figé par un test, détails dans `crates/akiba-core/data/README.md` | CC BY 4.0, attribution dans la fenêtre « À propos » |
