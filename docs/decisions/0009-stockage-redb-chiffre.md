# 0009 - Stockage local : redb, chiffré enregistrement par enregistrement

- **Date** : 18/12/2026
- **Statut** : acceptée, construction fixée par le plan 1 (décision du porteur : approche « tout en Rust »).

## Contexte

Il faut stocker chiffrés les contacts, les clés, l'état des groupes MLS, les messages permanents et les réglages. SQLCipher (fichier entier chiffré) a été écarté avec l'approche « briques en C ». Le porteur a choisi le tout en Rust.

## Décision

- **Base redb** (Rust, transactionnelle).
- **Clé du profil** : Argon2id (version 0x13) sur le mot de passe et un sel aléatoire de 16 octets, sortie de 32 octets. Paramètres par défaut : 128 Mio, 3 passes, 1 fil, enregistrés dans la base donc modifiables plus tard.
- **Sous-clés** : HKDF-SHA256 sans sel à partir de la clé du profil, avec les informations `akiba/store/v1/aead` (chiffrement) et `akiba/store/v1/index` (clés d'enregistrement).
- **Clés des enregistrements** : HMAC-SHA256 avec la sous-clé d'index, sur l'octet de la table suivi de la clé logique. Aucun identifiant lisible dans le fichier.
- **Valeurs** :
  - chiffrement authentifié XChaCha20-Poly1305 de la crate RustCrypto `chacha20poly1305` (audit NCC Group de 2020 sur la version de l'époque), avec un nonce aléatoire de 24 octets (aléa du système) placé devant le chiffré ;
  - les données associées sont `akiba/store/v1`, l'octet de la table, puis la clé logique : chaque valeur est liée à sa table et à sa clé ;
  - avant chiffrement, la valeur est précédée de sa longueur (entier de 32 bits petit-boutiste) puis complétée de zéros jusqu'au palier : 256, 1 024, 4 096, 16 384, 65 536 octets, puis multiples de 65 536. Le retrait du remplissage est strict ;
  - 16 Mio au plus par valeur.
- **Un enregistrement de contrôle** vérifie le mot de passe : il est scellé comme les autres valeurs, mais rangé dans la table `meta` (en clair) sous la clé `check`, pour que son absence se détecte sans le mot de passe.
- **Secrets en mémoire** : clé du profil et sous-clés effacées à la destruction (`zeroize`), sans contenu dans `Debug`.
- **Jamais de message éphémère ni de fichier temporaire** dans la base.

## Conséquences

- C'est un montage de chiffrement écrit par nous, pas une primitive. Il passe en revue de sécurité, avec des tests dédiés : enregistrements intervertis, nonce réutilisé, mot de passe faux.
- **Fuites assumées** : la taille du fichier et le nombre approximatif d'enregistrements. La table `meta` garde en clair la version du format, le sel, les coûts de la dérivation de clé et l'enregistrement de contrôle scellé.
- **Contraintes pour les plans suivants** : les enregistrements ne peuvent pas être listés (clés opaques), donc toute liste passe par des enregistrements d'index explicites. La clé du profil vient directement du mot de passe : changer le mot de passe ou réajuster les coûts de dérivation oblige à resceller tous les enregistrements ; la décision d'une clé de données enveloppée sous la clé du mot de passe est à prendre avant le premier vrai profil.
- La couche de stockage est isolée : si le spike échoue, on peut revenir à SQLCipher sans toucher au reste.
