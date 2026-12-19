# 0009 - Stockage local : redb, chiffré enregistrement par enregistrement

- **Date** : 18/12/2026
- **Statut** : acceptée, construction fixée par le plan 1 (décision du porteur : approche « tout en Rust »), format 2 fixé par le plan 2 (clé de données enveloppée, validée par le porteur le 19/12/2026).

## Contexte

Il faut stocker chiffrés les contacts, les clés, l'état des groupes MLS, les messages permanents et les réglages. SQLCipher (fichier entier chiffré) a été écarté avec l'approche « briques en C ». Le porteur a choisi le tout en Rust.

## Décision

- **Base redb** (Rust, transactionnelle).
- **Mot de passe** : normalisé en NFC avant d'être compté (8 caractères au moins) et dérivé, pour qu'un même mot de passe tapé en caractères composés ou décomposés (clavier, méthode de saisie, système) donne la même clé.
- **Clé d'enveloppe** : Argon2id (version 0x13) sur le mot de passe et un sel aléatoire de 16 octets, sortie de 32 octets. Paramètres par défaut : 128 Mio, 3 passes, 1 fil, enregistrés dans la base donc modifiables plus tard.
- **Clé de données (format 2)** : 32 octets aléatoires, tirés à la création du profil. Elle est enveloppée sous la clé d'enveloppe par XChaCha20-Poly1305 (ligne `wrap` de `meta`, 72 octets : nonce de 24 octets, clé chiffrée, étiquette). Les données associées de l'enveloppe sont `akiba/store/v2/wrap`, le sel et les coûts d'Argon2id : baisser les coûts enregistrés fait paraître le mot de passe faux, au lieu d'ouvrir le profil avec une clé plus faible.
- **Changer de mot de passe** (ou de coûts) ne réécrit que le sel, les coûts et l'enveloppe, avec un nouveau sel : les enregistrements ne sont pas rescellés. L'ancien mot de passe est vérifié en ouvrant l'enveloppe.
- **Sous-clés** : HKDF-SHA256 sans sel à partir de la clé de données, avec les informations `akiba/store/v1/aead` (chiffrement) et `akiba/store/v1/index` (clés d'enregistrement).
- **Clés des enregistrements** : HMAC-SHA256 avec la sous-clé d'index, sur l'octet de la table suivi de la clé logique. Aucun identifiant lisible dans le fichier.
- **Valeurs** :
  - chiffrement authentifié XChaCha20-Poly1305 de la crate RustCrypto `chacha20poly1305` (audit NCC Group de 2020 sur la version de l'époque), avec un nonce aléatoire de 24 octets (aléa du système) placé devant le chiffré ;
  - les données associées sont `akiba/store/v1`, l'octet de la table, puis la clé logique : chaque valeur est liée à sa table et à sa clé ;
  - avant chiffrement, la valeur est précédée de sa longueur (entier de 32 bits petit-boutiste) puis complétée de zéros jusqu'au palier : 256, 1 024, 4 096, 16 384, 65 536 octets, puis multiples de 65 536. Le retrait du remplissage est strict ;
  - 16 Mio au plus par valeur.
- **Un enregistrement de contrôle** vérifie la clé de données : il est scellé comme les autres valeurs, mais rangé dans la table `meta` (en clair) sous la clé `check`, pour que son absence se détecte sans le mot de passe. Une enveloppe qui ne s'ouvre pas signifie un mot de passe faux ; une enveloppe ouverte suivie d'un contrôle qui échoue signifie un profil endommagé.
- **Erreurs** : après le déverrouillage, un enregistrement qui ne s'authentifie pas est un profil endommagé (`Damaged`), jamais une erreur de stockage ; un échec de l'aléa du système est distinct d'un échec de déchiffrement ; un manque de mémoire pour Argon2id est une erreur d'entrée-sortie (`OutOfMemory`), pas un profil corrompu ; l'absence de la table des enregistrements est détectée à l'ouverture.
- **Création atomique** : tout le nouveau profil (y compris l'identité et le pseudo) est écrit dans `profile.redb.partial`, renommé en `profile.redb` seulement une fois complet ; en cas d'échec, le fichier partiel est supprimé, et un reste laissé par un arrêt brutal est effacé par la création suivante.
- **Droits** : sous Unix, le dossier du profil est créé ou remis en 0700 à chaque création et ouverture.
- **Secrets en mémoire** : clé d'enveloppe, clé de données, sous-clés et mot de passe normalisé effacés à la destruction (`zeroize`), sans contenu dans `Debug`.
- **Jamais de message éphémère ni de fichier temporaire** dans la base.

## Conséquences

- C'est un montage de chiffrement écrit par nous, pas une primitive. Il passe en revue de sécurité, avec des tests dédiés : enregistrements intervertis, nonce réutilisé, mot de passe faux.
- **Fuites assumées** : la taille du fichier et le nombre approximatif d'enregistrements. La table `meta` garde en clair la version du format, le sel, les coûts de la dérivation de clé, l'enveloppe de la clé de données et l'enregistrement de contrôle scellé.
- **Contraintes pour les plans suivants** : les enregistrements ne peuvent pas être listés (clés opaques), donc toute liste passe par des enregistrements d'index explicites. Un profil au format 1 (plan 1) est refusé (`UnsupportedFormat(1)`) : aucun vrai profil n'existait, il n'y a pas de migration.
- **Limite connue** : changer de mot de passe ne renouvelle pas la clé de données. Quelqu'un qui connaît l'ancien mot de passe et possède une copie du fichier d'avant le changement (sauvegarde, synchronisation, image disque), ou retrouve l'ancienne enveloppe dans les pages libérées de redb, ouvre aussi les données écrites après. Changer de mot de passe protège donc pour la suite, pas contre une fuite déjà faite de l'ancien mot de passe avec le fichier ; renouveler la clé de données (tout resceller dans un nouveau fichier) reste possible plus tard, puisque les listes passent par des index explicites.
- **Limite connue** : la normalisation NFC passe par les tampons internes de `unicode-normalization`, qui ne sont pas effacés ; seule la chaîne normalisée finale l'est.
- La couche de stockage est isolée : si le spike échoue, on peut revenir à SQLCipher sans toucher au reste.
