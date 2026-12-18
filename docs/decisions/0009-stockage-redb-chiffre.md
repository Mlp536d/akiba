# 0009 - Stockage local : redb, chiffré enregistrement par enregistrement

- **Date** : 18/12/2026
- **Statut** : acceptée (décision du porteur : approche « tout en Rust »). La bibliothèque de chiffrement authentifié est à fixer au spike de stockage.

## Contexte

Il faut stocker chiffrés les contacts, les clés, l'état des groupes MLS, les messages permanents et les réglages. SQLCipher (fichier entier chiffré) a été écarté avec l'approche « briques en C ». Le porteur a choisi le tout en Rust.

## Décision

- **Base redb** (Rust, transactionnelle).
- **Clé du profil** dérivée du mot de passe par Argon2id, avec des paramètres calibrés sur une machine modeste.
- **Clés des enregistrements** remplacées par une empreinte à clé : aucun identifiant lisible dans le fichier.
- **Valeurs** :
  - chiffrement authentifié avec un nonce aléatoire. Bibliothèque : celle de libcrux (déjà présente, ADR 0008) ou celle de RustCrypto, choix fixé au spike ;
  - les données associées lient chaque valeur à sa table et à sa clé ;
  - les valeurs sont complétées jusqu'à des tailles par paliers.
- **Un enregistrement de contrôle** vérifie le mot de passe.
- **Jamais de message éphémère ni de fichier temporaire** dans la base.

## Conséquences

- C'est un montage de chiffrement écrit par nous, pas une primitive. Il passe en revue de sécurité, avec des tests dédiés : enregistrements intervertis, nonce réutilisé, mot de passe faux.
- **Fuites assumées** : la taille du fichier et le nombre approximatif d'enregistrements.
- La couche de stockage est isolée : si le spike échoue, on peut revenir à SQLCipher sans toucher au reste.
