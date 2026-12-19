# 0008 - Bibliothèque post-quantique : libcrux, via OpenMLS

- **Date** : 18/12/2026, mise à jour le 19/12/2026 après le spike MLS
- **Statut** : acceptée (conception validée le 18/12/2026). Le spike de la phase 0 ([rapport](../spikes/mls.md)) confirme libcrux, avec une réserve sur la version stable d'OpenMLS (voir « Versions »).

## Contexte

L'ADR 0003 retient OpenMLS avec la suite X-Wing. Candidates pour ML-KEM : libcrux, aws-lc-rs, RustCrypto.

- La suite X-Wing d'OpenMLS n'existe qu'avec le fournisseur `openmls_libcrux_crypto` (vérifié le 18/12/2026 sur docs.rs et l'annonce de Cryspen, puis le 19/12/2026 dans le code : `openmls_rust_crypto` 0.6.0 ne propose pas 0x004D, seulement les suites du brouillon IETF).
- aws-lc-rs fournit ML-KEM, mais l'utiliser avec OpenMLS demanderait d'écrire nous-mêmes le code de liaison.
- libcrux est pré-1.0. En 2026, Nadim Kobeissi y a signalé 13 failles (« Verification Theatre », ePrint 2026/192). Une partie est corrigée d'après les avis de sécurité publiés, mais rien ne confirme que toutes le sont.

## Décision

- **libcrux**, par le fournisseur `openmls_libcrux_crypto`, pour MLS (salons privés, conversations privées) et pour HPKE (demandes de contact, par `hpke_seal` et `hpke_open` du même fournisseur).
- **Signature Ed25519 par libcrux aussi** : un `Signer` maison d'une vingtaine de lignes sur `OpenMlsCrypto::sign`, plutôt qu'`openmls_basic_credential`, qui tire ed25519-dalek, p256, p384 et ml-dsa. Toutes les primitives viennent alors de libcrux, sauf le générateur d'aléa des encapsulations HPKE (ChaCha20 de RustCrypto, alimenté par le système, choisi par hpke-rs-libcrux).
- Pas de bibliothèque post-quantique supplémentaire.

## Versions (spike du 19/12/2026)

- Dernières versions stables : openmls 0.9.2, openmls_libcrux_crypto 0.4.0, openmls_traits 0.6.0. Elles figent **libcrux-kem 0.0.9** (par hpke-rs-libcrux 0.7.0) et **libcrux-hmac-drbg 0.0.1**.
- `cargo audit` (base RustSec du 19/12/2026) : RUSTSEC-2026-0331 (libcrux-kem, panique au décodage d'une clé hybride trop courte), RUSTSEC-2026-0330 (libcrux-kem) et RUSTSEC-2026-0329 (libcrux-hmac-drbg). Les deux dernières ne sont pas atteintes par le chemin d'OpenMLS.
- **RUSTSEC-2026-0331 est atteignable** : une KeyPackage forgée avec une clé X-Wing de 32 octets passe la validation d'OpenMLS 0.9.2, puis fait paniquer le membre qui l'ajoute. Un invité malveillant peut donc faire planter celui qui l'invite.
- Versions candidates openmls 0.10.0-rc.3 et openmls_libcrux_crypto 0.5.0-rc.3 (15/12/2026) : libcrux-kem 0.0.12, plus aucun avis RustSec, l'ajout de la KeyPackage forgée rend une erreur au lieu de paniquer, et les scénarios des étapes 1 à 6 passent sans modification du code.
- Avis GitHub : tous ceux d'OpenMLS sont corrigés en 0.9.2 ; le seul avis du dépôt libcrux (GHSA-435g-fcv3-8j26) ne touche pas les versions utilisées. Les avis libcrux-kem et libcrux-hmac-drbg ne sont publiés que sur RustSec.

## Conséquences

- Les deux moitiés de l'hybride (X25519 et ML-KEM) viennent de la même bibliothèque. L'hybride protège contre une cassure de l'algorithme ML-KEM, pas contre un bug de libcrux.
- Parades : versions épinglées, suivi des avis de sécurité (RustSec **et** GitHub), vecteurs de test officiels NIST pour ML-KEM.
- **Plan 2** : partir sur OpenMLS 0.10 et openmls_libcrux_crypto 0.5 dès leur sortie stable. S'ils tardent, le porteur choisit entre épingler la version candidate et rester en 0.9.2 avec les avis justifiés dans `deny.toml`.
- **Dans tous les cas**, le cœur refuse toute KeyPackage ou feuille dont une clé HPKE n'a pas la taille X-Wing (1 216 octets) avant de la passer à OpenMLS : même la version candidate accepte la KeyPackage forgée à la validation. Isoler les appels à OpenMLS pour qu'une panique n'arrête pas l'application est à étudier au plan 2.
- Une correction urgente de libcrux passe par une nouvelle version d'Akiba, annoncée dans le lobby (ADR 0012).
