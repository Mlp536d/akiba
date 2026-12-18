# 0008 - Bibliothèque post-quantique : libcrux, via OpenMLS

- **Date** : 18/12/2026
- **Statut** : acceptée (conception validée le 18/12/2026).

## Contexte

L'ADR 0003 retient OpenMLS avec la suite X-Wing. Candidates pour ML-KEM : libcrux, aws-lc-rs, RustCrypto.

- La suite X-Wing d'OpenMLS n'existe qu'avec le fournisseur `openmls_libcrux_crypto` (vérifié le 18/12/2026 sur docs.rs et l'annonce de Cryspen).
- aws-lc-rs fournit ML-KEM, mais l'utiliser avec OpenMLS demanderait d'écrire nous-mêmes le code de liaison.
- libcrux est pré-1.0. En 2026, Nadim Kobeissi y a signalé 13 failles (« Verification Theatre », ePrint 2026/192). Une partie est corrigée d'après les avis de sécurité publiés, mais rien ne confirme que toutes le sont.

## Décision

- **libcrux**, par le fournisseur `openmls_libcrux_crypto`, pour MLS (salons privés, conversations privées) et pour HPKE (demandes de contact).
- Pas de bibliothèque post-quantique supplémentaire.

## Conséquences

- Les deux moitiés de l'hybride (X25519 et ML-KEM) viennent de la même bibliothèque. L'hybride protège contre une cassure de l'algorithme ML-KEM, pas contre un bug de libcrux.
- Parades : versions épinglées, suivi des avis de sécurité (RustSec, GitHub), vecteurs de test officiels NIST pour ML-KEM.
- Une correction urgente de libcrux passe par une nouvelle version d'Akiba, annoncée dans le lobby (ADR 0012).
