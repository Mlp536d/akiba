# 0003 - Chiffrement de groupe : MLS avec la suite hybride X-Wing

- **Date** : 18/12/2026
- **Statut** : acceptée (conception validée le 18/12/2026).

## Contexte

Il faut un chiffrement de groupe post-quantique, sans serveur. D'après le benchmark, aucune messagerie comparée n'offre de groupes post-quantiques. MLS (RFC 9420) est le standard du chiffrement de groupe :

- coût en log(n) pour les ajouts et les retraits de membres ;
- confidentialité persistante (forward secrecy) ;
- guérison après compromission.

OpenMLS propose une suite X-Wing (X25519 + ML-KEM-768, code 0x004D). Elle est expérimentale et n'a pas de numéro IANA, mais convient à un déploiement fermé où tous les clients utilisent OpenMLS, ce qui est notre cas.

## Décision

- **Salons privés et conversations privées** : OpenMLS avec la suite X-Wing. Une conversation privée est un groupe MLS de 2. Bibliothèque : [ADR 0008](0008-bibliotheque-ml-kem-libcrux.md).
- **Salons publics et lobby** : pas de MLS, puisque n'importe qui peut y entrer. Messages signés en Ed25519.
- **Demandes de contact** : HPKE avec la même suite hybride.
- **Signature interne de l'auteur** sur chaque message (identifiant du salon, du message, date, mode, empreinte du contenu), pour qu'un message retransmis (rattrapage, historique) ne puisse pas être falsifié par celui qui le relaie.
- **Qui modifie le groupe** :
  - seuls le owner et les modérateurs **proposent** d'ajouter, d'exclure ou de bannir quelqu'un d'autre ;
  - **n'importe quel membre valide** une proposition autorisée, un départ (`/part`) ou le renouvellement de ses propres clés ;
  - chaque membre renouvelle ses clés assez souvent pour que les clés d'un message éphémère disparaissent dans les 12 h ;
  - dans une conversation privée, les deux contacts ont les mêmes droits.
- **Ordre** : si deux validations arrivent pour la même époque, tous gardent celle du owner, puis celle du modérateur nommé le plus tôt, puis, entre simples membres, celle dont l'empreinte est la plus petite. L'auteur de la validation écartée la propose à nouveau.
- Aucune primitive crypto maison.

## Conséquences

- L'authentification reste en Ed25519, donc non post-quantique. Acceptable : la casser demande un ordinateur quantique pendant l'échange.
- Les tests couvrent les validations simultanées et la validation par un simple membre.
- Un numéro de version de protocole dans chaque message permettra de migrer vers la suite que l'IETF finira par standardiser.
