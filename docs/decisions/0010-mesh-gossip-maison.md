# 0010 - Mesh : gossip maison minimal

- **Date** : 18/12/2026
- **Statut** : acceptée (conception validée le 18/12/2026).

## Contexte

Les messages d'un salon doivent atteindre tous ses membres sans serveur, avec peu de connexions Tor par machine. libp2p gossipsub a été envisagé, mais je n'ai trouvé aucun support des connexions entrantes par service onion dans libp2p (vérifié le 18/12/2026).

## Décision

- **Un sujet par salon.** Pour un salon privé, l'identifiant du sujet est opaque, dérivé d'un secret du groupe.
- **6 voisins par salon et par nœud** (valeur par défaut de GossipSub), ou tous les membres si le salon en compte 7 au plus.
- **Déduplication** par identifiant de message (empreinte), avec un cache des messages vus.
- **Rattrapage** par échange de résumés : chaque nœud dit ce qu'il a, l'autre demande ce qui lui manque. Couvre l'éphémère de moins de 12 h et l'historique permanent manqué.
- **Qui relaie** : dans un salon privé, seuls ses membres. Dans le lobby et les salons publics, tout participant.
- **Avant de relayer** : vérification de la signature, de la preuve de travail, de la limite de débit de l'auteur et de la liste des bannis.
- **Format** : binaire strict et borné, numéro de version de protocole dans chaque enveloppe.

## Conséquences

- Le mesh réduit le nombre de connexions par machine, pas la bande passante (modèle de capacité du cadrage).
- Les paramètres fins (caches, intervalles, protocole de rattrapage exact) sont laissés au constructeur et testés sur un banc simulé (20, 200 et 2 000 nœuds).
- Pour les salons privés, ils sont fixés et mesurés dans l'[ADR 0015](0015-mesh-des-salons-prives.md) (plan 4).
- Pour la liste des salons et les salons publics (liaisons publiques, sujet opaque d'un salon privé visible, anti-spam avant relais), voir l'[ADR 0020](0020-salons-publics-et-liste.md) (plan 5).
