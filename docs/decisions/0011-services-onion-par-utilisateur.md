# 0011 - Les services onion d'un utilisateur

- **Date** : 18/12/2026, mise à jour le 19/12/2026 après le spike Tor, le 22/12/2026 (plan 2 : comptage des clés et sonde) et le 24/12/2026 (plan 3 : un service privé par salon)
- **Statut** : acceptée (conception validée le 18/12/2026). Limite de clés autorisées mesurée au spike Tor ([rapport](../spikes/tor.md)), sous Windows.
- **Précisée** par l'[ADR 0017](0017-lobby-liste-des-salons.md) (26/12/2026) : le service public porte la liste des salons, les salons publics et les demandes d'entrée et de contact.
- **Renvoi** (02/01/2027) : liaisons et bornes du service public dans l'[ADR 0020](0020-salons-publics-et-liste.md), preuve de travail dans l'[ADR 0019](0019-preuve-de-travail.md). Il n'y a plus de nœud d'amorçage du lobby (ADR 0017) : la dernière conséquence ci-dessous ne s'applique plus.

## Contexte

Chaque utilisateur doit être joignable :
- par des inconnus dans le lobby et les salons publics ;
- par ses contacts et les membres de ses salons privés ;
- par la personne à qui il a donné une phrase.

Une adresse onion unique et durable permettrait à n'importe qui de suivre sa présence d'une session à l'autre, et exposerait le trafic privé à des inconnus.

## Décision

1. **Service public** : renouvelé à chaque session, sans restriction. Lobby, salons publics, réception des demandes de contact.
2. **Service privé des contacts** : durable, avec « restricted discovery » (autorisation client). Seuls les contacts en ont la clé. Il porte les conversations privées.
3. **Un service privé par salon** : durable tant qu'on est dans le salon, restreint de la même façon, avec ses propres clés (service, clé d'accès, sonde), tirées au hasard. Seuls les co-membres en ont la clé, et pendant 7 jours les personnes sorties du salon, pour l'apprendre. Il porte le trafic de ce salon. 20 salons au plus.
4. **Service temporaire** : le temps d'une phrase de contact ou de salon, une heure au plus. Ses clés sont dérivées de la phrase par Argon2id.

## Limite mesurée (spike du 19/12/2026, arti-client 0.49.0, 3 points d'introduction)

- Jusqu'à 365 clés : descripteur complet publié, service joignable avec la clé (essais à 50, 100, 200, 250, 300, 340, 350, 355, 360 et 365).
- À partir de 375 clés : descripteur complet trop grand (plafond de 50 000 octets fixé par le consensus, couche intermédiaire remplie par paliers de 10 Kio), refusé par arti lui-même avant tout dépôt (375, 390, 400, 800).
- Piège entre 375 et 390 clés : arti publie d'abord un descripteur provisoire avec 1 ou 2 points d'introduction, qui passe ; le service est joignable, puis le descripteur complet est refusé et le service reste sur ce descripteur provisoire, sans pouvoir le mettre à jour ni le signaler.
- Au-delà, arti écrit une erreur dans son journal (« HsDesc was too large to upload »), mais l'état du service ne la signale pas (il reste « Bootstrapping ») : l'application doit compter les clés elle-même.
- Un client sans clé est toujours refusé, le plus souvent avec une erreur claire (« Onion service required authentication »).
- arti recommande 160 clés au plus, valeur calculée pour le pire cas de 20 points d'introduction. Le plafond de 150 garde cette marge si le nombre de points d'introduction augmente.

## Conséquences

- Le nombre de clés autorisées par service privé est plafonné à **150** par l'application, clé de la sonde comprise : 149 contacts au plus. L'ajout suivant est refusé avant d'atteindre arti (`AuthorizedClients`).
- Dans un salon de 100 membres : 99 co-membres, la sonde, et 50 personnes sorties au plus ; au-delà, les sorties les plus anciennes perdent l'accès les premières.
- Les clés sont ainsi réparties sans deuxième service pour les contacts : ceux-ci gardent le leur, rien n'est à déplacer. Quitter un salon éteint son adresse, et deux salons n'ont pas d'adresse ni de clé communes : rien ne relie une personne d'un salon à l'autre par le réseau (son identité, elle, est la même).
- Deux cartes de membre qui montrent la même adresse ou la même clé d'accès : seule la première à l'avoir montrée est appelée et autorisée. Un membre qui copie la carte d'un autre ne s'enferme que lui-même. Limite : un nouveau venu ne connaît pas l'ordre d'avant son arrivée et départage par date d'arrivée.
- Coût : un service arti par salon, mesuré dans le [spike Tor](../spikes/tor.md).
- Dans la bibliothèque arti-client 0.49.0, la « restricted discovery » reste derrière une fonctionnalité expérimentale : un test du transport vérifie, à chaque montée de version d'arti, la publication avec 150 clés et le refus d'un client sans clé.
- L'application sait si son service privé est joignable en s'y connectant elle-même par Tor (sonde), jamais en lisant l'état d'arti : un essai isolé de 20 s, toutes les 15 s jusqu'au premier succès, puis toutes les 5 minutes. Après 3 échecs de suite, le service est déclaré injoignable et la sonde revient à 15 s.
- L'échec silencieux d'arti (descripteur trop grand ou refusé) doit aussi être relevé dans son journal par la couche `problems` du transport arti (`akiba_tor::problems`).
- Un test vérifie que l'adresse publique change à chaque session.
- Les nœuds d'amorçage du lobby utilisent un service public durable, avec les vanguards en mode « full ».
