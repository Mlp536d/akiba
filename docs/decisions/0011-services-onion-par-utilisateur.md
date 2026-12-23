# 0011 - Trois sortes de services onion par utilisateur

- **Date** : 18/12/2026, mise à jour le 19/12/2026 après le spike Tor et le 22/12/2026 (plan 2 : comptage des clés et sonde)
- **Statut** : acceptée (conception validée le 18/12/2026). Limite de clés autorisées mesurée au spike Tor ([rapport](../spikes/tor.md)), sous Windows.

## Contexte

Chaque utilisateur doit être joignable :
- par des inconnus dans le lobby et les salons publics ;
- par ses contacts et les membres de ses salons privés ;
- par la personne à qui il a donné une phrase.

Une adresse onion unique et durable permettrait à n'importe qui de suivre sa présence d'une session à l'autre, et exposerait le trafic privé à des inconnus.

## Décision

1. **Service public** : renouvelé à chaque session, sans restriction. Lobby, salons publics, réception des demandes de contact.
2. **Service privé** : durable, avec « restricted discovery » (autorisation client). Seuls les contacts et les co-membres des salons privés en ont la clé. Il porte les conversations privées et le trafic des salons privés. **150 clés autorisées au plus par service privé.**
3. **Service temporaire** : le temps d'une phrase de contact ou de salon, une heure au plus. Ses clés sont dérivées de la phrase par Argon2id.

## Limite mesurée (spike du 19/12/2026, arti-client 0.49.0, 3 points d'introduction)

- Jusqu'à 365 clés : descripteur complet publié, service joignable avec la clé (essais à 50, 100, 200, 250, 300, 340, 350, 355, 360 et 365).
- À partir de 375 clés : descripteur complet trop grand (plafond de 50 000 octets fixé par le consensus, couche intermédiaire remplie par paliers de 10 Kio), refusé par arti lui-même avant tout dépôt (375, 390, 400, 800).
- Piège entre 375 et 390 clés : arti publie d'abord un descripteur provisoire avec 1 ou 2 points d'introduction, qui passe ; le service est joignable, puis le descripteur complet est refusé et le service reste sur ce descripteur provisoire, sans pouvoir le mettre à jour ni le signaler.
- Au-delà, arti écrit une erreur dans son journal (« HsDesc was too large to upload »), mais l'état du service ne la signale pas (il reste « Bootstrapping ») : l'application doit compter les clés elle-même.
- Un client sans clé est toujours refusé, le plus souvent avec une erreur claire (« Onion service required authentication »).
- arti recommande 160 clés au plus, valeur calculée pour le pire cas de 20 points d'introduction. Le plafond de 150 garde cette marge si le nombre de points d'introduction augmente.

## Conséquences

- Le nombre de clés autorisées par service privé est plafonné à 150 par l'application, clé de la sonde comprise : 149 contacts au plus. L'ajout suivant est refusé avant d'atteindre arti (`AuthorizedClients`). Au-delà, il faudra un deuxième service privé, ouvert par l'application elle-même (plan 3).
- Dans la bibliothèque arti-client 0.49.0, la « restricted discovery » reste derrière une fonctionnalité expérimentale : un test du transport vérifie, à chaque montée de version d'arti, la publication avec 150 clés et le refus d'un client sans clé.
- L'application sait si son service privé est joignable en s'y connectant elle-même par Tor (sonde), jamais en lisant l'état d'arti : un essai isolé de 20 s, toutes les 15 s jusqu'au premier succès, puis toutes les 5 minutes. Après 3 échecs de suite, le service est déclaré injoignable et la sonde revient à 15 s.
- L'échec silencieux d'arti (descripteur trop grand ou refusé) doit aussi être relevé dans son journal par la couche `problems` du transport arti (`akiba_tor::problems`).
- Un test vérifie que l'adresse publique change à chaque session.
- Les nœuds d'amorçage du lobby utilisent un service public durable, avec les vanguards en mode « full ».
