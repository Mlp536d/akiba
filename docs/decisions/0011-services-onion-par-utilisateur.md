# 0011 - Trois sortes de services onion par utilisateur

- **Date** : 18/12/2026
- **Statut** : acceptée (conception validée le 18/12/2026). Limite de clés autorisées à mesurer au spike Tor.

## Contexte

Chaque utilisateur doit être joignable :
- par des inconnus dans le lobby et les salons publics ;
- par ses contacts et les membres de ses salons privés ;
- par la personne à qui il a donné une phrase.

Une adresse onion unique et durable permettrait à n'importe qui de suivre sa présence d'une session à l'autre, et exposerait le trafic privé à des inconnus.

## Décision

1. **Service public** : renouvelé à chaque session, sans restriction. Lobby, salons publics, réception des demandes de contact.
2. **Service privé** : durable, avec « restricted discovery » (autorisation client, stabilisée dans arti 1.7.0). Seuls les contacts et les co-membres des salons privés en ont la clé. Il porte les conversations privées et le trafic des salons privés.
3. **Service temporaire** : le temps d'une phrase de contact ou de salon, une heure au plus. Ses clés sont dérivées de la phrase par Argon2id.

## Conséquences

- Le nombre de clés autorisées par service privé est limité par la taille du descripteur, à quelques centaines. Au-delà, l'utilisateur ouvre un deuxième service privé.
- Un test vérifie que l'adresse publique change à chaque session.
- Les nœuds d'amorçage du lobby utilisent un service public durable, avec les vanguards en mode « full ».
