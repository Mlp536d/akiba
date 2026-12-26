# 0015 - Mesh des salons privés

- **Date** : 25/12/2026 (plan 4, tâche 10)
- **Statut** : acceptée (décisions du plan 4 validées par le porteur le 25/12/2026). Mesurée sur le banc simulé et, pour le délai d'un saut, sur le vrai réseau Tor (Windows, puis les 3 OS par `tor.yml`).
- **Précise** : l'[ADR 0010](0010-mesh-gossip-maison.md), dont elle fixe les paramètres pour les salons privés. Le lobby et les salons publics (sujet opaque, preuve de travail) viennent au plan 5.

## Contexte

Au plan 3, un message d'un salon n'allait qu'aux membres liés à son auteur ; les autres l'avaient par rattrapage, toutes les 5 min. Un salon vise 100 membres, et une machine ne peut pas garder une liaison Tor avec chacun. L'ADR 0010 laissait au constructeur le nombre de liaisons, les caches, les limites et le rattrapage exact, à vérifier sur un banc de 20, 200 et 2 000 nœuds.

## Décision

1. **Voisins** (décision 2) : `min(6, membres - 1)` liaisons visées, 12 acceptées au plus. Au-delà, un appel est refusé après la preuve par `RoomBody::Busy`, et l'appelant essaie un autre membre un peu plus tard. Tous les quarts d'heure, si les 6 sont là, la liaison la plus ancienne que ce membre a appelée est fermée et un autre membre est appelé : deux moitiés du salon finissent par se croiser. Revue de fin de phase : un membre plein de liaisons entrantes ferme aussi la plus ancienne d'entre elles, et une liaison qu'il a appelée n'est jamais refusée tant qu'il garde une liaison entrante (la plus ancienne part à sa place). Des membres qui l'appellent les premiers ne peuvent donc pas le garder entre eux.
2. **Ordre des appels** (décision 3) : membres classés par `SHA-256(graine, identité)`, graine tirée au hasard à chaque quart d'heure. Déterministe dans les tests, imprévisible pour les autres membres.
3. **Accès inchangé** (décision 4) : le service du salon autorise tous les membres, et les anciens membres 7 jours. Une liaison avec un ancien membre ne compte pas parmi les voisins et ne reçoit jamais de relais.
4. **Relais** (décision 5) : un membre relaie les mêmes octets MLS qu'il a reçus, vers ses autres voisins membres (ni la source ni l'auteur), une fois le message ouvert, signé par son auteur pour ce salon, auteur membre et non banni, et rangé comme neuf. Un nouveau venu ne reçoit rien daté d'avant son arrivée, sauf un permanent quand l'historique est ouvert. Personne ne peut chiffrer à nouveau le message d'un autre ni le signer à sa place.
5. **Déduplication avant l'ouverture** (décision 6) : chaque `Live` porte la clé du message (auteur et identifiant), dans le chiffrement de la liaison. Une clé déjà vue n'est pas ouverte. Une clé n'est notée vue qu'après ouverture et vérification : un faux envoyé en premier ne bloque pas le vrai. Une clé qui ne correspond pas au message ouvert coupe la liaison. Cache : 65 536 clés, 1 h.
6. **Limites** (décision 7) : 30 messages par auteur et par 10 s, comptés par chaque membre ; au-delà, le message est rangé s'il est neuf mais pas relayé. Un auteur ne garde pas plus de 500 éphémères par salon chez un membre (le dixième des 5 000 du salon), en direct comme par rattrapage : un seul membre ne peut pas remplir le salon pour 12 h (revue finale). Un message dont la signature n'est pas celle de son expéditeur coupe la liaison : un relais honnête ne passe que ce qu'il a ouvert. Par liaison : 300 messages et 600 trames par 10 s, au-delà la liaison est coupée ; 300 relais envoyés par 10 s ; file de 1 000 relais au plus, en mémoire seulement (l'éphémère n'est jamais écrit sur disque).
7. **Protocole version 3** (décision 10) : `SESSION_VERSIONS = 3..=3`, `SUPPORTED_VERSIONS = 1..=3`, pour l'offre de la phrase de salon, `Live` et `Busy`.
8. **Code** : module `mesh` de `akiba-core`, sans entrée-sortie, appelé par `RoomHub` et le runtime, et repris tel quel par le banc.

## Mesures

**Délai d'un saut, vrai réseau Tor** (Windows 11, un seul PC, liaisons déjà établies, 12 sauts) : de 0,12 à 0,37 s, médiane 0,18 s ([spike Tor](../spikes/tor.md)). Sur les runners GitHub (`tor.yml`, 26/12/2026, trois profils, 6 sauts par OS) : 0,22 à 0,31 s sous macOS, 0,24 à 0,34 s sous Linux, 0,27 à 0,73 s sous Windows.

**Banc simulé** (`crates/akiba-core/tests/mesh_bench.rs`), délai par saut tiré entre 0,1 et 2,5 s (pessimiste : 1,3 s en moyenne contre 0,2 s mesuré). Partout, tout est livré (1,0) et aucun nœud hors du salon n'est atteint.

| Cas | P95 | Remarque |
|---|---|---|
| 20 membres | 2,17 s | max 3,62 s, 7,34 copies par message |
| 60 membres, un tiers hors ligne | 2,73 s | livré à tous les membres en ligne |
| 200 nœuds, 10 salons de 20 à 100 | 2,02 à 2,97 s | |
| 2 000 nœuds, un sujet | 4,05 s | max 5,52 s ; pire salon de 50 : 3,51 s |
| Deux moitiés de 8, réunies | 1,89 s | rencontre à la première rotation |
| Un membre inonde (600 messages en 30 s) | | 206 de 600 au plus chez un membre à deux sauts |

Les bornes tiennent : P95 < 5 s à 20 membres, < 10 s à 200 et 2 000.

## Limites acceptées

- **Un voisin peut retenir un message sans être vu** : il le reçoit et ne le relaie pas. Les autres l'ont par un autre voisin, sinon au prochain résumé (5 min) ou à la prochaine rotation (15 min).
- **Un membre voit qui relaie quoi parmi ses voisins** : il sait de quelle liaison vient chaque message, donc par où il passe. Il ne voit pas plus loin.
- **Un membre qui inonde** atteint ses voisins directs ; plus loin, ses messages sont rangés mais pas relayés au-delà de la limite, et arrivent par rattrapage dans les quotas des stores.
- **Points à revoir** (revue de fin de phase, plan 5) : un faux `Live` sous une clé inventée, portant les octets d'un message déjà ouvert, n'est pas repéré (sans effet, dans les limites de la liaison) ; un membre qui scelle de nouveau un message lu sous le cliquet de son auteur, loin en avant, fait perdre en direct les messages suivants de cet auteur pour l'époque, qui arrivent par rattrapage (5 min), au prix d'une liaison coupée.

## Conséquences

- Un message atteint tout le salon en quelques secondes, sans liaison entre chaque couple de membres.
- Le banc reste dans les tests ordinaires (17 à 22 s en debug) : à surveiller sur les machines de la CI.
- Le module `mesh` servira au lobby et aux salons publics (plan 5), avec la preuve de travail et le sujet opaque.
