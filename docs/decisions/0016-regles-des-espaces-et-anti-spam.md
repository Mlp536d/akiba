# 0016 - Règles des espaces, durées des messages et paliers contre le spam

- **Date** : 26/12/2026
- **Statut** : acceptée (règles du porteur, 26/12/2026). Sur quatre points qu'il m'a laissés, mes propositions sont retenues : ban à vie décidé par un humain, 300 caractères dans les espaces publics seulement, salon fermé sans modérateur dans les salons publics seulement, lobby toujours ouvert.
- **Précise ou remplace** : la conception (sections 5.1 à 5.8, 5.11), l'[ADR 0004](0004-messages-ephemeres-ou-permanents.md) (durée unique de 12 h), l'[ADR 0005](0005-modele-acces-lobby-contacts-salons.md) (contacts) et l'[ADR 0006](0006-medias-a-la-demande.md) (images dans les salons publics).
- **Remplacée en partie** par l'[ADR 0017](0017-lobby-liste-des-salons.md) (26/12/2026) : plus de lobby de discussion (ni 8 h, ni toujours ouvert), images permises dans les salons publics.

## Contexte

Avant le plan 5 (lobby et salons publics), le porteur a fixé des règles pour le lobby, la lutte contre le spam, la présence des modérateurs, la durée des messages et les contacts. Plusieurs existaient déjà en partie. D'autres changent du code déjà écrit aux phases 2 à 4 : durée éphémère fixe de 12 h (`EPHEMERAL_TTL`), 4 096 octets par message (`MAX_TEXT_BYTES`), images acceptées dans les salons publics.

Sans serveur, aucune autorité ne voit tout le trafic : chaque nœud juge sur ce qu'il reçoit, et les nœuds ne reçoivent pas tout au même moment. Une sanction automatique ne peut donc être appliquée que par chaque nœud chez lui. Une sanction que tout le monde applique de la même façon doit être signée par un owner ou un modérateur.

## Décision

### 1. Écrire seulement à qui est en ligne

- **Conversation privée** : la zone de saisie est grisée tant que le contact est hors ligne (« Offline: messages can't be delivered »). Il n'y a plus de file d'attente côté expéditeur.
- **Salon** : un message atteint les membres en ligne. Ceux qui reviennent avant la fin de sa durée le récupèrent par le rattrapage, auprès de n'importe quel membre en ligne (inchangé).

### 2. Lobby et salons publics : du texte, 300 caractères

- **Pas de fichier ni d'image** dans le lobby et les salons publics, seulement des messages texte. Une annonce d'image y est refusée par chaque nœud et n'est jamais relayée. Le porteur l'a demandé pour le lobby, je l'étends aux salons publics : mêmes inconnus, même risque.
- **300 caractères au plus** par message dans le lobby et les salons publics. On compte les points de code Unicode, pas les octets : un texte accentué n'est pas pénalisé. La borne de 4 096 octets reste la limite stricte du format.
- **Salons privés et conversations privées** : images toujours permises (ADR 0006), 4 096 octets de texte au plus (inchangé). 300 caractères y seraient trop courts pour une adresse ou un paragraphe.

### 3. Durée des messages

- **Choix** : éphémère pendant 1 h, 4 h, 8 h, 12 h ou 24 h, ou permanent.
- **L'auteur choisit** la durée de chaque message, comme il choisit déjà le mode. Le choix reste actif dans la conversation jusqu'au prochain changement. Par défaut : éphémère 12 h.
- **Le owner fixe la durée maximale** de son salon (24 h par défaut) et peut toujours imposer l'éphémère (« Ephemeral only »). Une durée plus longue que la limite du salon est ramenée à cette limite par chaque nœud.
- **Lobby** : éphémère uniquement, 8 h. Le owner du lobby peut changer cette durée, pas autoriser le permanent.
- **Format** : la durée fait partie du message signé par l'auteur, donc personne ne peut l'allonger en route. L'expiration vaut date d'envoi plus durée, avec la tolérance d'horloge actuelle (`MAX_FUTURE_SKEW`). Ce changement demande une nouvelle version du protocole.
- **Rattrapage** : il couvre l'éphémère de moins de 24 h au lieu de 12 h. Les quotas en mémoire (5 000 éphémères par salon, 500 par auteur) ne changent pas.
- **Images éphémères** : elles disparaissent avec leur annonce, à la fin de la durée choisie.

### 4. Contre le spam : quatre paliers

Les paliers 1 à 3 s'appliquent dans le lobby et les salons publics. Les salons privés gardent les limites de l'ADR 0015.

1. **Mode lent, automatique.** Chaque nœud applique la même limite de débit par auteur, en plus de la preuve de travail de chaque message. Il refuse aussi un texte identique au précédent du même auteur pendant 1 minute. L'app de l'auteur applique les mêmes règles avant l'envoi : elle impose un délai avant le message suivant au lieu de laisser partir un message qui serait refusé. Les valeurs de départ (de l'ordre de 5 messages par 10 s) sont mesurées et fixées au plan 5.
2. **Avertissement.** Dès qu'un auteur atteint la limite, son app lui affiche une notification : « Slow down: you'll be muted for 12 h if this continues ». Pas besoin d'un message réseau : l'app de l'auteur connaît les mêmes règles.
3. **Silence de 12 h.** Un auteur qui dépasse de nouveau la limite après l'avertissement est mis en silence pendant 12 h. Il reste connecté, mais ses messages ne sont plus ni affichés ni relayés.
   - **Automatique** : chaque nœud le décide chez lui, d'après ce qu'il a reçu. Les décisions se recoupent en pratique, sans être forcément identiques.
   - **Par un modérateur** : la nouvelle commande `/mute pseudo` est une sanction signée par le owner ou un modérateur, appliquée de la même façon par tous les nœuds pendant 12 h.
   - L'app de l'auteur lui montre le silence et l'heure de fin.
4. **Ban à vie, toujours décidé par un humain.** C'est le `/ban` actuel, signé par le owner ou un modérateur, valable jusqu'à un `/unban`. Après un silence suivi d'une récidive, l'app le suggère aux modérateurs (« Suggest ban »), mais ne le prononce jamais seule. Une erreur d'un algorithme ne doit pas exclure quelqu'un pour toujours.

**Nouvelle identité** : on ne change d'identité qu'en recréant un profil, par exemple avec une seconde copie de l'app dans un autre dossier, et la preuve de travail du profil (environ 1 minute) le freine. Un ban vise une clé, pas une personne : limite assumée (conception 5.7).

### 5. Bloquer quelqu'un

- **`/ignore pseudo`** masque ses messages chez soi, partout (inchangé).
- **Dans le lobby et les salons publics**, un nœud ne relaie plus non plus les messages de quelqu'un qu'il ignore. Avec 6 voisins par nœud, les autres les reçoivent par un autre chemin. Quand beaucoup de membres ignorent la même personne, ses messages vont donc moins loin.
- **Dans un salon privé**, `/ignore` ne fait que masquer. Les messages d'un membre continuent d'être relayés, et les messages MLS (ajouts, départs, changements de clés) ne sont jamais retenus, sinon l'état du salon divergerait chez les autres.

### 6. Le owner et les modérateurs portent leur salon

- **Salon public** : il n'est ouvert que si son owner ou au moins un modérateur est en ligne. Sinon, il est fermé : personne n'y entre et personne n'y écrit. Les messages déjà reçus restent visibles jusqu'à la fin de leur durée. L'annuaire affiche « offline ».
- **Salon privé** : la règle est un réglage du owner, « Moderator required », désactivé par défaut. Désactivé, le salon fonctionne sans eux (conception 5.2). Entre proches, cinq amis doivent pouvoir parler quand le owner dort.
- **Lobby** : toujours ouvert. C'est la porte d'entrée de l'app, qui ne doit pas dépendre de la présence du porteur.
- **Mécanisme** : le owner et les modérateurs en ligne diffusent dans le salon une présence signée, renouvelée régulièrement. Chaque nœud ferme le salon s'il n'en a reçu aucune depuis un certain temps. Format, intervalle et délai sont fixés au plan 5.

### 7. Contacts : ajoutés ou autorisés

- **Ajouté** (inchangé) : contact permanent, par demande acceptée ou par phrase. Il est reconnu par l'empreinte de sa clé publique, rangée chiffrée dans le profil. Une autre clé n'est pas le même contact, même avec le même pseudo.
- **Autorisé** (nouveau) : à une demande de contact, on peut répondre « Allow for this session » en plus d'« Accept » et « Decline ». La nouvelle commande `/allow pseudo` en fait autant.
  - La conversation directe ne dure que jusqu'à ce que l'un des deux ferme l'app, ou retire l'autorisation (`/disallow pseudo`).
  - Messages éphémères seulement, pour le texte comme pour les images.
  - Rien n'est écrit sur le disque : ni le contact ni le groupe MLS de 2, qui vit en mémoire.
  - Le consentement reste requis (règle 4 de CLAUDE.md) : c'est la personne sollicitée qui autorise.
- Deux contacts ajoutés ou autorisés se parlent directement. Les autres passent par une demande.

### 8. Ce qui est chiffré en post-quantique

- **Post-quantique (hybride X25519 + ML-KEM-768)** : messages, images et fichiers des salons privés et des conversations privées (MLS), et demandes de contact (HPKE).
- **Signé, pas chiffré de bout en bout** : lobby et salons publics. N'importe qui peut y entrer, un chiffrement n'y protégerait rien (conception 5.1). L'interface les marque « Not private ».
- **Circuits Tor** : cryptographie classique, Akiba ne peut pas y remédier. Le contenu reste protégé, mais un adversaire qui enregistre le trafic aujourd'hui pourrait un jour retrouver qui parlait à quelle adresse onion (cadrage, section 3).
- L'interface n'écrit « post-quantum encrypted » que là où c'est vrai.

## Conséquences

- **Plan 5** : lobby et salons publics (texte seul, 300 caractères, paliers 1 à 3, `/mute`, suggestion de ban, `/ignore` qui ne relaie plus, ouverture liée à la présence des modérateurs, lobby à 8 h).
- **Code déjà écrit, repris au plan 5** : durée par message au lieu de `EPHEMERAL_TTL` (akiba-messages, outbox, sessions de salon, cache `Seen`), rattrapage sur 24 h, saisie grisée hors ligne dans les conversations privées, contacts autorisés pour la session, réglages « Moderator required » et durée maximale du salon. Nouvelle version du protocole.
- **Tests** : un test par règle (durée ramenée à la limite du salon, durée non modifiable en route, 301 caractères refusés dans le lobby, annonce d'image refusée dans un salon public, silence de 12 h, `/mute` signé, ban jamais automatique, MLS toujours relayé malgré `/ignore`, salon public fermé sans présence, lobby toujours ouvert, contact autorisé jamais écrit sur le disque).
- **Mémoire** : un éphémère peut vivre 24 h au lieu de 12 h. Les quotas par salon tiennent la mémoire, mais un salon actif garde plus longtemps ses 5 000 messages.
- **Limites acceptées** : le silence automatique n'est pas identique partout. Un banni peut revenir avec une nouvelle identité. Un salon public reste fermé tant que personne de l'équipe de modération n'est en ligne.

## Fait par la partie A du plan 5 (26/12/2026)

Sur la branche `plan-5a-rules`. Le lobby et les salons publics de ce texte sont revus par l'[ADR 0017](0017-lobby-liste-des-salons.md). Les tests de chaque règle sont dans le [plan de réalisation](../plan-realisation.md).

- [x] Section 1 : plus de file d'attente des messages, saisie grisée hors ligne.
- [x] Section 3 : durée signée par message, protocole version 4, durée maximale du salon, rattrapage sur 24 h. La durée du lobby est sans objet (ADR 0017).
- [x] Section 4, dans les salons privés : `/mute` signé. Les paliers 1 à 3 des espaces publics et la suggestion de ban : partie B.
- [x] Section 6, dans les salons privés : présence signée et « Moderator required ». Salons publics et listés : partie B.
- [ ] Section 2 (texte seul, 300 caractères) et section 5 (`/ignore` qui ne relaie plus) : partie B.
- [ ] Section 7 (contacts autorisés pour la session) : partie C.
