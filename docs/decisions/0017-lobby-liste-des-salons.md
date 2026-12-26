# 0017 - Le lobby devient la liste des salons

- **Date** : 26/12/2026 (rédaction du plan 5)
- **Statut** : acceptée (décisions du porteur, 26/12/2026). Les précisions marquées « mon choix » viennent de moi, pour que le plan puisse être écrit.
- **Remplace** :
  - dans l'[ADR 0005](0005-modele-acces-lobby-contacts-salons.md) : le point 1 (lobby), l'annonce dans le lobby du point 2, l'invisibilité de tous les salons privés du point 3, le retrait de l'annuaire par les modérateurs du lobby (point 4), et la conséquence « Amorçage » ;
  - dans l'[ADR 0016](0016-regles-des-espaces-et-anti-spam.md) : l'interdiction des images dans les salons publics (section 2), le lobby à 8 h (section 3), le lobby toujours ouvert (section 6) ;
  - dans l'[ADR 0012](0012-diffusion-proches.md) : l'annonce de version signée par la clé du owner du lobby ;
  - dans l'[ADR 0011](0011-services-onion-par-utilisateur.md) : le rôle du service public (point 1) ;
  - dans la conception : sections 5.1, 5.2 (annuaire), 5.6, 5.7 (lobby), 6.2 (nœuds d'amorçage), 6.6, 6.9 et le critère « salon privé invisible » de la section 7 ; dans le cadrage : le critère « Lobby » de la section 4 et le budget des nœuds d'amorçage.

## Contexte

La conception prévoyait un lobby : un salon public rejoint au lancement, avec une discussion éphémère de 8 h, toujours ouvert, dont le owner était une clé dédiée gardée hors ligne, et des nœuds d'amorçage toujours allumés. En préparant le plan 5, le porteur a écarté la discussion publique d'accueil, la clé du owner du lobby et les nœuds dédiés. Il veut une liste des salons, où les salons privés peuvent aussi figurer, et que chaque salon soit porté par son owner et ses modérateurs.

## Décision

### 1. Le lobby est l'écran de la liste des salons

- Le lobby n'est plus une discussion. C'est l'écran qui affiche la liste des salons répertoriés, avec leur état (en ligne ou « offline »). On y entre dans un salon, ou on demande à y entrer.
- Il n'a ni clé, ni owner, ni modérateurs. Plus de clé du owner du lobby à garder hors ligne.
- Chaque Akiba lancé porte la liste : il garde les entrées reçues et les relaie à ses voisins. Seuls le owner et les modérateurs d'un salon publient et renouvellent son entrée (mon choix pour concilier les deux réponses du porteur : « chaque personne qui lance Akiba porte le lobby », et la liste est diffusée par « les owner et modérateurs de leurs salons »).
- `/list` affiche la même liste en texte.

### 2. Trois sortes de salon

| Sorte | Dans la liste | Qui y entre | Chiffrement de bout en bout | Fermé quand |
|---|---|---|---|---|
| **Public** | Oui | Tout le monde, avec `/join` | Non, messages signés | Ni owner ni modérateur en ligne |
| **Privé visible** | Oui | Sur demande acceptée, ou sur invitation | Oui, MLS hybride | Ni owner ni modérateur en ligne |
| **Privé invisible** | Jamais | Sur invitation ou avec une phrase | Oui, MLS hybride | Seulement si le owner a activé « Moderator required » (désactivé par défaut) |

- La sorte se choisit à la création : `/create #nom` (public), `/create -listed #nom` (privé visible), `/create -private #nom` (privé invisible). Le owner d'un salon privé peut le rendre visible ou invisible plus tard (réglage « Listed ») ; un salon public reste public, ses messages ont déjà circulé en clair (mon choix).
- **Privé invisible** : c'est le salon privé des phases 3 et 4, inchangé. Il n'existe pas pour les non-membres : ni dans la liste, ni dans le trafic qu'ils relaient.
- **Privé visible** : c'est un salon privé (MLS, mêmes règles d'accès) dont l'entrée est publiée dans la liste. Ce que voit quelqu'un d'extérieur : que le salon existe, son nom, son sujet, le pseudo et l'empreinte de son owner, et quand son owner ou un modérateur est en ligne, avec l'adresse publique de la session de celui qui l'annonce. Ce qu'il ne voit pas : les membres, leur nombre, les messages.

### 3. Entrer dans un salon privé visible

- On demande à entrer : bouton « Ask to join » dans le lobby, ou `/knock #nom [empreinte]`.
- La demande va au owner ou à un modérateur en ligne, chiffrée en HPKE hybride vers sa clé, avec une preuve de travail (environ 3 s). Elle porte le pseudo, l'empreinte et de quoi ajouter la personne (son KeyPackage).
- Le owner ou un modérateur accepte ou refuse, depuis le menu de la demande ou par `/admit pseudo` et `/deny pseudo`. Accepter ajoute la personne au salon comme une invitation. Elle ne devient pas contact pour autant (mon choix : un contact demande le consentement des deux).
- Une demande vit jusqu'à la fin de la session de celle qui la fait, une heure au plus (mon choix).
- L'invitation d'un contact (`/invite pseudo`) et la phrase de salon (`/invite`) restent possibles.

### 4. Le owner et les modérateurs portent leur salon

- Le owner et les modérateurs en ligne diffusent une présence signée **toutes les 60 s**. Sans présence depuis **3 min**, chaque nœud marque le salon « offline » et le ferme : personne n'y entre et personne n'y écrit. Les messages déjà reçus restent visibles jusqu'à la fin de leur durée.
- Un salon fermé reste dans la liste, marqué « offline ». Son entrée disparaît 30 jours après sa dernière signature par le owner (mon choix).
- Vaut pour les salons publics et privés visibles, et pour un salon privé invisible dont le owner a activé « Moderator required » (ADR 0016, inchangé).

### 5. Messages

- Dans tous les salons, chaque message est éphémère (1 h, 4 h, 8 h, 12 h ou 24 h) ou permanent, au choix de l'auteur, dans les limites fixées par le owner (durée maximale, « Ephemeral only ») : ADR 0016, section 3, sans le lobby à 8 h.
- **Salons publics** : 300 caractères par message (points de code), et images permises. Le porteur juge que le owner et les modérateurs suffisent à les gérer. L'envoi des images vient avec la phase 6 (médias).
- **Salons privés** (visibles ou invisibles) et conversations privées : 4 096 octets de texte, images permises (inchangé).

### 6. Contre le spam

Restent valables, de l'ADR 0016 :
- dans les salons publics : preuve de travail par message (environ 0,2 s), mode lent à **5 messages par 10 s** par auteur et refus d'un texte identique au précédent pendant 1 min, avertissement, silence de 12 h automatique ou par `/mute`, ban toujours décidé par un humain avec suggestion, `/ignore` qui ne relaie plus ;
- dans les salons privés visibles : preuve de travail sur chaque demande d'entrée (environ 3 s), limite de débit des demandes ; à l'intérieur, les limites de l'ADR 0015, comme dans tout salon privé ; `/ignore` y masque seulement ;
- dans la liste : preuve de travail sur chaque entrée (environ 3 s), signature du owner, présence signée par le owner ou un modérateur ;
- preuve de travail à la création d'un profil (environ 1 min).

Ne tiennent plus : le lobby à 8 h, le lobby toujours ouvert, le réglage de durée du owner du lobby, l'interdiction des images dans les salons publics.

### 7. Contacts entre inconnus

- Depuis un salon : le menu d'un membre propose « Request contact » (aussi `/contact pseudo`). La demande est chiffrée en HPKE hybride, avec une preuve de travail (environ 3 s) quand elle vient d'un salon public. La personne répond « Accept », « Allow for this session » ou « Decline » (ADR 0016, section 7).
- Hors de l'app : la phrase de contact, transmise par téléphone ou de vive voix (inchangé).

### 8. Premier accès à la liste (amorçage)

- Pas de nœud d'amorçage dédié, aucune adresse intégrée à l'app.
- Une personne qui a déjà un contact reçoit de son app, par leur conversation privée, quelques adresses de pairs du moment.
- Sinon, quelqu'un en ligne lui transmet son adresse du moment (« Copy lobby address »), qu'elle colle dans le lobby (« Paste address »).
- L'adresse publique reste renouvelée à chaque session (ADR 0011) : personne n'a d'adresse fixe.

### 9. Pas d'annonce de version dans l'app

Sans clé du owner du lobby, rien ne signe une annonce de version. Le porteur prévient ses proches à la main et leur donne les empreintes SHA-256 des binaires par un autre canal. « Update available » disparaît du plan 9.

## Conséquences

- **Critère « salon privé invisible »** (conception, section 7) : il vaut désormais pour les salons privés invisibles. Un salon privé visible montre ce que dit la section 2, rien de plus : ni membres, ni nombre de membres, ni messages, ni l'identifiant de son groupe MLS. Le banc le vérifie pour les deux sortes.
- **Critère « Lobby » du cadrage** : voir la liste, entrer dans un salon public, demander à entrer dans un salon privé visible, envoyer une demande de contact depuis un salon et l'accepter.
- **Plus de discussion publique toujours ouverte** : un nouveau venu sans contact ne parle à personne tant qu'aucun salon n'est en ligne. Accepté : un salon public ouvert par un proche joue ce rôle.
- **Pas de modération centrale de la liste** : personne ne peut retirer une entrée pour tous. Chacun masque chez lui un salon de la liste (« Hide »), et la preuve de travail, la limite d'entrées par owner et l'expiration à 30 jours freinent le spam d'entrées.
- **Ce qu'apprend quelqu'un qui voit la liste** : les identités des owners et les heures de présence des owners et des modérateurs des salons répertoriés, avec l'adresse publique de leur session. Un owner qui ne veut pas être vu garde son salon invisible.
- **Amorçage plus fragile** : sans contact ni adresse collée, on ne trouve personne. Accepté entre proches (ADR 0012).
- **Diffusion** : plus de clé à perdre ou à se faire voler ; en échange, plus d'alerte de mise à jour dans l'app.
