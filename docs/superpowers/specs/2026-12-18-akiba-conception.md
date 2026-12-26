# Conception d'Akiba

- **Date** : 18/12/2026
- **Statut** : validée par le porteur du projet le 18/12/2026. Décisions reportées dans les ADR 0001 à 0012.
- **Mise à jour du 26/12/2026** : règles des espaces, durées des messages, paliers contre le spam et contacts autorisés ([ADR 0016](../../decisions/0016-regles-des-espaces-et-anti-spam.md)), reportées dans les sections 5.1 à 5.8 et 5.11.
- **Base** : [cadrage](../../cadrage.md) (version 2), [sécurité](../../securite.md), ADR 0001 à 0006. Ce document tranche les 12 points ouverts du cadrage. Là où il diverge du cadrage, il l'emporte (section 9).
- **Maquettes** : `docs/maquettes/` (copies versionnées ; les brouillons restent dans `.superpowers/brainstorm/maquettes/`). La maquette 2 montre l'invitation par phrase et l'annuaire, la maquette 4 la fenêtre adaptative.

Les décisions du porteur sont signalées comme telles. Les autres choix sont les miens, avec leur raison, et le porteur peut les contester à la relecture.

---

## 1. Intention

Akiba est une messagerie façon IRC moderne, sans serveur central, dont les pairs ne communiquent que par Tor. C'est un projet personnel, mais destiné à des utilisateurs au-delà de l'entourage du porteur : le lobby et les salons publics sont ouverts à des inconnus.

On s'y croise dans des salons publics, on devient contacts avec consentement, et les échanges privés sont chiffrés de bout en bout en hybride post-quantique. Chaque message est éphémère (1 h à 24 h) ou permanent, au choix de son auteur.

## 2. Objectifs, non-objectifs, anti-objectifs

### Objectifs (MVP)

1. Tor intégré (arti), avec des ponts pour les réseaux qui bloquent Tor.
2. Profil local protégé par un mot de passe.
3. Lobby, salons publics créés librement, annuaire des salons publics.
4. Contacts, par demande acceptée ou par phrase code.
5. Conversations privées entre deux contacts.
6. Salons privés, avec owner et modérateurs.
7. Messages éphémères ou permanents.
8. Commandes IRC (section 5.11).
9. Images nettoyées, annoncées puis téléchargées à la demande.
10. Indicateur de capacité local.
11. Interface native en Rust (Slint), en anglais, sombre, adaptative à la taille de la fenêtre.
12. Binaires pour Windows, macOS et Linux, transmis au porteur et à ses proches (section 6.9).

### Non-objectifs

Repris du cadrage : mobile, version navigateur, audio, vidéo, appels, nettoyage des vidéos et de l'audio, un profil sur plusieurs appareils (donc aucune sauvegarde du profil), compatibilité IRC, bots, mise en forme riche, traductions, aspects légaux.

### Anti-objectifs (échec même si tout fonctionne)

- Une seule connexion qui ne serve pas à joindre le réseau Tor, ou une seule requête DNS en clair. Seule exception : le trafic propre aux ponts Snowflake et WebTunnel, quand l'utilisateur les a choisis (section 6.2).
- Un message éphémère écrit sur le disque.
- Un non-membre qui apprend l'existence, le nom ou la liste des membres d'un salon privé.
- Une primitive cryptographique maison.
- Une interface qui oblige à comprendre Tor ou la crypto pour être en sécurité.
- Les styles à éviter du cadrage : dégradés violet-bleu, verre dépoli, néons, cartes à ombres portées, emojis dans les boutons.

## 3. Contraintes

- **Tout en Rust, interface comprise** (décisions du porteur) : pas de webview. Une seule exception : lyrebird, un binaire en Go lancé par arti pour les ponts (section 6.2).
- **Aucun serveur**, sauf les nœuds d'amorçage du lobby, qui sont des instances d'Akiba sans interface.
- **Pas de mode hors ligne** : un message n'est livré que lorsque des pairs concernés sont en ligne.
- **Langue** : interface, code et commits en anglais, documents en français.
- **Police du titre** (BM Biscuit) : licence limitée à l'usage personnel non commercial ([LICENCE.md](../../../assets/fonts/bm-biscuit/LICENCE.md)).
- **Règles de sécurité non négociables** de [CLAUDE.md](../../../CLAUDE.md).

## 4. Approches envisagées

| | A. Briques éprouvées, quitte à embarquer du C | B. Tout en Rust (**retenue**) |
|---|---|---|
| Tor | Tor de référence en C, embarqué | arti, embarqué dans le binaire |
| Base locale | SQLCipher (fichier entier chiffré) | redb, avec un chiffrement par enregistrement écrit par nous |
| Avantages | Hébergement onion mûr, aucun montage de chiffrement maison | Un seul binaire, compilation simple, sûreté mémoire partout |
| Inconvénients | Compiler du C et OpenSSL sur 3 OS, livrer un binaire tor | Hébergement onion d'arti pas encore déclaré prêt pour la production, montage de chiffrement de la base à concevoir avec soin |

**Choix du porteur : B.** Après vérification, arti protège les services onion avec les vanguards depuis la version 1.2.2 (juillet 2024), ce qui levait la principale objection. Si un spike de la phase 0 échoue sur une brique, seule cette brique repasse à A, grâce à l'abstraction Tor et à une couche de stockage isolée.

Écarté pour le mesh : libp2p, faute de support des connexions entrantes par service onion.

### Interface : trois options, tranchées après la relecture

| Option | Pour | Contre |
|---|---|---|
| TypeScript dans Tauri | Outils web les plus riches | Node.js et npm, absents du PC du porteur, et leur chaîne de dépendances |
| Rust compilé en WebAssembly dans Tauri (Leptos) | Tout en Rust, maquettes HTML réutilisables | La webview reste, et la CSP doit autoriser WebAssembly |
| **Rust natif, sans webview (retenue)** | Plus de webview, donc plus de risque de fuite d'IP par elle ni de faille de type XSS. Un seul processus, pas d'IPC | Le style des maquettes est à refaire dans un autre outil, et la copie de texte et l'accessibilité sont moins mûres |

**Choix du porteur : Rust natif.** Entre Slint et Iced, je retiens **Slint** (mon choix) :
- langage de description d'interface déclaratif, proche de la logique des maquettes ;
- accessibilité annoncée par Slint, à vérifier au spike. Iced n'a pas d'accessibilité dans sa version officielle (0.14, décembre 2025), seulement dans des forks ;
- licence : Slint est gratuit pour une application de bureau, à condition d'afficher une mention « Made with Slint ». Je la mets dans la fenêtre « About » avec le composant `AboutSlint` ([licence Slint](https://slint.dev/agreements/slint-royalty-free-license.pdf)).

Iced reste le plan B si Slint bloque au spike.

---

## 5. Fonctionnement (décisions du porteur, sauf mention)

> **Mise à jour du 26/12/2026 ([ADR 0017](../../decisions/0017-lobby-liste-des-salons.md)), qui l'emporte sur cette section et la suivante** : le lobby n'est plus une discussion publique. C'est l'écran de la liste des salons, sans clé, owner ni modérateurs, porté par chaque Akiba lancé. Trois sortes de salon : public (listé, tout le monde entre), privé visible (listé, entrée sur demande acceptée ou invitation, `/knock`), privé invisible (jamais listé). Un salon listé n'est ouvert que si son owner ou un modérateur est en ligne (présence signée toutes les 60 s, « offline » après 3 min). Images permises dans les salons publics. Pas de nœud d'amorçage dédié : premier accès par un contact ou une adresse collée. Plus de clé du owner du lobby ni d'annonce de version signée. Les passages ci-dessous sur le lobby de discussion, sa clé et le lobby à 8 h ne valent plus.

### 5.1 Les quatre espaces

| Espace | Qui le voit | Qui y entre | Chiffrement de bout en bout | Messages |
|---|---|---|---|---|
| **Lobby** | Tout le monde | Tout le monde, automatiquement au lancement. On peut le quitter avec `/part` | Non, messages signés | Éphémères uniquement (8 h), texte seul, 300 caractères |
| **Salon public** | Tout le monde, via l'annuaire | Tout le monde, avec `/join`, si son owner ou un modérateur est en ligne | Non, messages signés | Au choix de l'auteur, sauf si le owner impose l'éphémère. Texte seul, 300 caractères |
| **Salon privé** | Ses membres seulement | Sur invitation ou avec une phrase | Oui, MLS hybride | Au choix de l'auteur, sauf si le owner impose l'éphémère |
| **Conversation privée** | Les deux contacts | Deux contacts | Oui, MLS hybride (groupe de 2) | Au choix de chacun |

- **Le lobby est un salon public comme les autres**, avec trois particularités : on y entre au lancement, le réglage « éphémère uniquement » y est activé d'office et verrouillé (8 h), et il reste ouvert sans modérateur en ligne (ADR 0016).
- **Le owner et les modérateurs portent leur salon** (décision du porteur, ADR 0016) : un salon public n'est ouvert que si l'un d'eux est en ligne. Sinon, personne n'y entre ni n'y écrit, et l'annuaire l'affiche « offline ». Dans un salon privé, c'est un réglage du owner (« Moderator required »), désactivé par défaut.
- **Owner du lobby** : le créateur du projet, au moyen d'une clé dédiée. Sa clé publique est intégrée à l'app, sa clé privée est gardée hors ligne, séparée de son profil habituel (mon choix, section 6.6).
- **Pas de chiffrement de bout en bout dans les salons publics** (mon choix) : n'importe qui peut y entrer, il ne protégerait donc rien. On y entre sans attendre qu'un modérateur en ligne nous admette. Les messages sont signés, donc personne ne peut se faire passer pour un autre, et Tor cache les adresses IP. L'interface présente le lobby et les salons publics comme non confidentiels (« Not private »), et n'écrit « post-quantum encrypted » que pour les salons privés, les conversations privées et les demandes de contact. Les circuits Tor restent en cryptographie classique (ADR 0016).
- **Un salon privé n'existe pas pour les non-membres** : ni dans l'annuaire, ni dans le lobby, ni dans le trafic qu'ils relaient. Ses messages ne circulent qu'entre ses membres.

### 5.2 Rôles et sanctions

Valable pour tous les salons, lobby compris.

| Action | Owner | Modérateur | Membre |
|---|---|---|---|
| Nommer ou retirer un modérateur (`/op`, `/deop`) | Oui | Non | Non |
| Inviter dans un salon privé (`/invite`) | Oui | Oui | Non |
| Exclure (`/kick`) : sort, peut revenir | Oui | Oui | Non |
| Bannir (`/ban`) : sort, ne peut plus revenir avant un `/unban` | Oui | Oui | Non |
| Réduire au silence 12 h (`/mute`), ADR 0016 | Oui | Oui | Non |
| Changer le sujet (`/topic`), mon choix | Oui | Oui | Non |
| Modifier les réglages du salon | Oui | Non | Non |
| Transmettre le salon (`/owner pseudo`) | Oui | Non | Non |
| Supprimer un message permanent pour tous | Oui | Oui | Ses propres messages |

- **Cible des exclusions et bannissements** : n'importe qui sauf le owner, **y compris un modérateur** (décision du porteur). Un modérateur banni perd son rôle.
- **Annuaire** : le owner et les modérateurs du lobby peuvent retirer un salon public de l'annuaire, par exemple en cas de spam.
- **Changements simultanés** (mon choix) : celui du owner passe en premier, puis celui du modérateur nommé le plus tôt. L'autre changement est refait ensuite s'il est encore valide.
- **Owner absent** : le salon fonctionne normalement tant qu'un modérateur est en ligne. Seule la nomination de modérateurs attend son retour. Sans owner ni modérateur en ligne, un salon public est fermé, et un salon privé aussi si son owner a activé « Moderator required » (ADR 0016).
- **Silence** (`/mute`, ADR 0016) : owner et modérateurs peuvent réduire quelqu'un au silence pendant 12 h, sauf le owner. Sanction signée, appliquée par tous les nœuds.
- **Owner qui part** : `/owner pseudo` transmet le salon. Sinon, le modérateur nommé le plus tôt devient owner. S'il n'y a aucun modérateur, l'app prévient avant `/part` que le salon restera sans owner : plus personne ne pourra inviter, exclure ni bannir (dans un salon public, on peut toujours y entrer).
- **Profil perdu** (PC volé ou réinstallé) : traité comme une longue absence. Pas de reprise automatique après un délai, pour qu'un modérateur ne puisse pas s'emparer d'un salon en attendant.

### 5.3 Entrer dans un salon privé

Deux façons, toutes deux réservées au owner et aux modérateurs.

1. **`/invite pseudo`**, pour un contact : l'invitation part par la conversation privée, déjà chiffrée et authentifiée. Le contact accepte ou refuse.
2. **`/invite`** seul, pour quelqu'un qui n'est pas contact :
   - l'app génère une **phrase de 6 mots**, à usage unique, qui expire au bout d'une heure par défaut et peut être annulée ;
   - la phrase est transmise hors d'Akiba (de vive voix, autre canal), jamais dans un salon ;
   - la personne saisit la phrase. Les deux écrans affichent un **code de vérification de 8 chiffres**, à comparer de vive voix ou par téléphone ;
   - **les deux personnes confirment** (décision du porteur, 23/12/2026 ; la première version ne faisait confirmer que celui qui a émis la phrase). Sinon, quelqu'un qui a intercepté la phrase pourrait se faire passer pour lui auprès de la personne invitée ;
   - la personne entre dans le salon et **devient contact** de celui qui l'a invitée.

Une phrase déjà utilisée, expirée ou annulée est refusée. Si les codes ne correspondent pas, personne n'entre. Écrans : maquette 2, section 2.

### 5.4 Devenir contact

- **Par demande**, depuis le lobby ou un salon public : la demande est chiffrée vers la clé de la personne et accompagnée d'une preuve de travail. La personne accepte ou refuse.
- **Par phrase de contact** : même mécanisme que la phrase de salon (6 mots, usage unique, une heure, code de vérification), sans entrée dans un salon.
- **En entrant dans un salon privé avec une phrase** (5.3).
- **Autoriser pour la session** (décision du porteur, ADR 0016) : à une demande de contact, on peut répondre « Allow for this session », ou taper `/allow pseudo`. La conversation directe dure jusqu'à ce que l'un des deux ferme l'app ou tape `/disallow pseudo`. Messages éphémères seulement, rien sur le disque, pas même le contact. Un contact ajouté, lui, est permanent et reconnu par l'empreinte de sa clé.
- **Ignorer quelqu'un** : `/ignore pseudo` masque ses messages chez soi (mon choix de nom de commande, repris d'IRC). Dans le lobby et les salons publics, on ne relaie plus non plus ses messages. Dans un salon privé, on continue de les relayer, et les messages MLS ne sont jamais retenus (ADR 0016).

### 5.5 Messages

- **Deux modes**, choisis par l'auteur pour chaque message :
  - **éphémère** : en mémoire seulement, effacé à la fin de la durée choisie, jamais écrit sur le disque. Durées : 1 h, 4 h, 8 h, 12 h ou 24 h (décision du porteur, ADR 0016). La durée fait partie du message signé ;
  - **permanent** : stocké chiffré dans la base locale.
- **Par défaut : éphémère 12 h.** Le mode et la durée choisis restent actifs dans la conversation jusqu'à ce qu'on les change (`/eph [durée]`, `/perm` ou le bouton de la zone de saisie), qui les affiche toujours en toutes lettres.
- **Réglages du owner**, pour chaque salon :
  - **« Ephemeral only »** (désactivé par défaut) : seuls les messages éphémères sont acceptés. L'activer n'efface pas les messages permanents déjà écrits (mon choix) ;
  - **« History for new members »** (désactivé par défaut) : un nouveau membre reçoit l'historique permanent écrit avant son arrivée. Désactivé, il ne voit que ce qui est écrit après ;
  - **durée éphémère maximale** (24 h par défaut) : une durée plus longue est ramenée à cette limite par chaque nœud ;
  - **« Moderator required »** (salons privés, désactivé par défaut) : le salon est fermé si ni le owner ni un modérateur n'est en ligne. Toujours actif dans les salons publics, jamais dans le lobby.
- **Suppression pour tous** : par l'auteur, ou par le owner et les modérateurs dans leur salon. Les applications non modifiées l'appliquent. L'interface dit honnêtement qu'une application trafiquée peut garder le message.
- **Retour après une absence** : on récupère auprès des autres membres les messages éphémères encore en vie (24 h au plus) et les messages permanents manqués.
- **On n'écrit qu'à qui est en ligne** (décision du porteur, ADR 0016). Dans une conversation privée, la zone de saisie est grisée tant que le contact est hors ligne, et il n'y a pas de file d'attente. Dans un salon, le message atteint les membres en ligne, et n'importe quel membre en ligne le donne par rattrapage à ceux qui reviennent avant la fin de sa durée.
- **Taille** : 300 caractères au plus dans le lobby et les salons publics (décision du porteur), 4 Ko de texte au plus dans les salons privés et les conversations privées. 4 Ko reste partout la borne stricte du format.

### 5.6 Salons publics et annuaire

- **Création libre**, publique ou privée, depuis le bouton « Join or create a room » ou par commande (section 5.11).
- **Annonce** : chaque salon public s'annonce dans le lobby. L'annonce est signée par le owner et peut être relayée par les membres, pour que le salon reste visible quand le owner est hors ligne (mon choix).
- **`/list`** affiche les salons publics : nom, nombre de présents, sujet, owner (pseudo et empreinte courte de sa clé, 8 caractères hexadécimaux), et « offline » quand ni le owner ni un modérateur n'est en ligne.
- **Noms en double** : deux salons peuvent porter le même nom, on les distingue par leur owner. `/join #nom` rejoint le salon s'il est unique, sinon l'app demande lequel (`/join #nom a3f9`).
- **Les salons privés n'apparaissent jamais dans l'annuaire.**

Écran : maquette 2, section 3.

### 5.7 Contre le spam

- **Preuve de travail** (un petit calcul imposé) :
  - pour chaque message dans le lobby et dans les salons publics ;
  - pour chaque demande de contact ;
  - pour chaque annonce de salon dans l'annuaire (mon choix) ;
  - à la création d'un profil, plus coûteuse, pour freiner les faux comptes.
- **Quatre paliers** dans le lobby et les salons publics (décision du porteur, ordre et ban humain de mon choix, ADR 0016) :
  1. **mode lent** : même limite de débit par auteur chez chaque relais, et refus d'un texte identique au précédent pendant 1 minute. L'app de l'auteur impose un délai avant le message suivant ;
  2. **avertissement** : notification chez l'auteur dès qu'il atteint la limite ;
  3. **silence de 12 h** s'il récidive : décidé par chaque nœud chez lui, ou signé par un modérateur (`/mute`) pour que tous l'appliquent ;
  4. **ban à vie** (`/ban`), toujours décidé par le owner ou un modérateur. L'app le suggère après un silence suivi d'une récidive, sans jamais le prononcer seule.
- **Bannissements** appliqués par chaque relais : il ignore les messages des bannis.
- **`/ignore`** pour masquer quelqu'un chez soi, et dans les espaces publics ne plus relayer ses messages (5.4).
- **Pas de fichier ni d'image** dans le lobby et les salons publics, et 300 caractères par message.
- Un banni peut revenir avec un nouveau profil, en recréant une identité (par exemple une autre copie de l'app dans un autre dossier). Le coût de création d'un profil le freine sans l'empêcher : limite assumée.

### 5.8 Images

ADR 0006 : ré-encodage, JPEG, PNG et WebP seulement, 5 Mo et 20 mégapixels au plus, annonce dans le salon puis téléchargement à la demande auprès de l'expéditeur ou des membres qui l'ont déjà. **Seulement dans les salons privés et les conversations privées**, où l'image est chiffrée : le lobby et les salons publics n'acceptent que du texte (ADR 0016). Une image éphémère disparaît avec son annonce, à la fin de la durée choisie.

### 5.9 Interface

Maquettes validées par le porteur : ambiance sombre (maquette 2), titre en BM Biscuit et fenêtre adaptative (maquette 4).

- **Disposition** :
  - à gauche, les sections Lobby, Public rooms, My private rooms (seulement les siens) et Direct ;
  - au centre, les messages ;
  - à droite, les membres rangés par rôle : `~` pour le owner, `@` pour les modérateurs ;
  - en bas, la zone de saisie avec le bouton de mode, puis une barre d'état (Tor, service onion, nombre de pairs, capacité estimée, profil déverrouillé).
- **Chaque message** porte dans sa marge gauche « EPH » et le temps restant, ou « PERM » encadré. La différence se voit sans la couleur.
- **Style** : fond sombre, police à chasse fixe, couleur d'accent ambre.
- **Titre « Akiba »** en BM Biscuit, ambre, en haut de la colonne de gauche. Sa taille suit la largeur de la fenêtre, par multiples de 9 pixels, seules tailles où la police reste nette :

  | Largeur de la fenêtre | Titre | Colonnes |
  |---|---|---|
  | moins de 900 px | 27 px | liste des membres repliée derrière un bouton « Members (n) » |
  | 900 à 1 279 px | 36 px | 3 colonnes |
  | 1 280 à 1 679 px | 45 px | colonnes plus larges, texte un peu plus grand |
  | 1 680 px et plus | 54 px | colonnes plus larges |

- **Largeur minimale** de la fenêtre : 640 px (mon choix).
- **Polices embarquées** : rien n'est chargé depuis Internet. BM Biscuit est livrée avec l'app.
- **Accessibilité** : tout au clavier, contraste AA, aucun état indiqué par la couleur seule, texte toujours affiché brut.
- **Premier lancement** (repris du cadrage) : création du profil (pseudo, mot de passe avec indicateur de robustesse), barre de progression de Tor, proposition des ponts si Tor est bloqué, test de la machine pour la capacité.

### 5.10 Reconnaître les personnes (mon choix)

Il n'y a pas d'annuaire central : deux personnes peuvent avoir le même pseudo, et un inconnu peut prendre celui d'un modérateur ou d'un contact.

- Chaque personne a une **empreinte courte** de sa clé (8 caractères hexadécimaux), comme les owners dans l'annuaire.
- **Contacts** : affichés sous un **nom local** (par défaut leur pseudo au moment de l'ajout), avec une marque de contact. Un inconnu qui prend le même pseudo apparaît sans cette marque et avec son empreinte.
- **Pseudos en double dans un salon** : tous les porteurs du pseudo s'affichent avec leur empreinte (`kenji#a3f9`).
- **Rôles** : `~` et `@` sont attachés à la clé, pas au pseudo. Changer de pseudo ne donne aucun droit.
- **Commandes** : elles acceptent `pseudo` ou `pseudo#empreinte`. Si le pseudo est ambigu, l'app demande de qui il s'agit.
- Les maquettes ne changent pas tant qu'il n'y a pas de doublon.

### 5.11 Commandes

| Commande | Effet |
|---|---|
| `/nick pseudo` | Changer de pseudo |
| `/me action` | Message d'action |
| `/msg pseudo texte` | Message en conversation privée à un contact |
| `/list` | Annuaire des salons publics |
| `/join #nom [empreinte]` | Rejoindre un salon public |
| `/create #nom` et `/create -private #nom` | Créer un salon public ou privé (mon choix de syntaxe) |
| `/part` | Quitter le salon |
| `/invite [pseudo]` | Inviter un contact, ou générer une phrase |
| `/op`, `/deop pseudo` | Nommer ou retirer un modérateur |
| `/kick`, `/ban`, `/unban pseudo` | Exclure, bannir, débannir |
| `/mute pseudo` | Réduire au silence pendant 12 h (ADR 0016) |
| `/topic texte` | Changer le sujet |
| `/owner pseudo` | Transmettre le salon |
| `/eph [1h\|4h\|8h\|12h\|24h]`, `/perm` | Choisir le mode et la durée des messages suivants |
| `/ignore`, `/unignore pseudo` | Masquer quelqu'un chez soi (et, dans les espaces publics, ne plus relayer ses messages) |
| `/allow`, `/disallow pseudo` | Autoriser ou non une conversation directe pour la session (ADR 0016) |

---

## 6. Choix techniques

### 6.1 Ensemble

- **Interface** : Slint, dans le même processus que le cœur Rust. L'interface tourne sur son propre fil d'exécution, le cœur sur tokio, et ils échangent par des canaux. Les maquettes HTML servent de cible visuelle.
  - L'interface ne charge jamais rien depuis le réseau. Les polices sont embarquées dans le binaire (BM Biscuit pour le titre, une police à chasse fixe pour le reste). Les images affichées sont uniquement celles déjà nettoyées et ré-encodées par le cœur.
  - Le texte des messages est toujours affiché brut, sans aucune interprétation de balises.
  - Le titre change de taille par paliers selon la largeur de la fenêtre (section 5.9), avec des propriétés conditionnelles de Slint.
  - Une fenêtre « About » contient la mention `AboutSlint` exigée par la licence.
- **Cœur Rust** en workspace Cargo, avec des modules séparés pour le transport Tor, le mesh, la crypto, le stockage, les salons, les médias et la capacité. Le découpage exact en crates est laissé au constructeur.
- **Sérialisation** : format binaire strict et borné (par exemple postcard), avec un numéro de version de protocole dans chaque enveloppe.

### 6.2 Tor

- **arti** (`arti-client`, `tor-hsservice`), derrière une **abstraction mince** (un trait). Le constructeur évalue au spike la bibliothèque `tor-interface`, qui offre déjà une interface commune à arti et au Tor en C. Le Tor en C n'est qu'un plan B, si le spike échoue.
- **Vanguards** : mode « lite » pour les utilisateurs, mode « full » pour les nœuds d'amorçage allumés en permanence.
- **Ponts** : arti lance **lyrebird** (en Go, livré avec l'app) pour obfs4, Snowflake et WebTunnel, et **seulement si l'utilisateur active les ponts** (mon choix pour le détail qui suit) :
  - **sources** : les ponts publics intégrés à l'app, ou des ponts collés par l'utilisateur. Pas de récupération automatique de ponts (Moat) dans le MVP, car elle se connecte elle-même hors de Tor ;
  - **obfs4** se connecte directement à l'adresse IP du pont, comme Tor le fait avec son premier relais ;
  - **Snowflake et WebTunnel** font, par conception, du trafic hors de Tor pour atteindre le pont : courtier via un CDN, serveurs STUN et WebRTC pour Snowflake, résolution DNS du domaine pour WebTunnel. L'interface le dit quand on les choisit. Le test de capture réseau n'autorise ce trafic que lorsque ces ponts sont actifs.
- **Trois sortes de services onion par utilisateur** (mon choix) :
  1. **public**, renouvelé à chaque session, sans restriction : lobby, salons publics, réception des demandes de contact. Le renouveler empêche de suivre la présence de quelqu'un d'une session à l'autre par son adresse ;
  2. **privé**, durable, avec « restricted discovery » (autorisation client, encore expérimentale dans arti-client 0.49.0, derrière les fonctionnalités `restricted-discovery` et `experimental-api` ; corrigé le 19/12/2026 après le spike Tor) : seuls les contacts et les co-membres des salons privés en ont la clé. Il porte les conversations privées et le trafic des salons privés ;
  3. **temporaire**, le temps d'une phrase (une heure au plus).
- **Nœuds d'amorçage** : le même binaire, en mode sans interface, sur une ou deux machines toujours allumées. Leurs adresses sont intégrées à l'app, et on peut aussi saisir à la main l'adresse d'un pair.

### 6.3 Mesh (gossip maison)

- **Un sujet par salon.** Pour un salon privé, l'identifiant du sujet est opaque et dérivé d'un secret du groupe.
- **6 voisins par salon et par nœud**, ou tous les membres si le salon en compte 7 au plus.
- **Déduplication** par identifiant de message (empreinte), avec un cache des messages déjà vus.
- **Rattrapage par échange de résumés** : chaque nœud dit ce qu'il a, l'autre demande ce qui lui manque.
- **Qui relaie** : dans un salon privé, seuls ses membres. Dans le lobby et les salons publics, tout participant.
- **Avant de relayer**, chaque nœud vérifie la signature, la preuve de travail, la limite de débit de l'auteur et la liste des bannis.

### 6.4 Cryptographie

- **Salons privés et conversations privées** : OpenMLS avec le fournisseur `openmls_libcrux_crypto` et la suite X-Wing (X25519 + ML-KEM-768, code 0x004D). Une conversation privée est un groupe MLS de 2.
- **Demandes de contact** : HPKE avec la même suite, via le même fournisseur. Une seule bibliothèque, pas de nouvelle dépendance.
- **Signatures** : Ed25519 pour l'identité, les messages des salons publics et les opérations sur l'état des salons.
- **Signature interne de l'auteur** sur chaque message (identifiant du salon, du message, date, mode, empreinte du contenu) (mon choix). Elle permet de retransmettre un message (rattrapage, historique pour un nouveau membre) sans que celui qui le relaie puisse le falsifier.
- **Argon2id** :
  - le mot de passe du profil donne la clé du profil ;
  - une phrase donne la clé du service onion temporaire, la clé d'autorisation client et un secret partagé.
- **Code de vérification** : 8 chiffres dérivés de l'échange qui suit la phrase.
- **Qui modifie le groupe MLS** (mon choix). MLS distingue celui qui propose un changement et celui qui le valide :
  - seuls le owner et les modérateurs peuvent **proposer** d'ajouter ou de retirer quelqu'un d'autre. La règle d'accès de la section 5.2 reste donc entière ;
  - **n'importe quel membre peut valider** une proposition déjà autorisée, le départ de quelqu'un qui a fait `/part`, ou le renouvellement de ses propres clés. Ainsi, un départ prend effet et les clés tournent même quand ni le owner ni un modérateur n'est en ligne ;
  - chaque membre renouvelle ses clés régulièrement. La fréquence est laissée au constructeur, mais elle doit permettre que les clés d'un message éphémère disparaissent dans les 12 h (à revoir au plan 5 avec les durées de 1 h à 24 h, ADR 0016) ;
  - dans une conversation privée, les deux contacts ont les mêmes droits.
- **Ordre des changements MLS** : si deux validations arrivent pour la même époque, tous les nœuds gardent celle du owner, puis celle du modérateur nommé le plus tôt, puis, entre simples membres, celle dont l'empreinte est la plus petite. L'auteur de la validation écartée la propose à nouveau.
- **État des salons publics** (description, modérateurs, bannis, réglages) : une suite d'opérations signées, vérifiées selon les droits de la section 5.2 et ordonnées par la même règle.
- **Limites assumées** :
  - libcrux est pré-1.0, et les deux moitiés de l'hybride viennent de cette même bibliothèque. L'hybride protège contre une cassure de ML-KEM, pas contre un bug de libcrux ;
  - parade : versions épinglées, suivi des avis de sécurité, vecteurs de test officiels.

### 6.5 Stockage local (redb + chiffrement par enregistrement)

- La clé du profil sort d'Argon2id, avec des paramètres calibrés sur une machine modeste.
- **Clés des enregistrements** : remplacées par une empreinte à clé, donc aucun identifiant lisible dans le fichier.
- **Valeurs** :
  - chiffrement authentifié avec un nonce aléatoire. La bibliothèque est à choisir par ADR : celle de libcrux, déjà présente, ou celle de RustCrypto ;
  - les données associées lient chaque valeur à sa table et à sa clé, pour empêcher d'intervertir deux enregistrements ;
  - les valeurs sont complétées jusqu'à des tailles par paliers, pour masquer leur longueur exacte.
- **Un enregistrement de contrôle** vérifie le mot de passe.
- **Contenu de la base** : contacts, clés, état des groupes MLS, messages permanents, réglages. Jamais d'éphémère, jamais de fichier temporaire.
- **Fuites assumées** : la taille du fichier et le nombre approximatif d'enregistrements.
- Le montage passe en revue de sécurité, avec des tests dédiés (enregistrements intervertis, nonce réutilisé, mot de passe faux).

### 6.6 Clé du owner du lobby

> **Abandonnée le 26/12/2026** (ADR 0017) : pas de clé du owner du lobby. Section gardée pour l'historique.

- Une clé Ed25519 dédiée : la publique est intégrée à l'app, la privée est gardée hors ligne par le créateur du projet.
- Elle sert uniquement à signer les nominations de modérateurs du lobby, ses réglages et les annonces de nouvelle version (section 6.9).
- **Si elle est volée**, l'attaquant peut nommer des modérateurs du lobby et annoncer de fausses versions. **Si elle est perdue**, plus personne ne peut nommer de modérateur. Dans les deux cas, une nouvelle version de l'app, transmise à la main, installe une nouvelle clé.

### 6.7 Capacité

Comme dans le cadrage (section 7) : mesure du processeur, de la RAM, du disque et du débit Tor observé, estimation locale du nombre maximal de membres, jamais diffusée. Affichée dans la barre d'état.

### 6.8 Tailles visées par le MVP (mon choix)

| Élément | Cible testée | Remarque |
|---|---|---|
| Salon privé | 100 membres | Au-delà, l'indicateur de capacité fait foi |
| Contacts et co-membres joignables par le service onion privé | Quelques centaines | La « restricted discovery » limite le nombre de clés autorisées par service, à cause de la taille du descripteur. Limite exacte à mesurer au spike. Au-delà, l'utilisateur ouvre un deuxième service onion privé |
| Lobby et salons publics | 2 000 présents, sur banc simulé | Chiffre du modèle de capacité. Au-delà de quelques centaines de présents, la liste des membres affiche le nombre et une recherche plutôt que tous les noms |
| Latence | P95 < 5 s à 20 membres (cadrage) | Mesurée aussi à 200 et 2 000 sur le banc simulé |

### 6.9 Diffusion (décision du porteur)

- **Première version réservée au porteur et à ses proches.**
- **Binaires transmis à la main**, sans signature payante : ni notarisation Apple, ni certificat Windows. Une courte notice d'installation explique comment passer les alertes de macOS (Gatekeeper) et de Windows (SmartScreen).
- **Pas de mise à jour automatique.** Une annonce signée par la clé du owner du lobby signale qu'une nouvelle version existe, avec l'empreinte SHA-256 de chaque binaire. L'app affiche « Update available » si la signature est valide, et chacun télécharge la nouvelle version à la main puis compare l'empreinte. C'est aussi par là que passent une nouvelle clé du owner du lobby, les correctifs de libcrux et une future migration de la suite MLS.
- **Revue de sécurité externe** avant d'ouvrir Akiba à des inconnus (hypothèse H4 du cadrage).
- Le lobby, les salons publics et la protection contre le spam sont tout de même construits pour accueillir des inconnus plus tard.

---

## 7. Critères de succès ajoutés

Ils s'ajoutent à ceux du cadrage, qui restent valables.

| Domaine | Critère | Vérification |
|---|---|---|
| Salon privé invisible | Un nœud non membre ne reçoit jamais un message, une annonce ni un identifiant lisible d'un salon privé invisible ; d'un salon privé visible, seulement son entrée de la liste (ADR 0017) | Banc de mesh simulé |
| Bannissement | Les messages d'un banni ne sont pas relayés par les nœuds honnêtes, et il ne peut pas revenir | Test automatique |
| Phrase | Deuxième usage, phrase expirée, phrase annulée et codes différents : personne n'entre | Tests automatiques |
| Historique | Réglage désactivé : rien d'avant l'arrivée. Activé : l'historique permanent arrive, et un message falsifié par le relais est rejeté | Tests automatiques |
| Owner | Transmission, puis repli sur le modérateur nommé le plus tôt, puis salon sans owner | Tests automatiques |
| Présence | L'adresse onion publique change à chaque session | Test automatique |
| Interface | Titre à 27, 36, 45 et 54 px selon la largeur, membres repliés sous 900 px | Revue des écrans |

## 8. Laissé au constructeur

- Algorithme et difficulté des preuves de travail. Ordres de grandeur de départ, sur une machine modeste : une fraction de seconde par message public, quelques secondes par demande de contact ou annonce de salon, environ une minute pour un profil.
- Paramètres d'Argon2id, valeurs des limites de débit, intervalle et durée de vie des annonces de l'annuaire.
- Format exact des enveloppes, protocole de rattrapage, taille des caches du mesh.
- Liste de mots pour les phrases (par exemple la grande liste de l'EFF, 7 776 mots anglais, soit environ 77 bits pour 6 mots).
- Dérivation exacte du code de vérification.
- `tor-interface` ou trait maison, bibliothèque de chiffrement authentifié du stockage (ADR), police à chasse fixe embarquée ou polices du système.
- Hauteur minimale de la fenêtre, découpage en crates.

## 9. Changements par rapport au cadrage

- **Salons publics et annuaire** : ils entrent dans le MVP (ils en étaient exclus), construits avec le lobby en phase 5.
- **Lobby** : c'est un salon public rejoint au lancement, dont le owner est le créateur du projet. Le cadrage prévoyait un lobby sans owner.
- **Hypothèses** :
  - **H1 confirmée** : le lobby est en éphémère uniquement ;
  - **H2 remplacée** par les deux façons d'entrer (5.3) ;
  - **H3 confirmée** : conversations privées entre contacts.
- **Sanctions** : les modérateurs peuvent exclure et bannir d'autres modérateurs, jamais le owner.
- **Choix techniques tranchés** :
  - arti, avec l'exception lyrebird pour les ponts ;
  - redb avec chiffrement par enregistrement ;
  - libcrux via OpenMLS ;
  - gossip maison ;
  - trois sortes de services onion par utilisateur ;
  - **interface native en Slint, sans webview** : remplace Tauri. Le risque « fuite d'IP par la webview », classé critique dans le cadrage, disparaît.
- **Diffusion** : première version pour le porteur et ses proches, sans signature payante ni mise à jour automatique (6.9).
- **Documents mis à jour après validation (fait le 18/12/2026, ADR 0007 à 0012 créés)** :
  - ADR 0001 remplacé (Slint au lieu de Tauri), 0002 (arti), 0004 (mode par défaut, réglages du owner), 0005 (salons publics, sanctions, invitation) ;
  - nouveaux ADR : bibliothèque ML-KEM, stockage, mesh, services onion ;
  - cadrage (points ouverts), sécurité, plan de réalisation ;
  - CLAUDE.md : règle 5 (webview) réécrite pour l'interface native, commande `cargo tauri dev` retirée ;
  - `.gitignore` : entrées Node et Tauri retirées.
- **Spikes de la phase 0** :
  - **Tor** : hébergement onion avec arti sur les 3 OS, « restricted discovery » et sa limite de clés, vanguards, lyrebird ;
  - **MLS** : X-Wing, changements simultanés, validation par un simple membre ;
  - **Interface Slint** (remplace le spike webview) : BM Biscuit nette aux 4 tailles, liste de 10 000 messages fluide, paliers selon la largeur, saisie avec accents et méthodes de saisie, copie de texte, accessibilité, paquets sur les 3 OS ;
  - **Stockage** : redb chiffré, nouveau spike.

## 10. Nouveaux risques

| Risque | Impact | Parade |
|---|---|---|
| Hébergement onion d'arti pas déclaré prêt | Élevé | Spike sur 3 OS, abstraction Tor, plan B en C |
| Montage de chiffrement de la base | Élevé | Construction simple, tests ciblés, revue externe |
| Clé du owner du lobby volée ou perdue | Moyen | Gardée hors ligne, remplacement par mise à jour de l'app |
| Spam d'annonces dans l'annuaire | Moyen | Preuve de travail par annonce, retrait par les modérateurs du lobby |
| Conversations privées sans livraison différée | Moyen | Limite affichée dans l'interface |
| Licence de BM Biscuit si Akiba devient commercial | Faible | Demander l'accord de l'auteur ou changer de police |
| Slint : copie de texte dans la liste des messages, accessibilité | Moyen | Vérifié au spike. Plan B : Iced |
| Binaires non signés bloqués par macOS ou Windows | Faible | Notice d'installation. Signature payante seulement en cas d'ouverture au public |
