# Sécurité d'Akiba - modèle de menaces et mesures

Date : 18/12/2026, mise à jour le 23/12/2026 à la fin du plan 2 (version 3, alignée sur la [conception validée](superpowers/specs/2026-12-18-akiba-conception.md)). Complète la section 4 de [cadrage.md](cadrage.md).

## Actifs à protéger

1. **Contenu** des salons privés, des conversations privées et de leurs médias.
2. **Graphe social** : qui est contact de qui, et qui est dans quel salon privé. L'existence même d'un salon privé.
3. **Adresse IP** et localisation des membres.
4. **Phrases code** (contact et salon) pendant leur validité.
5. **Profil local** : clés d'identité, contacts, état des groupes, messages permanents.
6. **Clés** : secrets MLS, clés des services onion, clé du owner du lobby (gardée hors ligne par le créateur du projet).

Le lobby et les salons publics ne sont pas des actifs confidentiels : tout ce qui y est écrit est public. Seule leur intégrité compte (messages signés).

## Attaquants et réponses

| Attaquant | Ce qu'il peut faire | Réponse | Reste exposé |
|---|---|---|---|
| Observateur réseau (FAI, État) | Voir le trafic de la machine | Tout passe par Tor. Ponts si Tor est bloqué | Le fait d'utiliser Tor (atténué par les ponts). Avec Snowflake ou WebTunnel, du trafic vers le pont sort hors de Tor, par conception |
| « Enregistrer maintenant, déchiffrer plus tard » (futur ordinateur quantique) | Stocker le trafic chiffré pour le casser dans des années | MLS et HPKE hybrides X25519 + ML-KEM-768 | Circuits Tor classiques : on pourrait plus tard retrouver qui parlait à quelle adresse onion, mais pas le contenu des salons privés |
| Relais Tor malveillants | Observer ou modifier le trafic qui passe par eux | Connexions onion chiffrées de bout en bout, plus MLS. Vanguards contre la découverte des gardes | Corrélation temporelle (limite de Tor) |
| Inconnu dans le lobby ou un salon public | Spam, harcèlement, demandes de contact en masse, suivi des heures de présence | Preuve de travail, limites de débit, bannissements appliqués par les relais, `/ignore`, consentement obligatoire pour devenir contact. Adresse publique renouvelée à chaque session | Pseudo et heures de présence visibles par les présents (compromis assumé) |
| Usurpateur de pseudo | Se faire passer pour quelqu'un | Empreinte courte de la clé, nom local pour les contacts, empreinte affichée en cas de doublon ou de pseudo qui ressemble à un autre (même squelette UTS 39, `сор` cyrillique et `cop`), pseudos refusés s'ils contiennent un caractère invisible ou déconseillé ou s'ils mêlent des alphabets, rôles liés à la clé | Une personne qui ne regarde pas l'empreinte |
| Personne ayant intercepté une phrase code | Devenir contact, ou entrer dans un salon à la place de la personne prévue | Usage unique, expiration, annulation, code de vérification de 8 chiffres comparé par un autre canal, confirmation par les deux personnes | La personne légitime doit signaler si elle n'a pas pu entrer |
| Membre malveillant d'un salon | Copier, faire des captures, inonder le salon, garder les éphémères avec un client modifié, falsifier l'historique qu'il retransmet | Limites de débit à chaque relais, exclusion et bannissement MLS, signature interne de l'auteur sur chaque message | **Limite assumée** : on ne peut pas empêcher un membre de garder ce qu'il a lu |
| Modérateur malveillant | Exclure ou bannir à tort | Le owner retire le modérateur et peut débannir. Personne ne peut exclure le owner | Les dégâts commis avant que le owner réagisse |
| Vol de la clé du owner du lobby | Nommer de faux modérateurs du lobby, annoncer une fausse mise à jour | Clé gardée hors ligne. Empreintes SHA-256 des binaires publiées par un autre canal et à comparer | Les utilisateurs qui installent sans comparer l'empreinte |
| Vol ou saisie de l'ordinateur | Analyser le disque | Éphémère jamais sur disque. Tout le reste chiffré avec la clé dérivée du mot de passe (Argon2id), clés d'enregistrement opaques | Un mot de passe faible. La taille de la base. Les gardes Tor et les ponts utilisés, qu'arti écrit en clair. Le swap, l'hibernation et les vidages mémoire (le mot de passe tapé y passe : Slint n'efface pas le texte de ses champs) : recommander le chiffrement du disque |
| Logiciel malveillant sur le poste | Tout lire en direct | Hors périmètre | Tout |
| Adversaire global (voit une grande partie d'Internet) | Corréler les horaires d'entrée et de sortie de Tor | Hors périmètre | Limite connue de Tor |

## Surfaces d'attaque

1. **Parseurs réseau** (enveloppes du mesh, messages MLS, demandes de contact, annonces de salon) : format binaire strict, tailles bornées, fuzzing.
2. **Lobby et salons publics** : ouverts à tous, donc cibles de spam et de déni de service. Preuve de travail, limites de débit, bannissements vérifiés avant tout relais.
3. **Nœuds d'amorçage** : connus de tous. S'ils tombent ou sont inondés, les nouveaux venus ne trouvent plus le lobby. Saisie manuelle d'un pair en secours.
4. **Décodeurs d'images** : décodage en Rust (sûr en mémoire), limites d'octets et de pixels.
5. **Base locale chiffrée** : force du mot de passe, paramètres d'Argon2id, montage de chiffrement par enregistrement (ADR 0009).
6. **Pile Tor** (arti, et lyrebird si les ponts sont actifs) : mises à jour suivies de près.
7. **Bibliothèques crypto** (OpenMLS, libcrux) : pré-1.0, failles publiées en 2026 (ADR 0008).
8. **Dépendances** : `cargo audit` et `cargo deny` à chaque changement (`cargo vet` prévu, pas en place).

L'interface native (Slint, ADR 0007) supprime la surface « webview » de la version précédente : plus de faille de type XSS, et l'interface ne peut plus lancer d'elle-même une requête hors de Tor. Seule exception trouvée au spike : le composant `AboutSlint`, obligatoire avec la licence gratuite, ouvre `https://slint.dev` dans le navigateur au clic ; ce piège est neutralisé (une zone posée par-dessus absorbe le clic, ni le clavier ni l'accessibilité n'y mènent), à revérifier à chaque mise à jour de Slint (ADR 0007).

## Mesures par fonction

### Profil local

- Le mot de passe passe par Argon2id (paramètres forts, calibrés sur une machine modeste) pour obtenir la clé du profil.
- Base redb, chaque enregistrement chiffré séparément (ADR 0009) :
  - clés d'enregistrement remplacées par une empreinte à clé ;
  - chiffrement authentifié avec nonce aléatoire, lié à la table et à la clé de l'enregistrement ;
  - valeurs complétées jusqu'à des tailles par paliers ;
  - un enregistrement de contrôle vérifie le mot de passe.
- Les clés déchiffrées restent en mémoire pendant la session et sont effacées à la fermeture (`zeroize`).
- **Salon abîmé** : un salon dont les enregistrements ne se relisent pas est mis de côté. Les autres salons se chargent, il est signalé comme illisible, et ses enregistrements ne sont ni effacés ni réécrits : il garde sa place dans la liste des salons et compte dans les 20. Seuls une liste des salons illisible ou un profil hors d'atteinte (droits, verrou, disque) empêchent de charger tous les salons.

### Services onion (ADR 0011)

- **Public**, renouvelé à chaque session : lobby, salons publics, demandes de contact.
- **Privé**, durable, avec « restricted discovery » : seuls les contacts et les co-membres des salons privés peuvent le joindre. Un contact supprimé peut encore l'atteindre pendant quelques minutes (la nouvelle liste est publiée à nouveau pour ne pas être perdue par arti), ou plus s'il a gardé l'ancien descripteur : la session le refuse après l'avoir authentifié (ADR 0002).
- **Temporaire**, une heure au plus, le temps d'une phrase.
- Vanguards « lite » pour les utilisateurs, « full » pour les nœuds d'amorçage.
- **Premier lancement** : avant toute connexion, l'application demande comment joindre Tor, directement ou par un pont, et garde la réponse, chiffrée, dans le profil. Rien ne part sur le réseau avant cette réponse. Un profil créé avant cette question la reçoit une fois. Une réponse illisible n'est jamais prise pour « direct ».

### Devenir contact

- **Par consentement** :
  1. on envoie une demande chiffrée en HPKE hybride vers la clé publique de la personne, avec une preuve de travail ;
  2. la personne accepte ou refuse ;
  3. en cas d'acceptation, chacun autorise l'autre sur son service privé.
- **Par phrase code** :
  1. une personne génère une phrase de **6 mots tirés au hasard** (environ 77 bits, jamais choisie par un humain) ;
  2. `Argon2id(phrase)` donne la clé d'un service onion temporaire, une clé d'autorisation client et une clé symétrique ;
  3. l'autre personne dérive les mêmes valeurs et se connecte. Chaque message est chiffré (XChaCha20-Poly1305) avec une clé par sens, et lié à son numéro d'ordre : rejoué, déplacé ou renvoyé à son auteur, il est refusé ;
  4. engagement puis révélation : celui qui rejoint envoie d'abord l'empreinte de son nonce, de son KeyPackage et de son pseudo, et ne les révèle qu'après avoir reçu le nonce de l'autre. Quelqu'un qui connaît la phrase et s'intercale doit donc fixer ses valeurs avant de connaître les codes : une chance sur 100 millions par échange ;
  5. les deux écrans affichent un code de vérification de 8 chiffres à comparer. Il couvre les identités, les pseudos, les nonces et le KeyPackage, vérifié avant l'affichage ;
  6. **les deux personnes confirment.** Celle qui a émis la phrase crée alors le groupe MLS ; l'autre ne l'ouvre qu'après sa propre confirmation. Les adresses des services privés et les clés d'accès ne circulent que dans ce groupe. Si l'une refuse, aucun contact n'est créé ;
  7. la phrase est à usage unique, expire (1 h) et peut être annulée. Un échange commencé la consomme, même s'il échoue : pas de nouvel essai avec la même phrase. Sans réponse, il s'arrête : une minute pour arriver aux codes, puis dix minutes pour les comparer ;
  8. une fois les codes confirmés, la connexion de la phrase devient la première session des deux nouveaux contacts, sans attendre la publication des services privés (quelques minutes) : l'échange a déjà prouvé les deux identités, et les trames de la session restent chiffrées avec les clés de l'échange, à la suite des siennes. Le service temporaire vit jusqu'à la fin de cette connexion, mais ne laisse plus entrer personne. Quelqu'un qui connaît la phrase connaît aussi ces clés : contre lui, cette session repose sur Tor, qui chiffre le circuit de bout en bout, et sur MLS pour le contenu des messages, comme les sessions habituelles. Si elle tombe, les appels habituels vers les services privés prennent la suite ;
  9. une liste de contacts pleine n'empêche ni de donner ni de taper une phrase : la fin de l'échange tranche. Un contact déjà connu passe (ses clés sont remplacées), une personne nouvelle est refusée.

  Le pseudo et l'empreinte de l'autre s'affichent avec le code : si la phrase a été transmise à une troisième personne, les codes concordent, et seul ce nom la trahit.

  Limite connue : si la connexion tombe, ou si quelqu'un qui connaît la phrase la coupe, pendant l'envoi du tout dernier message, celui qui a rejoint peut avoir le contact alors que l'émetteur ne l'a pas. Il faut alors recommencer avec une nouvelle phrase, sans supprimer le contact : ses clés sont remplacées, son nom et ses messages restent. De même entre deux contacts déjà liés : si la coupure tombe là, ils ne peuvent plus se joindre avant d'avoir refait un échange. L'écran le dit : « You may need a new passphrase to reach {name} again ».

### Entrer dans un salon privé

- Un salon privé n'est jamais annoncé, listé ni relayé hors de ses membres. Son sujet de gossip est un identifiant opaque.
- **`/invite pseudo`** : le owner ou un modérateur invite un de ses contacts par leur conversation privée. Le contact accepte, puis est ajouté au groupe MLS.
- **`/invite` seul** : phrase de salon au porteur, avec les mêmes protections qu'une phrase de contact, avec la confirmation des deux personnes après comparaison du code de vérification (plan 3). La personne entrée devient son contact.
- **Déroulé** (plan 3, tâche 15) : invitation, réponse avec le KeyPackage, ajout validé dans le salon, puis informations d'entrée (Welcome, certificats, autorités) en morceaux de 40 Kio, et accusé d'entrée. Tout passe par la conversation privée des deux contacts, chiffrée dans leur groupe MLS, avec 60 messages d'invitation reçus au plus par 10 s. Chaque côté enregistre son étape, chiffrée avec la clé du profil (clés du futur salon comprises), avant d'envoyer, et renvoie ce qu'il doit à la réouverture de la conversation : un redémarrage à n'importe quelle étape finit quand même dans le salon. Une invitation dure 7 jours, 5 au plus entre deux personnes dans chaque sens.
- **Contrôles chez celui qui invite** : droits vérifiés à l'invitation, puis de nouveau à la réponse (droit perdu, personne bannie, salon plein entre-temps : l'invitation est retirée). Le KeyPackage doit porter l'identité du contact qui répond ; une réponse d'un autre contact est ignorée.
- **Contrôles chez l'invité** : les informations d'entrée ne sont prises que du contact à qui il a répondu, qui doit être l'auteur du commit qui l'ajoute et owner ou modérateur, et seulement pour le salon annoncé, sous l'identifiant et le nom qu'il a acceptés (montrés dans la demande, ou sous le code de la phrase) : sinon il n'entre pas et l'invitation est close. Une invitation dans un salon où il est déjà est ignorée.
- **Acceptée sans demander**, dans deux cas seulement : l'invitation qui suit une phrase de salon tout juste échangée avec ce contact (une fois, dans les 10 min, pour le salon que les deux personnes ont vu avant de confirmer : son nom fait partie de ce que couvre le code de vérification) ; et celle qui ramène dans un salon perdu avec une branche écartée, venant du contact qui l'y avait ajouté. Un salon n'est tenu pour perdu que sur des certificats signés d'une branche qui l'emporte, d'après l'autorité de l'embranchement, quand ce membre est arrivé après lui. Une phrase de contact ne fait jamais entrer dans un salon.
- **Limites assumées** :
  - si l'application de celui qui invite s'arrête entre l'enregistrement du salon et celui de l'invitation, l'ajout est validé mais l'invité ne reçoit pas de quoi entrer : il reste membre sans pouvoir lire, jusqu'à un `/kick` et une nouvelle invitation ;
  - un nouveau venu dont l'arrivée est perdue avec une branche peut demander les certificats de la branche gagnante (auteurs et empreintes des commits) jusqu'au retour de celui qui l'avait ajouté, pendant 7 jours, alors qu'il n'y est pas membre.
  - un KeyPackage n'est pas lié à un salon : celui qui invite, s'il est owner ou modérateur d'un autre salon, peut s'en servir pour y ajouter l'invité. L'invité n'y entre pas (nom ou identifiant différent), mais les membres de cet autre salon voient sa carte comme celle d'un membre, jusqu'à un `/kick`. Cela suppose un contact malveillant, qui pourrait de toute façon montrer cette carte.

### Droits dans un groupe MLS (ADR 0003)

- Seuls le owner et les modérateurs proposent d'ajouter, d'exclure ou de bannir quelqu'un. Personne ne peut exclure ni bannir le owner.
- N'importe quel membre valide une proposition autorisée, un départ ou le renouvellement de ses propres clés. Chaque membre vérifie qu'une validation reçue ne contient que des changements autorisés.
- Seul le owner nomme et retire les modérateurs, règle le salon et le transmet.
- Validations simultanées : owner, puis modérateur le plus ancien, puis plus petite empreinte.

### Rattrapage d'un salon privé (plan 3)

- À l'ouverture d'un lien, puis toutes les 5 min, deux membres comparent un résumé de ce qu'ils ont : par heure pour les éphémères, par jour pour les permanents. Seuls les messages manquants sont demandés : 100 au plus par demande, 32 Kio au plus par réponse, 30 demandes par 10 s. Les réponses demandées ne comptent pas dans la limite de débit du lien, les demandes si.
- Chaque message reçu par rattrapage est vérifié avant d'être gardé : signature de l'auteur, bon salon, auteur membre, ancien membre ou banni, date dans ce que ce membre a le droit de recevoir, et réglage « Ephemeral only ». Un message modifié par le membre qui le retransmet, ou écrit par quelqu'un qui n'a jamais été dans le salon, est refusé et le lien est coupé.
- **« History for new members »** désactivé : chacun ne sert à un nouveau venu que ce qui est daté après son arrivée, et le client du nouveau venu refuse lui-même ce qui est plus ancien que son arrivée, à l'heure de son propre ordinateur. Un membre au client modifié ne peut donc pas lui faire accepter le passé.
- **« Ephemeral only »** : un message permanent daté après le réglage est refusé, en direct comme par rattrapage. Ceux d'avant restent et sont toujours transmis.
- **Suppression pour tous** dans un salon : par l'auteur, ou par quelqu'un qui est ou a été owner ou modérateur du salon. Elle est signée, gardée, et atteint les absents par le rattrapage. Toute autre suppression reçue est ignorée.
- **Effacement** : un salon effacé sur cet ordinateur ne se remplit pas de nouveau avec ce que les autres membres gardent d'avant l'effacement.
- **Horloge** : un éphémère daté de plus de 5 min dans le futur est refusé, et l'écart est signalé. Une horloge fausse chez le nouveau venu ne lui donne pas accès aux messages écrits avant son arrivée.
- **Limites assumées** :
  - la date d'un message est choisie par son auteur : un auteur malveillant peut antidater un message permanent pour contourner « Ephemeral only ». Il ne peut le faire que pour ses propres messages. Une horloge en avance chez un auteur a un effet voisin : ses messages permanents écrits peu avant l'arrivée d'un nouveau venu lui parviennent même sans « History for new members » ;
  - la date d'arrivée inscrite dans le salon vient de l'horloge de celui qui invite. Si elle retarde, un nouveau venu au client modifié peut recevoir des membres honnêtes les messages écrits peu avant son arrivée, d'autant que cette horloge retarde ;
  - comme pour une conversation, une suppression ne retire que les copies des clients non modifiés, et un membre peut garder ce qu'il a lu.

### Salons publics et lobby

- Pas de chiffrement de bout en bout : n'importe qui peut entrer. Messages et opérations (sujet, rôles, bannissements) signés en Ed25519.
- Lobby : owner = clé dédiée gardée hors ligne, clé publique intégrée à l'app. En éphémère uniquement.
- Chaque relais vérifie signature, preuve de travail, limite de débit et liste des bannis avant de transmettre.

### Messages éphémères et permanents

- **Éphémère** (mode par défaut) :
  - gardé en mémoire seulement, avec sa date d'envoi, et purgé 12 h après ;
  - les dates aberrantes sont refusées (plus de 5 min dans le futur, ou plus de 12 h dans le passé). Entre deux contacts dont les horloges diffèrent de plus de 5 min, les éphémères de celui qui avance sont donc perdus. Celui qui les refuse le répond : le message est marqué « not delivered », et chacun est invité une fois à vérifier la date et l'heure de son ordinateur. Pour devenir contact, un écart de quelques jours est accepté, comme par Tor.
- **Permanent** : stocké chiffré dans la base locale, et synchronisé avec les pairs du salon.
  - **Place** : 200 Mo au plus de messages permanents par contact (taille scellée, sur cet ordinateur), en plus du débit (30 messages par 10 s et par session). Les nôtres ne sont pas limités. Au-delà, les messages permanents du contact sont refusés et attendent chez lui ; les éphémères passent toujours. Les deux écrans le disent : « This conversation reached 200 MB. Erase it to receive permanent messages again. » d'un côté, « {name} has no room left for your permanent messages. » de l'autre. Une suppression reçue avant son message prend de la place comme lui.
  - **Effacer la conversation** (bouton « Erase » ou `/clear`, après une question) efface la copie de cet ordinateur, messages en attente compris, par lots de 1 000 ; un effacement interrompu se termine au démarrage suivant. Le contact garde la sienne : « Your copy is erased on this computer. {name} keeps theirs. » Le fichier `profile.redb` est compacté à l'ouverture suivante, ce qui rend la place et réécrit les pages libérées.
- **Signature interne de l'auteur** sur chaque message, pour que l'historique retransmis par un autre membre ne puisse pas être falsifié.
- **Clés MLS** :
  - chaque membre renouvelle ses clés assez souvent pour que les clés d'un message éphémère disparaissent dans les 12 h ;
  - les messages permanents sont rechiffrés avec la clé du profil dès leur réception ;
  - les anciennes clés d'époque sont donc supprimées, et un message éphémère enregistré sur le réseau ne peut plus être déchiffré.
- Aucun contenu dans les journaux (logs).
- **Suppression d'un message permanent** (« Delete for everyone ») : seulement nos propres messages. La suppression est signée par l'auteur, gardée jusqu'à ce que le contact l'accuse, et renvoyée à chaque session d'ici là. Un contact ne peut supprimer que ses propres messages : toute autre suppression reçue est ignorée.
  - **Limite assumée**, dite à l'écran : « Akiba removes it on both sides. A modified app could keep it. »
  - L'ancien enregistrement scellé reste dans des pages libérées de `profile.redb` jusqu'à leur réutilisation (copie sur écriture), chiffré avec la clé du profil. Seul l'effacement d'une conversation demande un compactage.
- **Suppression d'un contact** : ses enregistrements (contact, clés de la conversation) sont effacés du profil, et ses messages éphémères oubliés de la mémoire. Les messages permanents restent, sauf si la personne choisit « Remove {name} and erase the messages » : la conversation est alors effacée comme plus haut, compactage compris. Sinon, ceux qui n'étaient pas encore arrivés repartent si le contact est ajouté de nouveau, et des copies scellées des enregistrements effacés restent dans des pages libérées jusqu'à leur réutilisation.

### Médias

- **Envoi** : l'image est décodée puis ré-encodée, ce qui supprime les données EXIF, XMP, IPTC, les profils ICC, les vignettes et le GPS. Elle reçoit un nom aléatoire.
- **Diffusion** : l'image est annoncée dans le salon, puis chacun la télécharge à la demande (ADR 0006). Chiffrée dans un salon privé, empreinte signée dans un salon public.
- **Réception** : nouveau décodage en Rust, avec limites d'octets et de pixels.
- **Limites assumées**, à afficher à l'utilisateur : le contenu de l'image elle-même (visages, lieux, reflets, écrans visibles) et l'empreinte du capteur de l'appareil restent.
- **MVP** : JPEG, PNG et WebP uniquement. Les autres types sont refusés.

### Interface (Slint)

- Rien n'est chargé depuis le réseau. Polices embarquées dans le binaire.
- Texte des messages toujours affiché brut, sans interprétation. Les ligatures de la police sont retirées à la compilation : `!=` ou `->` restent les signes tapés.
- Slint n'efface pas ses copies des textes affichés ou tapés : messages, brouillons et phrase code restent en mémoire jusqu'à leur réutilisation, comme le mot de passe. Rien n'est écrit sur disque.
- « Copy » met la phrase code dans le presse-papiers du système : les autres logiciels peuvent la lire, et l'historique du presse-papiers peut la garder. La phrase ne sert qu'une fois, une heure au plus, et le code à comparer révèle une personne placée entre les deux.
- La date d'un message permanent est choisie par son auteur : une date fausse s'affiche telle quelle, une date impossible donne « unknown date ».
- Liens non cliquables dans le MVP. Si l'ouverture d'un lien arrive plus tard, ce sera dans le navigateur du système, seulement après un avertissement explicite qui rappelle que ce navigateur ne passe pas par Tor, jamais automatiquement.
- Images affichées seulement après ré-encodage par le cœur.

### Crypto

- Aucune primitive maison. Uniquement MLS (OpenMLS), HPKE, Ed25519, Argon2id et les bibliothèques validées par ADR (0008, 0009).
- Toujours en **hybride** (classique + post-quantique) pour la confidentialité.
- Vecteurs de test officiels NIST pour ML-KEM, versions épinglées, veille des avis de sécurité.
- Numéro de version de protocole dans chaque message, pour pouvoir migrer.

### Diffusion (ADR 0012)

- Binaires transmis à la main au porteur et à ses proches, sans signature payante.
- Annonce de nouvelle version signée par la clé du owner du lobby, avec l'empreinte SHA-256 de chaque binaire. Pas de mise à jour automatique.

## Hors périmètre

- **Aspects légaux** : projet personnel.
- **Revue de sécurité externe** : obligatoire avant toute ouverture à des inconnus, et recommandée avant tout usage pour des échanges sensibles.
