# Sécurité d'Akiba - modèle de menaces et mesures

Date : 18/12/2026, mise à jour le 23/12/2026 à la fin du plan 2, le 24/12/2026 à la fin du plan 3 le 26/12/2026 à la partie A du plan 5 et le 02/01/2027 à la partie B (version 4, alignée sur la [conception validée](superpowers/specs/2026-12-18-akiba-conception.md)). Complète la section 4 de [cadrage.md](cadrage.md).

## Actifs à protéger

1. **Contenu** des salons privés, des conversations privées et de leurs médias.
2. **Graphe social** : qui est contact de qui, et qui est dans quel salon privé. L'existence même d'un salon privé.
3. **Adresse IP** et localisation des membres.
4. **Phrases code** (contact et salon) pendant leur validité.
5. **Profil local** : clés d'identité, contacts, état des groupes, messages permanents.
6. **Clés** : secrets MLS, clés des services onion (plus de clé du owner du lobby depuis l'ADR 0017).

La liste des salons (le lobby) et les salons publics ne sont pas des actifs confidentiels : tout ce qui y est écrit est public. Seule leur intégrité compte (messages signés).

## Attaquants et réponses

| Attaquant | Ce qu'il peut faire | Réponse | Reste exposé |
|---|---|---|---|
| Observateur réseau (FAI, État) | Voir le trafic de la machine | Tout passe par Tor. Ponts si Tor est bloqué | Le fait d'utiliser Tor (atténué par les ponts). Avec Snowflake ou WebTunnel, du trafic vers le pont sort hors de Tor, par conception |
| « Enregistrer maintenant, déchiffrer plus tard » (futur ordinateur quantique) | Stocker le trafic chiffré pour le casser dans des années | MLS et HPKE hybrides X25519 + ML-KEM-768 | Circuits Tor classiques : on pourrait plus tard retrouver qui parlait à quelle adresse onion, mais pas le contenu des salons privés |
| Relais Tor malveillants | Observer ou modifier le trafic qui passe par eux | Connexions onion chiffrées de bout en bout, plus MLS. Vanguards contre la découverte des gardes | Corrélation temporelle (limite de Tor) |
| Inconnu, par la liste ou un salon public | Spam, harcèlement, fausses entrées, demandes d'entrée en masse, suivi des heures de présence | Preuve de travail, texte seul de 300 caractères, paliers contre le spam (mode lent, silence de 12 h, ban décidé par un humain), bannissements appliqués par les relais, `/ignore` qui ne relaie plus, entrées signées et bornées, consentement obligatoire pour devenir contact. Adresse publique renouvelée à chaque session | Pseudo et heures de présence visibles par les présents (compromis assumé). Des identités multiples peuvent remplir les files de demandes |
| Usurpateur de pseudo | Se faire passer pour quelqu'un | Empreinte courte de la clé, nom local pour les contacts, empreinte affichée en cas de doublon ou de pseudo qui ressemble à un autre (même squelette UTS 39, `сор` cyrillique et `cop`), pseudos refusés s'ils contiennent un caractère invisible ou déconseillé ou s'ils mêlent des alphabets, rôles liés à la clé | Une personne qui ne regarde pas l'empreinte |
| Personne ayant intercepté une phrase code | Devenir contact, ou entrer dans un salon à la place de la personne prévue | Usage unique, expiration, annulation, code de vérification de 8 chiffres comparé par un autre canal, confirmation par les deux personnes | La personne légitime doit signaler si elle n'a pas pu entrer |
| Membre malveillant d'un salon | Copier, faire des captures, inonder le salon, garder les éphémères avec un client modifié, falsifier l'historique qu'il retransmet, suivre la présence des autres, faire revenir les autres par commit externe | Limites de débit sur chaque liaison, exclusion et bannissement MLS, signature interne de l'auteur sur chaque message, chaque changement rejoué selon les règles | **Limites assumées** : on ne peut pas empêcher un membre de garder ce qu'il a lu ; il voit le pseudo, la présence et l'adresse du service du salon de chacun ; il peut provoquer des retours en série (voir « Vie d'un salon privé ») |
| Modérateur malveillant | Exclure ou bannir à tort | Le owner retire le modérateur et peut débannir. Personne ne peut exclure le owner | Les dégâts commis avant que le owner réagisse |
| Vol ou saisie de l'ordinateur | Analyser le disque | Éphémère jamais sur disque. Tout le reste chiffré avec la clé dérivée du mot de passe (Argon2id), clés d'enregistrement opaques | Un mot de passe faible. La taille de la base. Les gardes Tor et les ponts utilisés, qu'arti écrit en clair. Le swap, l'hibernation et les vidages mémoire (le mot de passe tapé y passe : Slint n'efface pas le texte de ses champs) : recommander le chiffrement du disque |
| Logiciel malveillant sur le poste | Tout lire en direct | Hors périmètre | Tout |
| Adversaire global (voit une grande partie d'Internet) | Corréler les horaires d'entrée et de sortie de Tor | Hors périmètre | Limite connue de Tor |

## Surfaces d'attaque

1. **Parseurs réseau** (enveloppes du mesh, messages MLS, demandes d'entrée et de contact, entrées et présences de la liste) : format binaire strict, tailles bornées, fuzzing.
2. **Liste des salons et salons publics** : ouverts à tous, donc cibles de spam et de déni de service. Preuve de travail, limites de débit, bannissements vérifiés avant tout relais.
3. **Premier accès à la liste** : par un contact déjà ajouté ou une adresse collée (il n'y a plus de nœud d'amorçage, ADR 0017). Une adresse collée malveillante peut montrer une liste tronquée, mais pas fabriquer d'entrées au nom d'autrui ; chaque source ne donne que 2 des 6 voisins.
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
- **Salon abîmé** : un salon dont les enregistrements ne se relisent pas est mis de côté. Les autres salons se chargent, il est signalé comme illisible, et ses enregistrements ne sont ni effacés ni réécrits : il garde sa place dans la liste des salons et compte dans les 20. Seuls une liste des salons illisible ou un profil hors d'atteinte (droits, verrou, disque) empêchent de charger tous les salons. L'oublier (« Forget », après une question) efface ses messages, son enregistrement et son groupe ; si son enregistrement lui-même ne se relit pas, ses certificats restent sur le disque, chiffrés et inaccessibles, faute de savoir où ils sont.

### Services onion (ADR 0011)

- **Public**, renouvelé à chaque session : liste des salons, salons publics, demandes d'entrée et de contact.
- **Privé des contacts**, durable, avec « restricted discovery » : seuls les contacts peuvent le joindre. Un contact supprimé peut encore l'atteindre pendant quelques minutes (la nouvelle liste est publiée à nouveau pour ne pas être perdue par arti), ou plus s'il a gardé l'ancien descripteur : la session le refuse après l'avoir authentifié (ADR 0002).
- **Un privé par salon** (plan 3), avec ses propres clés tirées au hasard : seuls les co-membres peuvent le joindre, et pendant 7 jours les personnes sorties du salon, pour l'apprendre. Quitter le salon éteint son adresse. Deux salons n'ont ni adresse ni clé communes, et aucun n'a celles des contacts : rien ne relie une personne d'un salon à l'autre par le réseau. 20 salons au plus.
- **Temporaire**, une heure au plus, le temps d'une phrase.
- Vanguards « lite » pour les utilisateurs.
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

- Un salon privé invisible n'est jamais annoncé, listé ni relayé hors de ses membres. Un salon privé visible est listé par son owner, avec son nom, son sujet et ses responsables, jamais ses membres. Dans les deux cas, le sujet de gossip est un identifiant opaque, qui ne passe par aucune liaison publique.
- **`/invite pseudo`** : le owner ou un modérateur invite un de ses contacts par leur conversation privée. Le contact accepte, puis est ajouté au groupe MLS.
- **`/invite` seul** : phrase de salon au porteur, avec les mêmes protections qu'une phrase de contact, avec la confirmation des deux personnes après comparaison du code de vérification (plan 3). La personne entrée devient son contact.
- **Places d'appel d'une phrase** (plan 5, contact et salon) : une phrase a 4 places. Un appelant sans première trame valide dans les 15 s est coupé. Places pleines, un nouvel appelant évince le plus ancien appelant muet. Raccrocher sans rien dire, envoyer autre chose ou être évincé compte comme une coupure. Au troisième appelant coupé, la phrase est annulée et son auteur averti : « Someone else is using this passphrase. It was cancelled. » Une phrase déjà engagée dans un échange n'est jamais annulée ensuite.
  - **Limites assumées** : quelqu'un qui a la phrase peut la faire annuler (il pouvait déjà la consommer). Un invité au Tor instable peut annuler sa propre phrase après 3 échecs ; il en faut alors une nouvelle.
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
- N'importe quel membre valide un départ (`/part`) ou renouvelle ses propres clés. Un owner ou un modérateur valide toujours lui-même ce qu'il demande. Chaque membre vérifie qu'une validation reçue ne contient que des changements autorisés.
- Seul le owner nomme et retire les modérateurs, règle le salon et le transmet. Après `/owner`, l'ancien owner devient le dernier des modérateurs.
- **État lié à l'époque** (ADR 0014) : l'état du salon (owner, modérateurs, membres, bannis, réglages) vit dans le contexte du groupe MLS. Un commit qui le change est refusé si le nouvel état n'est pas exactement celui que donnent les règles, appliquées à son auteur. Tous les membres d'une même époque ont donc la même table des rôles.
- Validations simultanées : fenêtre de collecte de 10 s, puis owner, modérateur le plus ancien, plus petite empreinte.
- **Salon scindé** : chaque commit porte un certificat signé par son auteur. À la rencontre de deux moitiés, la branche gagnante est choisie de la même façon partout, et le membre de la branche écartée revient par un commit externe qui ne remplace que sa propre feuille, après avoir rejoué chaque changement de la branche gagnante selon les règles.

### Rattrapage d'un salon privé (plan 3)

- Le rattrapage couvre les éphémères de moins de 24 h (plan 5).
- À l'ouverture d'un lien, puis toutes les 5 min, deux membres comparent un résumé de ce qu'ils ont : par heure pour les éphémères, par jour pour les permanents. Seuls les messages manquants sont demandés : 100 au plus par demande, 32 Kio au plus par réponse, 30 demandes par 10 s. Les réponses demandées ne comptent pas dans la limite de débit du lien, les demandes si.
- Chaque message reçu par rattrapage est vérifié avant d'être gardé : signature de l'auteur, bon salon, auteur membre ou ancien membre (jamais un banni : rien de ce qu'il écrit n'est repris, même daté d'avant son bannissement, conception 5.7), date dans ce que ce membre a le droit de recevoir, et réglage « Ephemeral only ». Un message modifié par le membre qui le retransmet, ou écrit par quelqu'un qui n'a jamais été dans le salon, est refusé et le lien est coupé.
- **« History for new members »** désactivé : chacun ne sert à un nouveau venu que ce qui est daté après son arrivée, et le client du nouveau venu refuse lui-même ce qui est plus ancien que son arrivée, à l'heure de son propre ordinateur. Un membre au client modifié ne peut donc pas lui faire accepter le passé.
- **« Ephemeral only »** : un message permanent daté après le réglage est refusé, en direct comme par rattrapage. Ceux d'avant restent et sont toujours transmis.
- **Suppression pour tous** dans un salon : par l'auteur, ou par le owner ou un modérateur du moment. Elle est signée, gardée, et atteint les absents par le rattrapage, tant que celui qui l'a faite garde son rôle. Toute autre suppression reçue est ignorée, celle d'un ancien modérateur comprise.
- **Effacement** : un salon effacé sur cet ordinateur ne se remplit pas de nouveau avec ce que les autres membres gardent d'avant l'effacement.
- **Horloge** : un éphémère daté de plus de 5 min dans le futur est refusé, et l'écart est signalé. Chaque membre note, à l'heure de son propre ordinateur, le moment où il voit entrer un nouveau venu, et lui sert ce qui date d'après le plus tôt de ce moment et de la date d'arrivée inscrite par celui qui l'a invité, jamais plus de 5 min avant ce moment. Un ajout refait après avoir perdu face à un autre commit, même au démarrage suivant, est daté du moment où il est refait. Le nouveau venu prend ce qui date d'après le plus tôt de cette date et de sa propre heure d'arrivée, jamais plus de 5 min avant celle-ci. Une horloge en avance chez celui qui invite ne cache donc plus rien au nouveau venu.
- **Limites assumées** :
  - la date d'un message est choisie par son auteur : un auteur malveillant peut antidater un message permanent pour contourner « Ephemeral only ». Il ne peut le faire que pour ses propres messages. Une horloge en avance chez un auteur a un effet voisin : ses messages permanents écrits peu avant l'arrivée d'un nouveau venu lui parviennent même sans « History for new members » ;
  - la date d'arrivée inscrite dans le salon vient de l'horloge de celui qui invite. Si elle retarde, le nouveau venu reçoit des membres honnêtes ce qui a été écrit jusqu'à 5 min avant son arrivée, client modifié ou non ;
  - un membre dont l'horloge retarde sert à un nouveau venu ce qui a été écrit avant son arrivée, d'autant que son horloge retarde : un client non modifié le refuse, un client modifié le garde. Un membre dont l'horloge avance lui sert moins, et le reste lui vient des autres ;
  - le nouveau venu ne peut pas distinguer sa propre horloge en avance de celle de celui qui invite en retard. Si la sienne avance de plus de 5 min, ce qui est écrit dans les premières minutes après son arrivée (son avance moins 5 min) ne lui parvient qu'en direct : le rattrapage le refuse pour toujours, même une fois l'horloge remise à l'heure ;
  - si l'horloge du nouveau venu retarde, un membre au client modifié peut lui faire accepter ce qui a été écrit entre l'heure de cette horloge et son arrivée réelle. Les membres honnêtes ne le lui servent pas ;
  - comme pour une conversation, une suppression ne retire que les copies des clients non modifiés, et un membre peut garder ce qu'il a lu ;
  - une suppression faite par un modérateur n'atteint pas un absent qui revient après que ce modérateur a perdu son rôle : cet absent garde le message, et peut le servir à un nouveau venu qui voit l'historique ;
  - un ancien membre (parti ou exclu, pas banni) peut faire passer, par un membre complice au client modifié, des messages signés de son nom et datés comme il veut : les messages des anciens membres restent ceux du salon, et la date d'un départ n'est pas gardée dans l'état du salon.

### Vie d'un salon privé (plan 3)

- **Ce que voient les co-membres** : chaque membre voit le pseudo, la carte (adresse du service du salon, clé d'accès) et la présence de chacun des autres, donc ses heures de connexion tant qu'il est dans le salon. L'adresse est propre au salon : elle ne le relie ni aux autres salons ni aux contacts. Celui qui entre le lit avant d'accepter : « Members will see your nickname and that you are online. »
- **Départ du owner** : `/owner pseudo` transmet le salon ; sinon, le modérateur nommé le plus tôt devient owner ; sans modérateur, l'application prévient avant `/part` que le salon restera sans owner. Un owner qui a perdu son profil n'est jamais remplacé d'office.
- **Limites assumées** :
  - **membre longtemps absent** : ses clés ne tournent pas tant qu'il ne revient pas : il garde de vieux secrets d'époque (ADR 0014), et le renouvellement régulier ne protège que les membres en ligne. À son retour, il rattrape les messages permanents, mais les éphémères expirés sont perdus pour lui. Les commits manqués ne sont gardés que 30 jours (ou 64 Mio par salon) : au-delà, il revient par un commit externe. Exclu pendant son absence, il ne l'apprend que s'il revient dans les 7 jours ; après, le salon reste muet pour lui ;
  - **retours en série** : un membre malveillant peut signer des certificats d'une branche à petite empreinte, ou d'une branche qui n'existe pas, et faire croire aux autres qu'ils ont perdu. Ils reviennent par commit externe et refont leurs changements, une fois par salon et par 10 min au plus, même après un redémarrage (l'heure du dernier retour est gardée avec le salon). Il ne peut ni se donner un rôle ni faire entrer quelqu'un : chaque changement est rejoué selon les règles. Il est nommé par ses certificats, signés de son identité, et le owner ou un modérateur peut l'exclure ;
  - **heures choisies par les auteurs** : la date d'un message est celle de son auteur, la date d'arrivée d'un membre celle de qui l'ajoute, la date de départ d'« Ephemeral only » celle du owner. Aucune n'est vérifiée contre une autre horloge : un owner dont l'horloge retarde rend refusés, chez les absents, les messages permanents écrits entre la date qu'il inscrit et le moment où il active le réglage ;
  - une carte de membre peut montrer l'adresse d'un contact, du service du profil ou d'un autre salon. Le salon ne touche alors jamais à la clé d'accès gardée pour cette adresse, et n'appelle pas ce membre : celui-ci n'est joignable que s'il appelle lui-même ;
  - **salon scindé longtemps** : au-delà de 1 024 certificats ou de 256 états depuis la séparation, les deux moitiés ne se recollent pas. Chacune continue de son côté, et un membre ne se lie plus qu'aux membres de sa moitié ;
  - la durée de vie d'un KeyPackage n'est vérifiée que par qui l'ajoute (sinon un même commit scinderait le salon selon les horloges) : un owner ou un modérateur malveillant peut réutiliser un KeyPackage expiré d'une personne qu'il a de toute façon le droit d'ajouter ;
  - le nombre de membres annoncé dans une invitation (« lina invites you to #family (6 members) ») est celui que dit l'invitant : l'invité ne vérifie, à l'entrée, que l'identifiant et le nom du salon ;
  - deux bannis aux pseudos qui se ressemblent s'affichent pareil dans la liste des bannis (« Unban sam » deux fois) : débannir le mauvais le rend seulement de nouveau invitable ;
  - les éphémères d'un salon quitté restent en mémoire jusqu'à leur expiration (24 h au plus), en lecture seule. Ils ne sont jamais écrits sur disque.

### Relais dans un salon privé (plan 4)

- **Relais** : chaque membre se lie à 6 autres (12 au plus) et relaie les octets MLS reçus, sans les changer, une fois le message ouvert, signé par son auteur, auteur membre et non banni. Rien n'est relayé à un ancien membre, ni à un nouveau venu ce qui date d'avant son arrivée. Un non-membre ne reçoit jamais rien ([ADR 0015](decisions/0015-mesh-des-salons-prives.md)).
- **Limites** : 30 messages par auteur et par 10 s relayés au plus ; 500 éphémères par auteur et par salon gardés au plus ; par liaison, 300 messages et 600 trames par 10 s, sinon elle est coupée ; une fausse signature la coupe aussi ; file de 1 000 relais, en mémoire seulement.
- **Voisins choisis** : un membre plein de liaisons entrantes en ferme une à chaque quart d'heure, et une liaison qu'il appelle passe avant les entrantes : des membres complices ne peuvent pas l'isoler entre eux.
- **Ce qu'un voisin apprend** : de quelle liaison vient chaque message, donc qui relaie quoi parmi ses voisins, et les heures de présence de ses voisins. Rien de plus que ce qu'un membre voit déjà.
- **Limites assumées** : un voisin peut retenir un message sans être vu, jusqu'au prochain résumé (5 min) ou à la prochaine rotation (15 min) ; un membre qui inonde atteint ses voisins directs, et plus loin seulement par rattrapage.
- **Bornes ajoutées au plan 5** (restes de la revue du plan 4) : le cache des messages vus tient 65 536 clés en moins de 4 Mio ; les messages en avance d'époque sont plafonnés à 16 par liaison et dédoublonnés par clé et octets ; un relais envoie moins vite (250 par 10 s) que la limite de réception (300).

### Présence et silences dans un salon privé (plan 5)

- **Présence** : quand un salon en a besoin, le owner et les modérateurs en ligne signent toutes les 60 s une présence (salon, auteur, date ; 160 octets au plus, décodage strict). Elle n'est reçue que des liaisons de membres, vérifiée avant d'être relayée, et ne compte que 3 min.
- **« Moderator required »** : réglage du owner, désactivé par défaut pour un salon privé invisible. Activé, le salon ferme après 3 min sans présence. L'app de l'auteur refuse alors d'écrire et dit pourquoi ; rien n'est envoyé.
- **`/mute`** : le owner ou un modérateur réduit un membre au silence pour 12 h, par un changement signé de l'état du salon. Le owner n'est jamais réduit au silence. Les messages du membre ne sont ni affichés ni relayés (en direct, retenus ou par rattrapage). Ses messages MLS le sont toujours.
- **Remplacement d'un silence** : un seul par membre. Il part avec son membre, ou il est remplacé par un plus long, ou par un nouveau si l'ancien ne commence qu'après la fin du nouveau.
- **Limites assumées** :
  - la fin d'un silence vient de l'horloge du modérateur. Elle est contrôlée à l'horloge de l'auteur, puis de chaque receveur, qui n'y croit pas tant que le début est daté de plus de 5 min dans le futur. Les règles de l'état du salon, elles, ne lisent aucune horloge, pour donner le même résultat partout ;
  - un silence daté entièrement avant celui en cours (horloge d'un modérateur en retard de plus de 12 h) le remplace et le lève. Il retire aussi après coup, au rattrapage, les messages du membre datés dans ses 12 h ;
  - un silence daté en avance de 12 h au plus bloque un `/mute` honnête pendant au plus 12 h, et ce `/mute` sans effet ne dit rien à son auteur ;
  - la fermeture d'un salon est appliquée par l'app de l'auteur : un client modifié peut écrire dans un salon fermé, et les autres membres reçoivent son message ;
  - le changement qui active « Moderator required » compte comme une présence du owner, même reçu par rattrapage des jours plus tard : un membre en retard voit alors le salon ouvert jusqu'à 3 min sans personne.

### Salons publics et lobby

Depuis l'[ADR 0017](decisions/0017-lobby-liste-des-salons.md), le lobby n'est plus une discussion : c'est l'écran de la liste des salons, sans clé ni modérateurs, portée par chaque Akiba lancé. Formats et bornes : [ADR 0020](decisions/0020-salons-publics-et-liste.md), preuve de travail : [ADR 0019](decisions/0019-preuve-de-travail.md).

- **Pas de chiffrement de bout en bout** : n'importe qui peut entrer dans un salon public. Ses messages et ses opérations (sujet, rôles, bannissements, silences) sont signés en Ed25519. Les liaisons ne sont chiffrées que par Tor.
- **Service public** : renouvelé à chaque session, ouvert sans autorisation. Il porte la liste, les salons publics et les demandes d'entrée. Les liaisons de la liste et des demandes ne nomment personne ; celles d'un salon public prouvent l'identité des deux côtés, liée à l'adresse appelée, et un salon où l'on n'est pas ne répond rien.
- **Liste** : chaque entrée est signée par son owner, avec une preuve de travail de 3 s ; les présences (adresse de session, clé de contact) par le owner ou un modérateur qu'elle nomme. Fausse signature ou fausse preuve : la liaison est coupée. 30 jours, 3 entrées par owner, 2 000 en tout (au plafond, les entrées sans présence récente partent d'abord, celles des salons suivis ici, ou que ce nœud possède ou modère (publics ou privés visibles), en dernier), une présence relayée par 30 s au plus, « offline » après 3 min. Tout reste en mémoire.
- **Preuve de travail** : 0,2 s par message public, 3 s par entrée et par demande, 1 min par identité (une fois). Vérifiée avant tout relais, sans code machine fait d'une graine choisie par l'expéditeur.
- **Avant de relayer** : signature, preuve de travail, limite de débit et liste des bannis.
- **Messages d'un salon public** : texte seul, 300 caractères, ni fichier ni image au plan 5. Le salon n'est ouvert que si son owner ou un modérateur est en ligne (présence signée).
- **Contre le spam** : mode lent (5 messages par 10 s, un même texte refusé pendant 1 min), silence de 12 h chez chaque nœud au second dépassement en une heure, `/mute` signé du owner ou d'un modérateur, ban toujours décidé par un humain. L'app de l'auteur retient ce qui dépasserait et l'avertit.
- **Salon privé visible** : son identifiant de liste n'a aucun lien avec son groupe MLS. On y demande l'entrée par `/knock` : la demande est scellée (X25519 + ML-KEM) pour un responsable en ligne, avec preuve de travail ; un refus ne dit rien ; elle expire en 1 h. Entrer ne fait pas devenir contact.
- **Ce que voient les autres** : l'entrée montre le nom, le sujet, le owner et les modérateurs, et la présence leurs heures en ligne ; dans un salon public, chaque participant montre son pseudo, son adresse de session et sa présence.
- **Limites assumées** :
  - le silence automatique n'est pas identique partout : il dépend de ce que chaque nœud a reçu ;
  - un usurpateur de pseudo se distingue par l'empreinte seulement ;
  - des identités multiples peuvent remplir les 50 demandes d'un salon ou les 200 d'un nœud, ou les 64 places de liaisons publiques ;
  - `state.owner` n'est pas prouvé à un nouveau venu : un modérateur au client modifié qui garde un ancien KeyPackage du owner pourrait fabriquer un autre salon au nom de ce owner ;
  - un auteur qui signe deux opérations à la même place est départagé par l'empreinte, et un ancien owner peut défaire son propre `/owner` ou son abandon ;
  - un modérateur retiré reste nommé dans l'entrée jusqu'à sa republication, et un salon retiré de la liste y reste chez les autres jusqu'à 30 jours, « offline » (l'interrupteur le dit) ;
  - quand le créateur d'un salon public le quitte après `/owner`, son entrée n'est plus signée : le salon sort de la liste au bout de 30 jours au plus (ADR 0020) ;
  - les services public et privés d'un client montent et tombent ensemble : un contact pourrait rapprocher les deux adresses par leurs heures ;
  - une inondation d'entrées d'identités gratuites ne chasse pas les salons suivis ici, ni ceux que ce nœud possède ou modère, mais peut encore chasser les autres si ses entrées portent des présences (sans preuve de travail) : la preuve de chaque entrée (3 s, ADR 0019), soit quelques minutes à quelques heures de calcul pour remplir l'annuaire selon le nombre de cœurs, suffit. Un salon que ce nœud ne suit, ne possède ni ne modère, et dont le owner est absent, peut alors rester caché jusqu'à 30 jours. Une date jusqu'à 5 min en avance est acceptée et donne cet avantage à l'entrée dans une inondation. Après un redémarrage sous une telle inondation, le modérateur d'un salon privé listé n'annonce plus le salon avant la prochaine signature du owner. La part d'un même voisin n'est pas bornée ;
  - la liste des autres limites est dans l'ADR 0020.

### Messages éphémères et permanents

- **Éphémère** (mode par défaut) :
  - gardé en mémoire seulement, avec sa date d'envoi et sa durée (1 h, 4 h, 8 h, 12 h ou 24 h, 12 h par défaut, ADR 0016), et purgé à la fin de cette durée ;
  - la durée est dans le contenu signé (protocole version 4) : un relais qui la change casse la signature. Chaque nœud la ramène au maximum du salon pour sa propre copie ; un maximum abaissé raccourcit les messages gardés, un maximum relevé ne les rallonge pas. Un message des versions 1 à 3 relu garde 12 h. Les sessions n'acceptent que la version 4 ;
  - l'état d'un salon (`RoomState`) garde sa forme du plan 4 sous les versions 2 et 3, et prend la nouvelle sous la version 4. Un certificat de version 3 ne peut pas nommer un état qui porte une durée maximale réduite, un silence ou « Moderator required » (`RoomState::fits`) ;
  - les dates aberrantes sont refusées (plus de 5 min dans le futur, ou plus anciennes que leur durée). Entre deux contacts dont les horloges diffèrent de plus de 5 min, les éphémères de celui qui avance sont donc perdus. Celui qui les refuse le répond : le message est marqué « not delivered », et chacun est invité une fois à vérifier la date et l'heure de son ordinateur. Pour devenir contact, un écart de quelques jours est accepté, comme par Tor.
- **Permanent** : stocké chiffré dans la base locale, et synchronisé avec les pairs du salon.
  - **Place** : 200 Mo au plus de messages permanents par contact (taille scellée, sur cet ordinateur), en plus du débit (30 messages par 10 s et par session). Les nôtres ne sont pas limités. Au-delà, les messages permanents du contact sont refusés et ne sont pas renvoyés (chez lui, « not delivered » au plus tard à la fin de la session) ; les éphémères passent toujours. Les deux écrans le disent : « This conversation reached 200 MB. Erase it to receive permanent messages again. » d'un côté, « {name} has no room left for your permanent messages. » de l'autre. Une suppression reçue avant son message prend de la place comme lui.
  - **Effacer la conversation** (bouton « Erase » ou `/clear`, après une question) efface la copie de cet ordinateur, messages en attente compris, par lots de 1 000 ; un effacement interrompu se termine au démarrage suivant. Le contact garde la sienne : « Your copy is erased on this computer. {name} keeps theirs. » Le fichier `profile.redb` est compacté à l'ouverture suivante, ce qui rend la place et réécrit les pages libérées.
- **Signature interne de l'auteur** sur chaque message, pour que l'historique retransmis par un autre membre ne puisse pas être falsifié.
- **Clés MLS** :
  - le renouvellement ne change pas avec les durées de 1 h à 24 h (plan 5) : un salon change d'époque au moins toutes les 6 h quand au moins deux membres sont en ligne et liés (un membre seul ne renouvelle rien), et une conversation renouvelle ses clés toutes les 6 h quand les deux personnes sont en ligne. Les clés d'un message ne suivent donc pas sa durée ;
  - dans un salon, pour qu'un message arrivé en retard s'ouvre encore, jusqu'à 1 000 clés de messages sautés sont gardées par auteur et par époque, et un message peut avoir jusqu'à 1 000 d'avance. L'époque précédente est gardée aussi : ces clés restent donc dans l'état du groupe, en mémoire et sur le disque (chiffré avec la clé du profil), jusqu'au deuxième changement d'époque, soit environ 12 h au pire quand au moins deux membres sont en ligne et liés. Un membre seul ou hors ligne les garde jusqu'à ce que les renouvellements reprennent avec un autre membre. Ainsi les clés d'un message de 1 h pas encore ouvert peuvent lui survivre ;
  - **limite assumée** : un membre peut imposer jusqu'à 1 000 dérivations de clé (HKDF) par faux message numéroté loin en avant, sans que sa liaison soit coupée. Le coût en calcul est borné, et ni l'authentification ni la protection contre le rejeu ne changent ;
  - **coût** : avec 1 000 clés sautées, l'état du groupe enregistré grossit d'environ 200 Ko par auteur et par époque ; un enregistrement est borné à 16 Mio ;
  - dans une conversation, un contact ne peut pas repousser ce renouvellement en envoyant ses propres commits l'un après l'autre : au-delà de 20 commits par 10 min, la session est coupée, et si les siens retiennent le nôtre plus de 60 s, elle est coupée aussi, comme avec un contact qui ne répond plus. Un contact au client modifié peut toujours empêcher le renouvellement en ne répondant pas : la session ne dure alors jamais plus d'une minute ;
  - les messages permanents sont rechiffrés avec la clé du profil dès leur réception ;
  - les anciennes clés d'époque sont donc supprimées, et un message éphémère enregistré sur le réseau ne peut plus être déchiffré.
- **Aucune file d'attente des messages** (plan 5) : écrire à un contact hors ligne est refusé, la saisie est grisée, rien n'est signé ni écrit. Un message parti mais jamais accusé est marqué « not delivered » et n'est pas renvoyé. Seules les suppressions pour tous et les invitations de salon restent en file. À la montée de version, les messages laissés en file par l'ancienne version sont retirés, de la file et de l'historique.
  - **Limite assumée** : un message dont seul l'accusé s'est perdu reste « not delivered » bien qu'il soit arrivé.
- Aucun contenu dans les journaux (logs).
- **Suppression d'un message permanent** (« Delete for everyone ») : seulement nos propres messages. La suppression est signée par l'auteur, gardée jusqu'à ce que le contact l'accuse, et renvoyée à chaque session d'ici là. Un contact ne peut supprimer que ses propres messages : toute autre suppression reçue est ignorée.
  - **Limite assumée**, dite à l'écran : « Akiba removes it on both sides. A modified app could keep it. »
  - L'ancien enregistrement scellé reste dans des pages libérées de `profile.redb` jusqu'à leur réutilisation (copie sur écriture), chiffré avec la clé du profil. Seul l'effacement d'une conversation demande un compactage.
- **Suppression d'un contact** : ses enregistrements (contact, clés de la conversation) sont effacés du profil, et ses messages éphémères oubliés de la mémoire. Les messages permanents restent, sauf si la personne choisit « Remove {name} and erase the messages » : la conversation est alors effacée comme plus haut, compactage compris. Sinon, rien ne repart si le contact est ajouté de nouveau, et des copies scellées des enregistrements effacés restent dans des pages libérées jusqu'à leur réutilisation.

### Médias

- **Envoi** : l'image est décodée puis ré-encodée, ce qui supprime les données EXIF, XMP, IPTC, les profils ICC, les vignettes et le GPS. Elle reçoit un nom aléatoire.
- **Diffusion** : l'image est annoncée dans le salon, puis chacun la télécharge à la demande (ADR 0006). Chiffrée, et seulement dans les salons privés et les conversations privées : les salons publics n'acceptent que du texte (ADR 0016 ; les images y sont prévues au plan 6, ADR 0017).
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
- Empreintes SHA-256 des binaires transmises à la main (plus d'annonce de version signée, ADR 0017). Pas de mise à jour automatique.

## Hors périmètre

- **Aspects légaux** : projet personnel.
- **Revue de sécurité externe** : obligatoire avant toute ouverture à des inconnus, et recommandée avant tout usage pour des échanges sensibles.
