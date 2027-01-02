# 0020 - Salons publics, liste des salons et demandes d'entrée

- **Date** : 02/01/2027 (plan 5, tâche 18 ; code des tâches 8 à 17)
- **Statut** : acceptée.
- **Complète** : l'[ADR 0016](0016-regles-des-espaces-et-anti-spam.md), l'[ADR 0017](0017-lobby-liste-des-salons.md), l'[ADR 0010](0010-mesh-gossip-maison.md), l'[ADR 0011](0011-services-onion.md) et l'[ADR 0019](0019-preuve-de-travail.md) (preuve de travail).
- **Précise** les décisions 14 à 20 du plan 5, telles que le code les applique. Les écarts avec le plan sont dits à leur endroit.

## Contexte

L'ADR 0017 remplace le lobby de discussion par la liste des salons, portée par chaque Akiba lancé, sans serveur, sans clé du owner du lobby et sans nœud d'amorçage. Il faut des formats, des bornes et des règles pour la liste, les salons publics et les demandes d'entrée, tous ouverts à des inconnus.

## Décision

### 1. La liste des salons (décision 14)

Deux objets signés, à format strict (taille, version d'abord, aucun octet en trop), versions 4 à la version courante.

| Objet | Signé par | Contenu | Bornes |
|---|---|---|---|
| `Listing` | le owner, preuve de travail `Request` (3 s, ADR 0019) | identifiant, sel, sorte (public ou privé visible), nom, sujet, owner, pseudo du owner, 32 modérateurs au plus, date | 2 304 octets |
| `Beacon` | le owner ou un modérateur nommé dans le `Listing`, sans preuve de travail | identifiant, auteur, date, adresse publique de la session, clé de contact X-Wing de la session (1 216 octets), nombre de présents (public seulement) | 1 536 octets |

- `ListingId` = SHA-256 (longueur et domaine `akiba/listing-id/v1`, clé d'identité du owner, sel de 32 octets). **Écart** : le plan disait 32 octets tirés au hasard. Dérivé du owner, un identifiant ne peut pas être repris par un autre : un `Listing` au même identifiant est forcément du même owner.
- Le owner signe son entrée à chaque session, à chaque changement (sujet, modérateurs) et à nouveau après 7 jours, avec au moins 10 min entre deux preuves pour une même entrée. Une entrée est gardée **30 jours** après sa date de signature, et une plus ancienne que celle connue est ignorée.
- Bornes par nœud : **3 entrées par owner, 2 000 en tout** (au plafond partent d'abord les entrées sans présence récente, puis celles qui en ont une, puis celles des salons suivis ici, ou que ce nœud possède ou modère (publics ou privés visibles) ; à rang égal, la signature la plus ancienne, une date dans le futur comptant pour maintenant ; l'entrée d'un de ces salons entre toujours à la place d'une autre). Une présence de salon (`Beacon`) toutes les **30 s** au plus par auteur et par salon est relayée, et seulement si elle est plus récente ; l'auteur l'envoie toutes les 60 s. Un salon est « online » si une présence date de moins de **3 min**. Une entrée garde 8 annonceurs au plus, le owner toujours : environ 25 Mo pour la liste entière.
- Tout est en mémoire. La liste se réapprend des voisins à chaque lancement. `/list` et l'écran du lobby la trient par nom ; « Hide » masque une entrée sur cet ordinateur pour la session, sans cesser de la relayer.
- Aucun retrait signé : un salon effacé ou retiré de la liste reste chez les autres jusqu'à 30 jours, « offline », et un ancien `Listing` rejoué est pris tant qu'un plus récent n'est pas arrivé.

### 2. Les liaisons de la liste (décision 15)

- Chaque nœud se lie à **6 pairs** de la liste (12 liaisons au plus), avec la rotation du plan 4 (15 min). Les liaisons de la liste sont **anonymes** : l'ouverture dit « Directory », aucune identité n'est présentée, seule l'adresse publique de la session se voit.
- Les pairs sont appris des `Beacon`, de `PeersWanted` et `Peers` (16 adresses au plus), d'un contact (`LobbyPeers` sur la liaison privée, une fois par session de contact, 8 adresses au plus, la sienne d'abord) ou d'une adresse collée (« Copy lobby address », « Paste address »). 256 candidats au plus ; une même source (une entrée, une réponse, un contact relayé) ne donne que 2 des 6 voisins.
- Une liaison qui fait passer une fausse signature ou une fausse preuve est coupée. 200 trames par 10 s au plus.
- Une liste reçue n'est jamais envoyée à un non-contact comme adresse de lobby.

### 3. Le service public et les trames (décisions 15 et 18)

- Le **service public** est renouvelé à chaque session et ouvert sans autorisation client (ADR 0011). Rien n'est chiffré au-delà de Tor sur ses liaisons : ce qu'elles portent est public.
- L'ouverture, en clair, dit l'usage : `Directory`, `Room(listing)` ou `Request`. Les liaisons `Directory` et `Request` ne nomment personne. Sur une liaison `Room`, chaque côté envoie son identité puis signe une preuve (domaine `akiba/public/room/v1`) qui couvre les deux ouvertures et l'adresse appelée ; le côté appelé ferme sans un mot une ouverture pour un salon où il n'est pas.
- Bornes : trame de 16 Kio au plus ; 300 trames et 100 messages par 10 s sur une liaison, sinon elle est coupée ; 32 appelants au plus en ouverture, 64 liaisons publiques au plus ; une liaison muette 3 min est coupée.

### 4. Les salons publics (décisions 16 à 19)

- Un salon public prend son identifiant de salon de son entrée : `RoomId::public(listing)` = SHA-256 (`akiba/public/v1` || identifiant). On y entre par l'entrée (`/join #nom [empreinte]` ou « Join »). 20 salons publics suivis au plus.
- **État** : une suite d'opérations signées `PublicOp { room, seq, prev, op, author, at }` (2 048 octets au plus, domaine `akiba/public/op/v1`), chacune vérifiée par `RoomState::apply` sur l'état `prev`. Seuls le owner et les modérateurs en écrivent. Pas de liste de membres. 4 096 opérations au plus ; au-delà, l'état est figé, sans instantané.
- **Deux branches** : le rang d'une opération est le moins bon du rang de son auteur à l'embranchement et dans son propre état `prev` (owner, puis modérateur le plus ancien) ; la branche gardée est celle qui a le meilleur rang, puis la plus petite empreinte de sa première opération. Seul le owner retire, bannit ou réduit au silence un modérateur, donc sa branche gagne toujours. Une opération au `prev` inconnu est refusée ; une opération écartée est proposée à nouveau par son auteur si elle vaut encore. **Écart** : le plan comparait les opérations une à une au même `seq`.
- **Messages** : texte seul, 300 caractères, signés, avec une preuve de travail `Message` (0,2 s, ADR 0019). Une preuve du profil est exigée de l'auteur. Éphémères sur 24 h au plus, permanents rattrapés selon le plan 3. Aucune suppression. Bornes en mémoire : 50 éphémères par auteur, 5 000 par salon (au-delà, on retire chez l'auteur qui en a le plus).
- **Présences** : `Attendance` signée (pseudo, adresse publique, clé de contact, preuve du profil) toutes les **5 min**, expirée après 12 min, 1 024 au plus. Elles donnent le nombre affiché au lobby. Les présences du owner et des modérateurs (toutes les 60 s, plan 5 partie A) tiennent le salon ouvert : sans owner ni modérateur en ligne, personne n'y écrit.
- Le rattrapage sert la preuve du profil de l'auteur avec le message ; le lecteur la vérifie avant de garder.

### 5. Les salons privés visibles et les demandes d'entrée

- Le réglage « Listed » (`/create -listed #nom`) ajoute au salon un `ListingId` sans lien avec son groupe MLS, scellé dans son état (le sel reste sur le disque du owner, effacé quand la liste est coupée). La liste montre le nom, le sujet, le owner et les modérateurs : **jamais un membre, ni leur nombre, ni l'identifiant du groupe**. Le sujet de gossip d'un salon privé ne passe par aucune liaison publique.
- `/knock #nom [empreinte]` ou « Ask to join » envoie une demande `Knock` scellée avec HPKE (X25519 + ML-KEM) pour la clé de contact de la présence d'un owner ou d'un modérateur : salon, identité, pseudo, KeyPackage lié à ce salon, adresse et clé de réponse à usage unique, date, preuve du profil et preuve de travail `Request` (3 s). 8 Kio au plus.
- Réponse : `/admit pseudo` ou `/deny pseudo` (ou le menu de la demande). Un refus ne dit rien au demandeur. Une demande expire au plus tard 1 h après sa date. Le corps admis est découpé en morceaux (10 Kio au plus chacun).
- Bornes chez celui qui reçoit : 50 demandes en attente par salon, 200 en tout, 3 demandes par salon et par personne en 1 h, une seule affichée par personne et par salon ; chez le demandeur : 8 demandes en attente. Une demande est ouverte en essayant les clés de ses salons : jusqu'à 1 + 8 décapsulations HPKE par corps reçu.
- Celui qui entre vérifie que le salon reçu est listé sous l'entrée frappée et que son owner est celui de l'entrée. Entrer par une demande ne fait pas devenir contact.

### 6. Les paliers contre le spam (décision 20)

Chaque nœud compte, par salon public et par auteur, les **dates signées** des messages, comme un ensemble qui ne dépend pas de l'ordre d'arrivée (**écart** : le plan comptait à l'arrivée).

1. **Mode lent** : 5 messages par 10 s. Au sixième, refusé ; un même texte deux fois en 1 min (date signée) est refusé sans silence. L'app de l'auteur retient ce qui dépasserait (marge de 2 s) et l'avertit : « Slow down: you'll be muted for 12 h if this continues ».
2. **Silence automatique** : un second dépassement en 1 h réduit l'auteur au silence 12 h chez ce nœud. Seuls les dépassements comptent. Le nœud propose alors un ban une fois aux modérateurs ; le cœur ne bannit jamais seul.
3. **`/mute`** : le owner ou un modérateur signe une opération de silence de 12 h.
4. **`/ban`** : à vie, toujours décidé par un humain.

Un message signé depuis plus de 5 min (ou daté en avance) n'est pas compté en direct : il n'est pas relayé. Au-delà de 5 arrivées par 10 s, un nœud ne relaie pas, sans le compter pour le silence. Au plus 1 024 auteurs suivis par salon, 128 dates signées gardées par auteur. `/ignore` ne relaie plus les messages de la personne dans les salons publics.

## Fiche après /owner

Seul le owner du moment (`state.owner`) publie l'entrée d'un salon listé.

- Après `/owner`, l'ancien owner cesse de publier et efface son sel ; les modérateurs ne publient rien à sa place.
- `/admit` refuse avec `NotListedByOwner`, avant l'ajout MLS, tant que l'entrée n'est pas celle du owner du moment.
- Le salon reste « offline » dans la liste jusqu'à ce que le nouveau owner le remette sur « Listed » : il obtient alors un **nouvel identifiant**. Chez lui, l'interrupteur « Listed in the lobby » montre « off » tant qu'il ne le liste pas lui-même : un clic suffit.

Courses acceptées, rares, et réparées en remettant le salon sur « Listed » sauf la première :

- un `/owner` validé juste avant un ajout `/admit` en cours peut laisser un membre fantôme, jusqu'à un `/kick` ;
- si le transfert est ensuite perdu au choix d'une branche, le sel est effacé pour de bon ;
- un commit « Listed(None) » perdu laisse le salon listé dans son état, sel effacé ;
- un modérateur dont l'entrée a été chassée de son répertoire répond `NotListedByOwner` à tort.

### Salons publics

La clé de celui qui a créé l'entrée est la seule à pouvoir la signer : le salon garde la même entrée après `/owner`.

- Tant qu'il suit le salon, le créateur signe l'entrée, qui nomme alors le nouveau owner. Il n'envoie de présence que s'il est encore owner ou modérateur du salon.
- Un ancien owner ne peut quitter le salon (`HandoverPending`) qu'une fois le transfert détenu par un pair (tête de sa chaîne, comparée toutes les 60 s, ou opération d'un autre signée à la suite) et, pour le créateur, l'entrée à jour signée.
- Une fois parti, il n'annonce, ne signe et ne publie plus rien pour ce salon. L'entrée, plus jamais signée, reste jusqu'à 30 jours après sa dernière signature, sans les changements de sujet ni de modérateurs faits ensuite ; le nouveau owner ne peut pas relister le salon sous cet identifiant.

## Mesures du banc

Banc simulé (`akiba-core/tests/public_bench.rs`, 7 tests, dont trois à 2 000 nœuds lancés en `--release` en CI). Bornes : livraison d'au moins 99,9 %, p95 sous 10 s, liste sous 60 s, 0 identifiant de salon privé vu dehors.

| Cas, 2 000 nœuds | Mesure |
|---|---|
| Salon public de 2 000 | livré à 100 %, p95 5,60 s, max 6,93 s, 7,44 copies par nœud |
| Une entrée jusqu'à 2 000 nœuds | 6,31 s |
| Salon privé invisible | 100 %, p95 3,47 s, 0 identifiant vu dehors |
| Salon privé visible | 100 %, p95 3,19 s, 0 identifiant vu dehors |
| Inondation publique (300 messages à 6 voisins) | à deux sauts, 5 pris et 5 relayés au plus par 10 s |
| 20 salons publics et 40 privés | p95 public 3,05 s, privé 2,48 s, liste 11,10 s, 0 identifiant vu dehors |

Le banc ne modélise pas les absents, les limites par liaison, le rattrapage, les pauses du runtime ni la rotation des liaisons entrantes de la liste ; ses liaisons gardent l'ordre (dans le désordre, l'inondation passe à 13 pris et 5 relayés à deux sauts). Il ne prouve pas le routage du runtime : les tests `a_directory_link_never_carries_a_private_room_id` et `a_listed_room_listing_shows_no_member_nor_count_nor_group_id` le font.

## Limites acceptées

- Le silence automatique n'est pas identique partout.
- Une inondation d'entrées d'identités gratuites peut encore cacher des salons. Les entrées des salons suivis ici, ou que ce nœud possède ou modère, ne quittent jamais l'annuaire à cause d'elle. Les autres peuvent être chassées par une inondation dont les entrées portent des présences, qui ne coûtent aucune preuve de travail : des identités gratuites et la preuve de chaque entrée suffisent (3 s d'un cœur, ADR 0019 ; pour 2 000 entrées, environ 1 h 40 sur un cœur, ou une douzaine de minutes sur 8). Un salon dont le owner est absent et que ce nœud ne suit, ne possède ni ne modère peut alors lui rester caché jusqu'à 30 jours. Une entrée peut être datée jusqu'à 5 min en avance : elle compte comme signée maintenant, puis à sa date, et passe ainsi devant des entrées honnêtes signées jusqu'à 5 min après elle. Exception : après un redémarrage, le modérateur d'un salon privé listé ne garde pas l'entrée de son owner ; si son annuaire est plein d'une inondation plus récente, il ne la reprend, et n'annonce le salon, qu'à la prochaine signature du owner ou quand l'inondation passe. La part d'un même voisin dans l'annuaire n'est toujours pas bornée.
- Un modérateur se voit en ligne (présences), comme un owner.
- Un usurpateur de pseudo se distingue par l'empreinte seulement. Deux entrées de même nom et de même empreinte (4 octets) sont départagées à l'écran du lobby par 16 chiffres de la clé du owner ; deux entrées de même nom d'un même owner ne se distinguent pas.
- Les plafonds de 50 demandes par salon et 200 en tout peuvent être remplis par des identités multiples (chacune coûte 1 min de calcul).
- `state.owner` n'est pas prouvé à un nouveau venu : un modérateur au client modifié, qui garde un ancien KeyPackage du owner, pourrait fabriquer un autre salon au nom de ce owner.
- Un modérateur retiré reste dans l'entrée jusqu'à ce que le owner la republie.
- Un auteur qui signe deux opérations à la même place est départagé par l'empreinte ; un ancien owner peut toujours défaire son propre `/owner` ou son abandon.
- Au-delà de 128 dates gardées par auteur, une inondation fabriquée peut échapper au silence automatique (sa portée reste bornée) ; un auteur qui antidate évite le silence mais ne touche que ses voisins directs ; un spammeur évincé des 1 024 auteurs suivis repart de zéro ; `/kick` n'efface pas les éphémères (un ban ou un `/mute` le fait).
- Un plafond global de 50 000 messages en mémoire refuse sans évincer (il faudrait environ 1 000 identités et 17 h de calcul).
- Les services public et privés d'un même client montent et tombent ensemble : un contact pourrait rapprocher les deux adresses par leurs heures.
- Un inconnu peut garder les 64 places de liaisons publiques avec une trame toutes les 3 min ; le compte de débit d'une liaison repart à chaque reconnexion.
- L'identité du serveur d'une liaison de salon n'est pas rapprochée de sa présence ; aucune liaison sortante muette de la liste n'est coupée avant la rotation de 15 min.
- Les salons publics ne proposent pas les membres par leur nom : une commande n'atteint qu'un auteur entendu dans la session (les 1 000 premiers), nommé par son nom de contact, le pseudo du owner ou `#empreinte`.
- Le owner d'un salon public sans personne à qui le transmettre ne peut pas le quitter.

## Conséquences

- Les salons publics et la liste portent la **version 4** du protocole (`SESSION_VERSIONS = 4..=4`) : les nouvelles trames n'ont pas de numéro à part. **Les versions d'Akiba de la partie A et de la partie B sont incompatibles** (nouveau message `LobbyPeers` sous la version 4) : tout le monde passe à la nouvelle version en même temps.
- Les salons publics suivis et leurs opérations sont des enregistrements scellés ; rien de la liste, des présences ni des demandes n'est écrit sur disque (sauf le sel d'un salon listé et les entrées gardées avec un salon suivi, scellés).
- Le modèle de menaces est dans [Sécurité](../securite.md) (« Salons publics et lobby »).
- Les demandes de contact venues d'un salon et les contacts autorisés restent à la partie C.
