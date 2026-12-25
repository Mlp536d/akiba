# 0003 - Chiffrement de groupe : MLS avec la suite hybride X-Wing

- **Date** : 18/12/2026, mise à jour le 19/12/2026 après le spike MLS, au plan 2 (conversations à deux), puis au plan 3 (salons, tâche 10)
- **Statut** : acceptée (conception validée le 18/12/2026). Le spike de la phase 0 ([rapport](../spikes/mls.md)) confirme la suite X-Wing, la validation par un simple membre, le refus d'un commit non autorisé et la règle de départage.

## Contexte

Il faut un chiffrement de groupe post-quantique, sans serveur. D'après le benchmark, aucune messagerie comparée n'offre de groupes post-quantiques. MLS (RFC 9420) est le standard du chiffrement de groupe :

- coût en log(n) pour les ajouts et les retraits de membres ;
- confidentialité persistante (forward secrecy) ;
- guérison après compromission.

OpenMLS propose une suite X-Wing (X25519 + ML-KEM-768, code 0x004D). Elle est expérimentale et n'a pas de numéro IANA, mais convient à un déploiement fermé où tous les clients utilisent OpenMLS, ce qui est notre cas.

## Décision

- **Salons privés et conversations privées** : OpenMLS avec la suite X-Wing (`MLS_256_XWING_CHACHA20POLY1305_SHA256_Ed25519`, 0x004D, fonctionnalité `draft-ietf-mls-pq-ciphersuites`). Une conversation privée est un groupe MLS de 2. Bibliothèque : [ADR 0008](0008-bibliotheque-ml-kem-libcrux.md).
- **Salons publics et lobby** : pas de MLS, puisque n'importe qui peut y entrer. Messages signés en Ed25519.
- **Demandes de contact** : HPKE avec la même suite hybride.
- **Signature interne de l'auteur** sur chaque message (identifiant du salon, du message, date, mode, empreinte du contenu), pour qu'un message retransmis (rattrapage, historique) ne puisse pas être falsifié par celui qui le relaie.
- **Qui modifie le groupe** :
  - seuls le owner et les modérateurs **proposent** d'ajouter, d'exclure ou de bannir quelqu'un d'autre ;
  - **n'importe quel membre valide** une proposition autorisée, un départ (`/part`) ou le renouvellement de ses propres clés ;
  - chaque membre renouvelle ses clés assez souvent pour que les clés d'un message éphémère disparaissent dans les 12 h ;
  - dans une conversation privée, les deux contacts ont les mêmes droits.
- **Comment la règle s'applique** (spike du 19/12/2026) :
  - les rôles (owner, modérateurs et leur date de nomination) sont une donnée applicative, pas une extension MLS. Tous les membres doivent pourtant avoir la même table des rôles (le spike en partageait une seule entre tous, ce qui masquait la question) : un changement de rôle doit donc être lié à une époque, par exemple par une proposition de contexte de groupe réservée au owner, ce qui demanderait d'assouplir le refus des `GroupContextExtensions`. **Plan 3** : c'est fait, l'état du salon vit dans le contexte de groupe et tout changement est un commit `GroupContextExtensions` vérifié ([ADR 0014](0014-etat-et-branches-des-salons.md)). Sinon deux membres peuvent appliquer la règle ou le départage avec des rôles différents, et le groupe se scinder pour de bon, puisqu'OpenMLS ne sait pas revenir sur un commit appliqué ;
  - chaque membre vérifie une proposition isolée avant de la ranger, et un commit reçu **avant de l'appliquer** : `process_message` rend un commit préparé (`StagedCommit`), dont `queued_proposals()` donne chaque proposition avec son auteur (`sender()`), qu'elle soit dans le commit ou référencée. La règle porte sur l'auteur de la proposition, pas sur celui qui valide ;
  - **continuité de l'identité** : les rôles suivent l'identité, donc une nouvelle feuille (proposition `Update`, ou chemin de mise à jour d'un commit, `update_path_leaf_node()`) doit garder l'identité de la feuille qu'elle remplace, et un ajout doit apporter une identité qui n'est ni dans le groupe ni dans la table des rôles. OpenMLS ne le vérifie pas : le spike montre qu'un membre peut se renommer « kenji » et hériter ainsi des droits du owner chez qui n'applique pas cette vérification. Les credentials à contrôler sont ceux que liste `StagedCommit::credentials_to_verify()` ;
  - celui qui rejoint par un Welcome vérifie aussi que l'arbre reçu ne porte pas deux fois la même identité : le spike ne contrôle les doublons qu'au commit d'ajout, chez les membres déjà présents ;
  - avec cette règle d'ajout, un ancien owner ou modérateur ne peut pas être rajouté, puisque son identité reste dans la table des rôles. **Plan 3** : un membre qui sort quitte aussi la table des rôles ; rajouté plus tard, il revient simple membre ([ADR 0014](0014-etat-et-branches-des-salons.md)) ;
  - un départ se reconnaît à l'index de feuille (la feuille retirée est celle de l'auteur de la proposition), jamais à l'identité ;
  - refuser = ne pas appliquer le commit préparé. Le groupe reste à son époque, sans nouvelle entrée dans le stockage ; seul le cliquet de l'expéditeur avance (l'entrée des secrets de messages est réécrite, puisque le commit a été déchiffré). Un commit qui référence une proposition refusée ne peut même pas être traité ;
  - tout type de proposition non prévu par la règle est refusé.
- **Ordre** : si deux validations arrivent pour la même époque, tous gardent celle du owner, puis celle du modérateur nommé le plus tôt, puis, entre simples membres, celle dont l'empreinte (SHA-256 des octets du commit) est la plus petite. L'auteur de la validation écartée la propose à nouveau.
  - Chaque membre, y compris l'auteur d'un commit, attend une fenêtre de collecte avant d'appliquer un commit de l'époque, puis applique le gagnant. Le commit écarté est simplement abandonné : chez son auteur, appliquer le gagnant efface son commit en attente (`pending_commit()` revient à vide, et l'état du groupe stocké redevient celui d'un membre qui n'a rien validé) ; une copie arrivée en retard est refusée par OpenMLS (mauvaise époque) sans toucher au stockage.
  - La durée de la fenêtre et la reprise d'un membre qui aurait appliqué le mauvais commit sont fixées ci-dessous pour les conversations à 2 (plan 2), et au plan 3 pour les salons ([ADR 0014](0014-etat-et-branches-des-salons.md)) : fenêtre de 10 s, chaîne de certificats signés, choix de la même branche partout, retour du perdant par un commit externe qui remplace sa propre feuille.
- **Conversations à deux** (plan 2, `crates/akiba-mls`, `dm.rs` et `epoch.rs`) :
  - configuration du groupe : suite X-Wing, messages toujours chiffrés (`PURE_CIPHERTEXT_WIRE_FORMAT_POLICY`), bourrage à un multiple de 1 024 octets (`padding_size = 1024`) pour que la longueur d'un message ne trahisse pas celle du texte, secrets de la seule époque précédente gardés (`max_past_epochs = 1`) pour les messages partis juste avant un commit, arbre dans le Welcome, identifiant de groupe aléatoire de 32 octets ;
  - seule proposition admise : le renouvellement de ses propres clés (`Update`), toujours sous forme de commit (`self_update`). Une proposition isolée, un ajout, un retrait, un changement de contexte, un expéditeur extérieur au groupe et tout type inconnu sont refusés ;
  - **fenêtre de collecte de 5 s** à partir du premier commit vu pour une époque (le sien compris), puis départage par la plus petite empreinte SHA-256. Un commit seul n'est appliqué par son auteur qu'après l'accusé de réception de l'autre ; le perdant d'un départage renouvelle ses clés à l'époque suivante ;
  - **abandon au bout de 60 s** d'un commit resté sans accusé ni commit de l'autre : la session se ferme, et l'échange `Sync` de la session suivante tranche (appliquer son commit si l'autre l'a déjà appliqué, l'effacer et recommencer si l'autre ne l'a pas reçu, l'effacer des deux côtés si les deux attendent, un seul recommençant) ;
  - **reprise d'une branche divergente en recréant le groupe à 2** (identifiants de groupe différents, même époque mais derniers commits différents, écart de plus d'une époque, ou époque suivante sur un autre commit) : l'initiateur est celui dont la clé d'identité est la plus petite (comparaison des octets). Le mécanisme `fork-resolution` d'OpenMLS, jamais essayé, n'est pas retenu ;
  - **renouvellement des clés toutes les 6 h** quand les deux contacts sont en ligne (et aussitôt si l'horloge recule), ce qui tient la limite de 12 h des messages éphémères ;
  - une copie en retard d'un commit (époque déjà passée) est refusée avant tout déchiffrement, donc sans trace dans l'état du groupe ;
  - une panique d'OpenMLS rend le groupe inutilisable jusqu'à sa recréation, et il n'est plus jamais sauvegardé : la dernière sauvegarde reste la référence.
- Aucune primitive crypto maison.

## Mesures du spike (Windows, AMD Ryzen 7 5800X)

- Commit d'ajout d'un membre à un salon de 100 : 126 Kio quand l'arbre est presque vide (juste après une création en bloc), 21 Kio quand chaque membre a renouvelé ses clés une fois. Création d'un salon de 100 en un seul commit : 268 Kio. Critère « sous 1 Mo » atteint.
- Welcome d'un nouveau membre à 100 : 147 à 261 Kio, car il porte tout l'arbre. KeyPackage : 2,6 Kio.
- Message de 1 Kio : 1 170 octets. Traitement d'un commit à 100 membres : 4,6 à 6,4 ms (médianes) ; adhésion : 12 à 19 ms.
- HPKE X-Wing de 2 Kio : environ 0,13 ms au chiffrement comme au déchiffrement, 1 120 octets de surcoût KEM.

## Conséquences

- L'authentification reste en Ed25519, donc non post-quantique. Acceptable : la casser demande un ordinateur quantique pendant l'échange.
- Le plan 2 prend la clé publique Ed25519 du membre comme identité (le spike utilisait le pseudo), c'est-à-dire la `signature_key` de sa feuille, ou bien vérifie sur chaque feuille reçue que le credential est égal à cette `signature_key` : OpenMLS ne lie pas les octets du credential à la `signature_key`, et un invité par phrase fournit lui-même sa KeyPackage. Changer de clé de signature (`self_update_with_new_signer`) change alors l'identité : **refusé dans le MVP** (le plan 2 prend la clé de la feuille comme identité et refuse toute feuille qui en change). Une rotation de l'identité demandera sa propre règle.
- Les tests couvrent les validations simultanées et la validation par un simple membre (scénarios du spike à reprendre au plan 2).
- Un numéro de version de protocole dans chaque message permettra de migrer vers la suite que l'IETF finira par standardiser. OpenMLS 0.10 ajoute au fournisseur libcrux les suites hybrides du brouillon `draft-ietf-mls-pq-ciphersuites` (ML-KEM-768 + X25519, codes provisoires 0x004E et 0x004F) : cible de migration quand le brouillon sera publié.
- Les messages applicatifs ne sont pas bourrés par défaut (`padding_size` à 0) : leur longueur se voit. Le plan 2 fixe le bourrage à 1 024 octets pour les conversations à deux.
- Renouveler régulièrement les clés garde aussi les commits petits (arbre plein).
