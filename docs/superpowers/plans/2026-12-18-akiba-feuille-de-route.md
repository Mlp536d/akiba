# Akiba - feuille de route des plans d'implémentation

**Conception** : [2026-12-18-akiba-conception.md](../specs/2026-12-18-akiba-conception.md) (validée le 18/12/2026). **Suivi** : [plan de réalisation](../../plan-realisation.md).

La conception couvre plusieurs sous-systèmes indépendants (Tor, crypto de groupe, stockage, mesh, interface, médias, capacité). Un seul plan pour tout serait une transcription du programme, et ses dernières tâches reposeraient sur des interfaces que les spikes peuvent encore changer. D'où un plan par phase, chacun livrant un logiciel testable à lui seul (mon choix).

## Plans

| Plan | Phase | Contenu | Dépend de | État |
|---|---|---|---|---|
| [0 - Spikes](2026-12-18-akiba-plan-0-spikes.md) | 0 | Tor (arti), MLS X-Wing, interface Slint | - | Exécuté le 19/12/2026 (sous Windows), fusionné |
| [1 - Socle](2026-12-18-akiba-plan-1-socle.md) | 1 | Workspace, CI, identité, format des messages, base chiffrée, profil, éphémère 12 h, journal permanent | - | Exécuté, fusionné le 19/12/2026 |
| [2 - Contacts](2026-12-19-akiba-plan-2-contacts.md) | 2 | Abstraction Tor, services onion, phrase de contact, conversations privées, premiers écrans | 0 (Tor, MLS, liste de vérifications Slint du porteur), 1 | Exécuté sous Windows et fusionné le 23/12/2026 (`f34a261`, CI verte sur les 3 OS), sauf une partie de la tâche 19 (ponts) |
| [3 - Salons privés](2026-12-23-akiba-plan-3-salons.md) | 3 | Compléments des conversations (place disque, effacement, choix de Tor au premier lancement), rôles, invitations, sanctions, réglages du owner, ordre des validations MLS, reprise d'un salon scindé, rattrapage entre deux membres | 2 | Exécuté sous Windows du 23 au 24/12/2026, fusionné dans `main` le 25/12/2026 |
| [4 - Mesh](2026-12-25-akiba-plan-4-mesh.md) | 4 | Restes du plan 3, gossip à 6 voisins, relais des messages en direct, vérifications avant relais, rattrapage à plus de deux, banc simulé | 3 | Exécuté le 25/12/2026, fusionné dans `main` le 26/12/2026 (PR 8) |
| [5 - Lobby](2026-12-26-akiba-plan-5-lobby.md) | 5 | En trois parties, une PR chacune : (A) règles de l'ADR 0016 dans le code déjà écrit ; (B) liste des salons (le lobby), salons publics, salons privés visibles et `/knock`, preuve de travail, paliers contre le spam ; (C) demandes de contact, contacts autorisés pour la session ([ADR 0017](../../decisions/0017-lobby-liste-des-salons.md)) | 4 | Rédigé le 26/12/2026, décisions du porteur intégrées. Partie A exécutée le 26/12/2026 sur `plan-5a-rules`, pas encore poussée |
| 6 - Médias | 6 | Ré-encodage, annonce, essaim | 4 | À rédiger |
| 7 - Capacité | 7 | Mesure de la machine, estimation | 4 | À rédiger |
| 8 - Interface | 8 | Finitions Slint : adaptatif, accessibilité, About | 0 (Slint), 2 à 7 | À rédiger |
| 9 - Livraison | 9 | Binaires, notice, empreintes SHA-256 transmises à la main (plus d'annonce de version signée, ADR 0017) | 8 | À rédiger |

## Règles d'enchaînement

- **Plans 0 et 1 en parallèle** : le socle ne dépend d'aucun spike. Le spike de stockage prévu au plan de réalisation est intégré au plan 1 (tâches 4 et 5), puisque la base y est construite pour de vrai avec les tests qu'il devait mener.
- **Chaque plan suivant est rédigé avec superpowers:writing-plans à la fin du précédent**, à partir de la conception, des ADR à jour et des rapports de spike (`docs/spikes/`).
- **Interface au fil de l'eau** (mon choix) : à partir du plan 2, chaque plan ajoute ses écrans Slint, pour que le porteur puisse essayer chaque étape avec ses proches. Le plan 8 ne fait plus que les finitions.
- Si un spike échoue sur une brique, seule cette brique passe au plan B (conception, section 4), et l'ADR concerné est mis à jour avant la rédaction du plan suivant.

## Contraintes reportées du plan 0

Les lignes « Plan 3 » de cette section sont faites par le [plan 3](2026-12-23-akiba-plan-3-salons.md) : son tableau final donne la tâche et le test de chacune.

Les lignes « Plan 2 » de cette section et de la suivante sont faites, sauf mention contraire : le tableau en fin de [plan 2](2026-12-19-akiba-plan-2-contacts.md) donne la tâche et le test de chacune. Ce qui manque est repris dans « Contraintes reportées du plan 2 ».

Sources : rapports de spike [Tor](../../spikes/tor.md), [MLS](../../spikes/mls.md) et [interface](../../spikes/interface.md), ADR 0002, 0003, 0007, 0008 et 0011.

- **Plan 2 : reconnexion.** Chaque nouvel essai vers un pair (après un échec ou un délai dépassé) part dans un nouveau groupe d'isolation (`StreamPrefs::new_isolation_group()`), sur la même instance arti, avec un délai par essai (60 s au spike, 15 à 20 s à valider).
- **Plan 2 : plafond de 150 clés autorisées par service privé, compté par l'application.** Au-delà de la limite réelle (365 clés avec 3 points d'introduction), l'échec est silencieux : arti ne l'écrit que dans son journal, l'état du service ne le signale pas.
- **Plan 2 : joignabilité.** Ne pas se fier à `State::Running`, qui peut arriver plusieurs minutes après que le service est joignable (184 s contre 31 s pour le premier hôte du spike) : l'interface a besoin d'un autre signal.
- **Plan 2 : tests du transport à ajouter.** Ajout et retrait de clés autorisées sur un service en marche ; redémarrages avec un nouveau groupe par essai face à un service à « restricted discovery » (le spike ne les a mesurés que sur un service sans restriction).
- **Plan 2 : refus HTTP 400 des HSDirs** (« Invalid HS descriptor. Rejected. ») à surveiller dans le test à 150 clés : au spike, les gros descripteurs semblaient plus souvent refusés (11 refus pour l'hôte à 300 clés).
- **Plan 2 : avis `rsa` 0.9.10 (RUSTSEC-2023-0071)**, apporté par arti, à justifier quand arti entre dans le workspace (arti ne fait que vérifier des signatures RSA).
- **Plan 2 : identité MLS = `signature_key` de la feuille** (la clé publique Ed25519), ou vérification sur chaque feuille reçue que le credential lui est égal : OpenMLS ne lie pas les octets du credential à la `signature_key`, et un invité par phrase fournit lui-même sa KeyPackage (ADR 0003).
- **Plan 2 : longueur des clés HPKE reçues.** Refuser toute clé publique HPKE qui ne fait pas 1 216 octets : clé d'initialisation et feuille d'une KeyPackage, feuilles des `Update`, feuille du chemin d'un commit, chaque nœud de `StagedCommit::export_ratchet_tree(...)` après la préparation et avant `merge_staged_commit` (les commits sont chiffrés), arbre du Welcome avant d'y entrer (ADR 0008).
- **Plan 2 (conversations à 2) et plan 3 (salons) : identité en double à l'entrée par un Welcome.** Celui qui rejoint vérifie que l'arbre reçu ne porte pas deux fois la même identité ; le spike ne le contrôle qu'au commit d'ajout, chez les membres déjà présents.
- **Plan 3 : table des rôles au départ et au retrait.** Décider ce que devient l'entrée d'un membre qui part ou qui est retiré, et comment rajouter un ancien modérateur ou owner : la règle d'ajout du spike le refuse, puisque son identité reste dans la table des rôles.
- **Plan 3 : changements de rôle liés à une époque.** Tous les membres doivent avoir la même table des rôles (le spike en partageait une seule entre tous) ; sinon ils départagent différemment et le groupe peut se scinder pour de bon, OpenMLS ne revenant pas sur un commit appliqué. Piste : une proposition de contexte de groupe réservée au owner, ce qui obligerait à assouplir le refus des `GroupContextExtensions` (ADR 0003).
- **Plan 2 (conversations à 2) et plan 3 (salons) : fenêtre de collecte avant d'appliquer tout commit**, y compris les siens, puis départage : à 2, la plus petite empreinte, puisque les deux contacts ont les mêmes droits et peuvent valider à la même époque (conception, 6.4) ; dans un salon, owner, puis modérateur nommé le plus tôt, puis plus petite empreinte ; délai d'abandon d'un commit que personne ne suit ; reprise d'un membre parti sur la mauvaise branche (`fork-resolution` d'OpenMLS, pas essayée).
- **Plan 2 : bourrage des messages applicatifs** (`padding_size`, à 0 par défaut : la longueur exacte d'un message se voit).
- **Plan 2 : `Signer` MLS en adaptateur sur la clé d'identité du socle** (ed25519-dalek dans `crates/akiba-proto`, effacée par `zeroize`), sans `openmls_basic_credential` (ADR 0008).
- **Plans 2 et 3 : aides du spike MLS à ne pas recopier telles quelles.** `resolve_epoch` panique par `expect` ; `Refusal::Unsupported` n'est pas testé (refuser et tester `GroupContextExtensions`, PSK, ReInit, ExternalInit et les expéditeurs externes) ; le test du départage par empreinte doit présenter les commits dans un ordre différent selon les membres ; les deux moitiés du contrôle d'unicité à l'ajout (identité dans la table des rôles, identité dans le groupe) sont à tester séparément.
- **Plan 2 : garde-fou `unsafe_code` de la crate d'interface** (ADR 0007). Sous `deny`, un `#[allow(unsafe_code)]` local suffit à exempter du code écrit à la main ; seul `forbid` l'empêche, et une crate ne peut pas combiner `[lints] workspace = true` avec la surcharge d'un seul lint. Garder `slint::include_modules!()` dans une toute petite crate en `deny` qui réexporte les types générés, et tout le code écrit à la main dans une crate en `forbid` (à vérifier avec Slint), ou faire refuser par la CI `allow(unsafe_code)` et `unsafe` dans les sources écrites à la main. Exception à la règle 8 de `CLAUDE.md`, à formaliser par un ADR au plan 2.
- **Plan 2 : liens.** Aucun `Platform.open-url` hors du parcours avec avertissement de `docs/securite.md` (liens non cliquables dans le MVP), vérifié dans les `.slint` ; `TouchArea` gardée au-dessus d'`AboutSlint` et revérifiée à chaque mise à jour de Slint.
- **Plan 2 : `deny.toml` et `cargo audit`.** Autoriser la licence de Slint (`LicenseRef-Slint-Royalty-free-2.0`), BSL-1.0 et Unlicense ; `[graph]` ne fixant pas de `targets`, `cargo deny` contrôle aussi les licences des crates propres à Linux (`ksni`) ; avec les avis en version 2, `cargo deny` signale les crates non maintenues (`chrono`, `pin-utils`) ; `cargo audit` lit les avis justifiés dans `.cargo/audit.toml`, pas dans `deny.toml`, il faut donc les y reprendre (`rsa` d'arti, libcrux si l'on reste en 0.9.2).
- **Plan 2 : tests d'interface avec la police embarquée**, pas Consolas (Windows seulement), pour qu'ils tournent sur la CI des 3 OS ; police libre à chasse fixe (OFL) à choisir et à récupérer avec l'accord du porteur.
- **Plan 2 : texte brut sur le chemin des actions en italique.** Le spike ne teste que `@markdown("\{text}")` ; la variante `@markdown("_\{text}_")` (`spikes/ui-slint/ui/main.slint:226`) doit avoir son propre test.
- **Plan 3 : répartition automatique des services privés.** Un salon privé de 100 membres prend à lui seul 99 des 150 clés : « l'utilisateur ouvre un deuxième service » (conception, section 6.8, et ADR 0011) ne tient pas, l'application doit répartir elle-même les clés entre plusieurs services privés.
- **Action du porteur, avant la tâche des ponts du plan 2 : récupérer lyrebird** (obfs4 et Snowflake), puis finir l'étape 4 du spike Tor.
- **Action du porteur, avant le transport du plan 2 : capture pktmon** dans un shell administrateur (spike Tor, étape 5).
- **Action du porteur, avant le transport et le premier écran du plan 2 : Linux et macOS**, par les runners hébergés de GitHub Actions, ce qui demande son accord pour pousser (spikes Tor et interface).
- **Action du porteur, avant le premier écran du plan 2 : liste de vérifications Slint** (rapport du spike interface, « À vérifier par le porteur »).
- **Action du porteur, plan 9 : paquets** (cargo-packager recommandé), avec son accord pour ce que cargo-packager télécharge lui-même (WiX, NSIS, linuxdeploy).

## Contraintes reportées du plan 1

- **Plan 2, première décision de conception : clé de déduplication.** Aujourd'hui les deux stores dédoublonnent par le `MessageId` aléatoire (éphémère : tous salons confondus, permanent : par salon). Un pair qui voit l'identifiant X peut faire courir un autre message signé avec X. Indexer les stores et le cache de gossip sur (auteur, identifiant) ou sur une empreinte des champs signés, et traiter la même clé avec un contenu différent comme une équivocation (la conception 6.3 parle d'« empreinte »).
- **Plan 2 : plage de versions du protocole.** `decode` et `verify` exigent `version == PROTOCOL_VERSION` : l'historique v1 paraîtrait endommagé après un changement de version. Accepter une plage prise en charge, et lire l'entier de version en tête avant l'analyse complète.
- **Plan 2 : ne jamais indexer les caches ni la déduplication sur les octets bruts de l'enveloppe** (postcard accepte des entiers à longueur variable non canoniques).
- **Plan 2 : `PermanentLog::append` et `delete_for_everyone` en une seule transaction lecture-modification-écriture** (ou un verrou propre au store) avant toute réception concurrente ; aujourd'hui le contrat d'un seul écrivain est seulement documenté.
- **Plan 2 : cache des identifiants vus d'au moins 12 h + 5 min**, pour qu'un éphémère purgé ne puisse pas être rejoué ; bornes de capacité du store éphémère (limites de débit, preuve de travail) ; minuteur qui appelle `purge_expired`.
- **Plan 2 : cargo-fuzz sur chaque parseur réseau** ; vecteurs de test fixes pour les octets signés ; tests de falsification (identifiant, échange Text/Action, bit de signature).
- **Avant le premier plan d'interface : nettoyage du contrat d'erreurs** (échec d'authentification d'un enregistrement après déverrouillage : Damaged dans Profile et PermanentLog ; échec du générateur aléatoire distinct d'un échec de déchiffrement ; manque de mémoire d'Argon2 en Io ; `open` vérifie que la table `r` existe ; `try_exists` au lieu de `exists` ; erreurs de `create` distinguables).
- **Avant le premier vrai profil : normalisation Unicode du mot de passe (NFC) avant Argon2id ; droits 0700 sur le dossier du profil sous Unix ; suppression d'un `profile.redb` à moitié créé si `create` échoue ; décider d'envelopper ou non une clé de données aléatoire sous la clé du mot de passe.**

## Contraintes reportées du plan 2

### À finir pour clore la phase 2

- **Ponts (tâche 19)** : récupérer lyrebird et les lignes officielles du Tor Project (action du porteur), remplir `bridges::builtin`, lancer `bootstrap_through_obfs4` et `bootstrap_through_snowflake`, mesurer les destinations réseau, noter le tout dans `docs/spikes/tor.md` et l'ADR 0002. Vérifier que lyrebird n'ouvre pas de console sous Windows.
- **Linux et macOS** : lancer `tor.yml` (accord du porteur), puis voir l'interface dans une vraie fenêtre, avec un lecteur d'écran.
- **Capture réseau** à refaire sur l'application (celle du 23/12/2026 porte sur le spike, avec un autre moteur TLS).

### Décisions du porteur

Tranchées le 23/12/2026, en rédigeant le plan 3 : demander avant la première connexion à Tor (tâche 1), limite de 200 Mo par contact et « effacer la conversation » (tâches 4 et 5), confirmation de la phrase de salon par les deux personnes (tâche 15). La suppression d'un contact proposera d'effacer aussi ses messages (tâche 5). Reportés : la nouvelle clé de données au changement de mot de passe (plan 8, avec l'écran qui n'existe pas encore) et le départage à 2 (sans date). Le texte d'origine reste ci-dessous.

- **Tor est essayé directement avant toute proposition de pont.** Pour une personne dont le réseau ne doit pas voir Tor, c'est trop tard. À trancher avant de donner l'application à quelqu'un dans ce cas : demander avant la première connexion, ou garder le comportement actuel.
- **Messages permanents d'un contact supprimé** : ils restent sur le disque, chiffrés, et la question posée à la suppression le dit. Les effacer ou non.
- **Place prise par un contact** : rien ne limite le volume des messages permanents reçus, seulement leur débit (environ 4 Go par jour au pire, avec un logiciel modifié), et rien n'efface une conversation. Ajouter « effacer la conversation », une limite par contact, ou les deux. À faire avant les salons.
- **Changement de mot de passe** : la clé de données reste la même (limite connue de l'ADR 0009). Prévoir ou non une nouvelle clé, avec rechiffrement de toute la base.
- **Départage à 2** : attendre l'accusé de réception du perdant avant d'appliquer le commit gagnant éviterait une recréation du groupe dans un cas rare de coupure. Cela change une règle de l'ADR 0003.

### Plan 3

Toutes ces lignes sont faites par le [plan 3](2026-12-23-akiba-plan-3-salons.md) (son tableau final donne la tâche et le test de chacune), sauf les deux reportées plus bas (plans 4 et 5).

- **Phrase de salon : les deux personnes confirment**, comme pour la phrase de contact (décision 9 du plan 2). La conception (5.3), l'ADR 0005 et la maquette 2 ont été corrigés le 23/12/2026.
- **Répartition des clés sur plusieurs services privés**, par l'application (149 contacts et co-membres au plus par service aujourd'hui, refus au-delà).
- **Contrôle d'unicité à l'ajout** : ses deux moitiés (identité dans la table des rôles, identité dans le groupe) à tester séparément.
- **Supprimer pour tout le monde un message permanent**, conversations privées comprises : `PermanentLog::delete_for_everyone` existe, mais aucun message du protocole ni bouton ne s'en sert.
- **Premiers messages après un échange** : ils arrivent au bout d'environ 2 min (publication du service, puis attente de 2 min après un appel refusé). Rappeler plus tôt un contact tout neuf.
- **Session morte sans message en attente** : elle n'est remarquée que par le transport ou à la connexion suivante (pas de ping), « online » peut rester affiché trop longtemps.
- **Historique** : seuls les 200 derniers messages permanents de chaque contact sont envoyés à l'ouverture (une ligne en haut de la conversation dit qu'il en reste) ; ajouter une commande pour lire plus loin.
- **Remarques mineures de la revue finale du plan 2** : phrase expirée encore affichée si l'heure du PC recule pendant l'heure de validité ; échange refusé avec un contact déjà connu quand la liste est pleine (149), alors qu'il ne prend pas de place ; dire, quand un échange avec un contact déjà lié est coupé, qu'il faut une nouvelle phrase ; `Outbox::delivered` ouvre une écriture même si rien n'attend ; un contact au logiciel modifié peut remplacer à l'écran le texte de son propre message ; un test du dépôt qui interdirait tout appel réseau hors d'`akiba-tor`.
- **Noms trompeurs** : `Nick::parse` accepte des lettres invisibles ou qui se ressemblent d'un alphabet à l'autre (U+3164, cyrillique). L'empreinte est toujours affichée dans l'en-tête et à l'étape du code, mais la colonne de gauche peut tromper. À régler avant les salons.
- **Limites acceptées à revoir avec les salons** : un contact qui envoie sans cesse des commits en avance retarde nos propres renouvellements ; une personne qui a la phrase peut occuper les 4 places d'appel sans la consommer ; les éphémères d'un contact supprimé restent en mémoire jusqu'à leur expiration (12 h).

### Plan 4 (mesh) : fait

- **Fait (plan 4, tâche 4, `a_contact_sending_early_commits_cannot_put_off_our_renewal`). Conversations à deux : un contact qui envoie sans cesse des commits en avance** retarde nos propres renouvellements (reporté du plan 3) : à borner avec les limites de débit.

### Plan 5 (lobby et salons publics)

Toutes les lignes de cette section sont reprises par le [plan 5](2026-12-26-akiba-plan-5-lobby.md) : son tableau final donne la tâche et le test de chacune.

- **Fait (plan 5, partie A : `a_silent_caller_is_cut_after_15_s`, `four_silent_callers_do_not_keep_the_invitee_out`, `the_third_cut_caller_cancels_the_phrase`). Une personne qui a la phrase peut occuper les 4 places d'appel** sans la consommer : accepté au plan 3 (annuler la phrase suffit entre proches), à revoir avec les inconnus.

### Plan 8 (finitions de l'interface) et plan 9 (livraison)

- **Plan 8** : écran de changement de mot de passe, et décider s'il tire une nouvelle clé de données (reporté du plan 3).
- **Plan 8** : les lignes d'une longue conversation sont reconstruites chaque seconde, à mesurer sur des milliers de messages ; une conversation ouverte compte comme lue même si la fenêtre est réduite ; à voir dans la vraie fenêtre, car seulement testé : codes différents, interruption, `/msg`, `/nick`, « Copy », avertissement Snowflake.
- **Plan 9** : les installateurs livrent `OFL.txt` (JetBrains Mono) et lyrebird à côté de l'exécutable.

## Contraintes reportées du plan 3

Le plan 3 a fait toutes les lignes « Plan 3 » des contraintes reportées des plans 0 et 2 : son tableau final donne la tâche et le test de chacune. Ce qui suit vient de ses tâches, de leurs revues et de la revue finale. Les limites acceptées sont dans [Sécurité](../../securite.md) (« Vie d'un salon privé »).

### À finir pour clore la phase 3

- **Essai réel par le porteur** : trois profils dans la vraie application, par le vrai réseau Tor (phrase de salon, invitation, messages, réglages, menu d'un membre, `/kick`), puis à plusieurs PC. Le test `three_runtimes_in_a_room_over_real_tor` couvre le cœur, pas les écrans.
- **CI** sur la branche, et `tor.yml` (accord du porteur pour pousser).

### Plan 4 (mesh) : fait

Toutes les lignes suivantes sont faites : le tableau en fin de [plan 4](2026-12-25-akiba-plan-4-mesh.md) donne la tâche et le test de chacune.

- **Relais des messages en direct** : un message ne va aujourd'hui qu'aux membres liés à son auteur ; les autres l'ont par rattrapage (résumés toutes les 5 min). Gossip à 6 voisins, rattrapage à plus de deux, banc simulé à 20, 200 et 2 000 nœuds pour le critère « salon privé invisible » (conception, section 7).
- **Salon scindé longtemps** : au-delà de 1 024 certificats ou de 256 états depuis la séparation, il ne se recolle pas. La limite d'un changement de branche par salon et par 10 min est en mémoire : un redémarrage la remet à zéro.
- **Horloge en avance à l'arrivée** : si l'horloge de qui invite ou du nouveau venu avance, ce qui est écrit entre l'arrivée réelle et la date inscrite ne lui parvient qu'en direct, pour toujours. Borner `arrived` et `joined_at` par l'heure du commit d'arrivée (revue finale).
- **Ajout perdu au redémarrage** : un Add en attente de l'invitant, perdu au profit d'un autre commit de la même époque pendant qu'il était fermé, n'est pas refait, et l'invité reste « Joining… » jusqu'à 7 jours (`invites.rs` ne relance que `ToAdd`). Garder l'opération et le KeyPackage avec le commit en attente, ou remettre l'invitation à `ToAdd` (revue finale).
- **Test de salon scindé** avec le `/kick` du côté perdant : un modérateur exclut d'un côté pendant que le owner renouvelle ses clés de l'autre ; vérifier que l'exclusion tient après la rencontre (revue finale, point 1 des points d'attention).
- **`RoomGroup::stage`** : si une étape après `stage_commit` échoue, OpenMLS garde un commit en attente que `own_pending` ignore, et le salon serait mis à l'écart au prochain démarrage. Inatteignable aujourd'hui ; effacer ce commit sur ce chemin d'erreur (revue finale).
- **Lier un KeyPackage à un salon** (extension vérifiée par chaque membre), pour qu'un invitant owner ou modérateur ailleurs ne puisse pas s'en servir dans un autre de ses salons.
- **Durcissement des invitations** : mettre l'identifiant du salon dans l'offre de la phrase et dans l'accord qui suit ; quand un salon perdu est repris, vérifier que la nouvelle entrée prolonge l'ancienne (même owner, certificats à la suite).
- **Nombre de membres d'une invitation** : le comparer au Welcome à l'entrée, ou l'écrire comme ce que dit l'invitant (remarque de la revue de la tâche 19).
- **Tests manquants** : `RoomOut::Deliver` pendant un départ (`Leaving`) n'est couvert par aucun test (vérifié par mutation) ; deux corrections d'une ligne de la tâche 13 (fenêtre reconstruite après un retour à la même époque, états d'un trou avant un nouvel ajout non servis) n'ont pas de test.
- **Hygiène** : `item_size` (rattrapage) encode un tampon temporaire qui n'est pas effacé ; il ne contient pas de secret, le contenu est déjà en clair en mémoire.
- **Hygiène** : `RoomName`, `Topic`, `RoomState`, `OpRecord`, `MemberCard` et `RoomView` dérivent `Debug`. Rien ne les journalise aujourd'hui, mais un `?state` ajouté plus tard écrirait des noms de salon et des adresses dans les journaux : leur donner un `Debug` masqué, comme `DmPayload` (remarque de la revue de sécurité de fin de phase).

### Plan 8 (finitions de l'interface)

- **Bannis aux pseudos qui se ressemblent** : la liste des réglages les montre pareils (« Unban sam » deux fois) ; compter les autres bannis dans `member_ambiguous` et montrer l'empreinte.
- **Menu d'un membre** : le membre choisi n'est pas mis en valeur dans la colonne de droite (son nom est en tête du menu).
- **Listes** : un clic désigne une place dans la liste au moment du clic ; une liste qui change à cet instant précis peut viser la ligne voisine (le menu et les questions nomment la personne avant toute sanction).
- **Profil du plan 2 dont le pseudo est désormais refusé** (lettres invisibles ou alphabets mêlés) : il s'ouvre, mais un correspondant à jour refuse ce pseudo à l'échange d'une phrase. L'interface ne dit pas qu'il faut `/nick`.

## Contraintes reportées du plan 4

Les limites acceptées sont dans l'[ADR 0015](../../decisions/0015-mesh-des-salons-prives.md) et dans [Sécurité](../../securite.md) (« Vie d'un salon privé »).

### À finir pour clore la phase 4

- **CI** sur la branche et `tor.yml` sur les 3 OS : fait le 26/12/2026 (PR 8), délai d'un saut 0,22 à 0,73 s. Surveiller la durée de `mesh_bench` (14 à 23 s sur la CI).
- **Essai réel du porteur** à 8 personnes ou plus, sur plusieurs PC.

### Plan 5 (lobby et salons publics)

Toutes les lignes de cette section sont reprises par le [plan 5](2026-12-26-akiba-plan-5-lobby.md), tableau final. Le lobby de discussion, sa clé et le lobby à 8 h sont remplacés par la liste des salons ([ADR 0017](../../decisions/0017-lobby-liste-des-salons.md)) ; les images deviennent permises dans les salons publics (plan 6).

- Preuve de travail et sujet opaque, avec le lobby et les salons publics (décisions 8 et 9 du plan 4). **Fait (plan 5, partie B : `a_public_message_without_work_is_not_relayed`, `a_directory_link_never_carries_a_private_room_id`).**
- **Règles de l'ADR 0016** (26/12/2026) : texte seul et 300 caractères dans les espaces publics, quatre paliers contre le spam (`/mute`, suggestion de ban), `/ignore` qui ne relaie plus dans les espaces publics, salon public fermé sans owner ni modérateur en ligne, lobby à 8 h toujours ouvert. Dans le code déjà écrit : durée par message (1 h à 24 h) au lieu de `EPHEMERAL_TTL`, rattrapage sur 24 h, renouvellement des clés à revoir, saisie grisée hors ligne, contacts autorisés pour la session (`/allow`), réglages « Moderator required » et durée maximale. Nouvelle version du protocole.
  - [x] Partie A : durée par message (`each_message_expires_at_its_own_time`, `the_lifetime_is_signed`), rattrapage sur 24 h (`catch_up_serves_ephemerals_up_to_24h`), saisie grisée (`the_composer_is_greyed_while_the_contact_is_offline`), « Moderator required » (`moderator_required_closes_the_room_after_3_min_without_presence`), durée maximale (`a_day_long_message_lives_4_h_in_a_room_capped_at_4_h`), `/mute` (`a_muted_member_is_neither_shown_nor_relayed_for_12_h`), protocole version 4 (`version_4_vector_is_stable`). Renouvellement des clés revu : inchangé, limite écrite dans [Sécurité](../../securite.md).
  - [x] Partie B : règles des espaces publics (`a_301_character_message_is_refused_in_a_public_room`, `five_in_10_s_pass_and_the_sixth_is_over`, `a_second_overflow_mutes_for_12_h_locally`, `nobody_enters_nor_writes_a_closed_public_room`), `/ignore` (`an_ignored_author_is_not_relayed_in_a_public_room`). Détail : [ADR 0020](../../decisions/0020-salons-publics-et-liste.md).
  - [ ] Partie C : contacts autorisés.
- **Remarques mineures de la revue finale du plan 4** : messages en avance d'époque non dédoublonnés (64 places, qu'un menteur peut remplir) ; `RELAY_LIMIT` égal à `ROOM_MESSAGE_LIMIT` (300), sans marge si Tor regroupe deux fenêtres ; le cache `Seen` peut peser des dizaines de Mo par salon sous une inondation (le garder sous une empreinte de 32 octets) ; un message lu, scellé de nouveau loin en avant sous le cliquet de son auteur, retarde jusqu'au rattrapage les messages suivants de cet auteur.
  - [x] Fait (plan 5, partie A), dans le même ordre : `an_early_message_seen_twice_is_held_once` et `a_liar_cannot_fill_the_early_messages_from_one_link`, `relay_sending_stays_below_the_receiving_limit`, `seen_holds_65536_keys_in_under_4_mib`, `a_resealed_message_far_ahead_does_not_lose_the_next_ones`.
- **Banc** : il garde l'ancienne règle « Busy dans les deux sens » ; la règle d'admission de la revue (une liaison appelée passe avant les entrantes) n'y est pas modélisée. **Fait (plan 5, partie A : `bench_a_called_link_is_admitted_before_incoming`).**

### À chaque mise à jour de dépendance

- **OpenMLS** : passer de la version candidate 0.10.0-rc.3 à la 0.10 stable dès sa sortie (ADR 0008).
- **arti** : repasser les tests du transport, et revoir les avis ignorés RUSTSEC-2023-0071 (`rsa`) et RUSTSEC-2026-0387 (`crypto-bigint`, jamais compilé). Les clés des services temporaires finis restent dans la mémoire d'arti jusqu'à la fermeture.
