# Akiba - feuille de route des plans d'implémentation

**Conception** : [2026-12-18-akiba-conception.md](../specs/2026-12-18-akiba-conception.md) (validée le 18/12/2026). **Suivi** : [plan de réalisation](../../plan-realisation.md).

La conception couvre plusieurs sous-systèmes indépendants (Tor, crypto de groupe, stockage, mesh, interface, médias, capacité). Un seul plan pour tout serait une transcription du programme, et ses dernières tâches reposeraient sur des interfaces que les spikes peuvent encore changer. D'où un plan par phase, chacun livrant un logiciel testable à lui seul (mon choix).

## Plans

| Plan | Phase | Contenu | Dépend de | État |
|---|---|---|---|---|
| [0 - Spikes](2026-12-18-akiba-plan-0-spikes.md) | 0 | Tor (arti), MLS X-Wing, interface Slint | - | Exécuté le 19/12/2026 (sous Windows), en attente de fusion |
| [1 - Socle](2026-12-18-akiba-plan-1-socle.md) | 1 | Workspace, CI, identité, format des messages, base chiffrée, profil, éphémère 12 h, journal permanent | - | Exécuté, fusionné le 19/12/2026 |
| [2 - Contacts](2026-12-19-akiba-plan-2-contacts.md) | 2 | Abstraction Tor, services onion, phrase de contact, conversations privées, premiers écrans | 0 (Tor, MLS, liste de vérifications Slint du porteur), 1 | Rédigé le 19/12/2026, en relecture par le porteur |
| 3 - Salons privés | 3 | Rôles, invitations, sanctions, réglages du owner, ordre des validations MLS | 2 | À rédiger |
| 4 - Mesh | 4 | Gossip, vérifications avant relais, rattrapage, banc simulé | 3 | À rédiger |
| 5 - Lobby et salons publics | 5 | Amorçage, clé du owner du lobby, annuaire, preuves de travail, demandes de contact | 4 | À rédiger |
| 6 - Médias | 6 | Ré-encodage, annonce, essaim | 4 | À rédiger |
| 7 - Capacité | 7 | Mesure de la machine, estimation | 4 | À rédiger |
| 8 - Interface | 8 | Finitions Slint : adaptatif, accessibilité, About | 0 (Slint), 2 à 7 | À rédiger |
| 9 - Livraison | 9 | Binaires, notice, annonce de version signée | 8 | À rédiger |

## Règles d'enchaînement

- **Plans 0 et 1 en parallèle** : le socle ne dépend d'aucun spike. Le spike de stockage prévu au plan de réalisation est intégré au plan 1 (tâches 4 et 5), puisque la base y est construite pour de vrai avec les tests qu'il devait mener.
- **Chaque plan suivant est rédigé avec superpowers:writing-plans à la fin du précédent**, à partir de la conception, des ADR à jour et des rapports de spike (`docs/spikes/`).
- **Interface au fil de l'eau** (mon choix) : à partir du plan 2, chaque plan ajoute ses écrans Slint, pour que le porteur puisse essayer chaque étape avec ses proches. Le plan 8 ne fait plus que les finitions.
- Si un spike échoue sur une brique, seule cette brique passe au plan B (conception, section 4), et l'ADR concerné est mis à jour avant la rédaction du plan suivant.

## Contraintes reportées du plan 0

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
