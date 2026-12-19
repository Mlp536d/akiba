# Akiba - feuille de route des plans d'implémentation

**Conception** : [2026-12-18-akiba-conception.md](../specs/2026-12-18-akiba-conception.md) (validée le 18/12/2026). **Suivi** : [plan de réalisation](../../plan-realisation.md).

La conception couvre plusieurs sous-systèmes indépendants (Tor, crypto de groupe, stockage, mesh, interface, médias, capacité). Un seul plan pour tout serait une transcription du programme, et ses dernières tâches reposeraient sur des interfaces que les spikes peuvent encore changer. D'où un plan par phase, chacun livrant un logiciel testable à lui seul (mon choix).

## Plans

| Plan | Phase | Contenu | Dépend de | État |
|---|---|---|---|---|
| [0 - Spikes](2026-12-18-akiba-plan-0-spikes.md) | 0 | Tor (arti), MLS X-Wing, interface Slint | - | Rédigé |
| [1 - Socle](2026-12-18-akiba-plan-1-socle.md) | 1 | Workspace, CI, identité, format des messages, base chiffrée, profil, éphémère 12 h, journal permanent | - | Rédigé |
| 2 - Contacts | 2 | Abstraction Tor, services onion, phrase de contact, conversations privées | 0 (Tor, MLS), 1 | À rédiger après le plan 0 |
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

## Contraintes reportées du plan 1

- **Plan 2, première décision de conception : clé de déduplication.** Aujourd'hui les deux stores dédoublonnent par le `MessageId` aléatoire (éphémère : tous salons confondus, permanent : par salon). Un pair qui voit l'identifiant X peut faire courir un autre message signé avec X. Indexer les stores et le cache de gossip sur (auteur, identifiant) ou sur une empreinte des champs signés, et traiter la même clé avec un contenu différent comme une équivocation (la conception 6.3 parle d'« empreinte »).
- **Plan 2 : plage de versions du protocole.** `decode` et `verify` exigent `version == PROTOCOL_VERSION` : l'historique v1 paraîtrait endommagé après un changement de version. Accepter une plage prise en charge, et lire l'entier de version en tête avant l'analyse complète.
- **Plan 2 : ne jamais indexer les caches ni la déduplication sur les octets bruts de l'enveloppe** (postcard accepte des entiers à longueur variable non canoniques).
- **Plan 2 : `PermanentLog::append` et `delete_for_everyone` en une seule transaction lecture-modification-écriture** (ou un verrou propre au store) avant toute réception concurrente ; aujourd'hui le contrat d'un seul écrivain est seulement documenté.
- **Plan 2 : cache des identifiants vus d'au moins 12 h + 5 min**, pour qu'un éphémère purgé ne puisse pas être rejoué ; bornes de capacité du store éphémère (limites de débit, preuve de travail) ; minuteur qui appelle `purge_expired`.
- **Plan 2 : cargo-fuzz sur chaque parseur réseau** ; vecteurs de test fixes pour les octets signés ; tests de falsification (identifiant, échange Text/Action, bit de signature).
- **Avant le premier plan d'interface : nettoyage du contrat d'erreurs** (échec d'authentification d'un enregistrement après déverrouillage : Damaged dans Profile et PermanentLog ; échec du générateur aléatoire distinct d'un échec de déchiffrement ; manque de mémoire d'Argon2 en Io ; `open` vérifie que la table `r` existe ; `try_exists` au lieu de `exists` ; erreurs de `create` distinguables).
- **Avant le premier vrai profil : normalisation Unicode du mot de passe (NFC) avant Argon2id ; droits 0700 sur le dossier du profil sous Unix ; suppression d'un `profile.redb` à moitié créé si `create` échoue ; décider d'envelopper ou non une clé de données aléatoire sous la clé du mot de passe.**
