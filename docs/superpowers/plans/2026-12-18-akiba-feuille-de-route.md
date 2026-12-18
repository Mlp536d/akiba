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
