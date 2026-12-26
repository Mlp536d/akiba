# 0005 - Modèle d'accès : salons publics, salons privés, contacts

- **Date** : 18/12/2026
- **Statut** : acceptée (décisions du porteur de projet, précisées en conception le 18/12/2026 ; confirmation par les deux personnes le 23/12/2026). Détail complet : [conception](../superpowers/specs/2026-12-18-akiba-conception.md), sections 5.1 à 5.7 et 5.10.
- **Remplacée en partie** par l'[ADR 0017](0017-lobby-liste-des-salons.md) (26/12/2026) : lobby, annonce dans le lobby, invisibilité de tous les salons privés, retrait de l'annuaire par les modérateurs du lobby, amorçage.

## Contexte

Il faut savoir qui peut parler à qui, et comment on entre dans un salon, sans serveur central.

## Décision

1. **Lobby** : un salon public comme les autres, rejoint automatiquement au lancement (on peut le quitter). En éphémère uniquement. Son owner est le créateur du projet, au moyen d'une clé dédiée gardée hors ligne, dont la clé publique est intégrée à l'app.
2. **Salons publics** :
   - créés librement ;
   - annoncés dans le lobby et listés par `/list` (nom, présents, sujet, owner avec l'empreinte courte de sa clé) ;
   - on y entre avec `/join`. Deux salons de même nom se distinguent par leur owner ;
   - non confidentiels : messages signés, pas de chiffrement de bout en bout.
3. **Salons privés** :
   - créés librement, invisibles pour les non-membres : ni annuaire, ni lobby, ni relais par des non-membres ;
   - deux façons d'y entrer, réservées au owner et aux modérateurs :
     - `/invite pseudo` : invitation d'un contact par la conversation privée ;
     - `/invite` seul : phrase de 6 mots, usage unique, expiration (1 h par défaut), annulable. Comparaison d'un code de vérification de 8 chiffres, confirmation par les deux personnes. La personne entrée devient son contact.
4. **Rôles et sanctions** (tous les salons) :
   - le owner nomme et retire les modérateurs (`/op`, `/deop`), règle le salon et peut le transmettre (`/owner`) ;
   - le owner et les modérateurs invitent, excluent (`/kick`), bannissent et débannissent (`/ban`, `/unban`), changent le sujet ;
   - cible des sanctions : n'importe qui sauf le owner, y compris un modérateur ;
   - le owner et les modérateurs du lobby peuvent retirer un salon de l'annuaire.
5. **Owner** :
   - absent : le salon continue, seules les nominations de modérateurs attendent ;
   - qui part sans transmettre : le modérateur nommé le plus tôt devient owner. Sans modérateur, l'app prévient avant `/part`, et le salon restera sans owner ;
   - profil perdu : traité comme une longue absence, sans reprise automatique.
6. **Contacts** : par demande acceptée (chiffrée, avec preuve de travail), par phrase de contact, ou en entrant dans un salon avec une phrase. `/ignore` masque quelqu'un chez soi.
7. **Conversations privées** entre deux contacts.
8. **Reconnaître les personnes** : empreinte courte de la clé, nom local pour les contacts, empreinte affichée en cas de pseudo en double, rôles liés à la clé et non au pseudo.

## Conséquences

- **Identité durable** par profil (pseudo et clés), visible dans les salons publics.
- **Amorçage** : une ou deux instances d'Akiba sans interface, adresses intégrées à l'app, saisie manuelle possible d'une adresse de pair.
- **Spam** : preuve de travail (messages publics, demandes de contact, annonces de salon, création de profil), limites de débit et bannissements appliqués par chaque relais.
- **Ordre des changements** : règle de l'ADR 0003.
- **Ordre de construction** : contacts et salons privés d'abord, lobby et salons publics ensuite (plan de réalisation).
