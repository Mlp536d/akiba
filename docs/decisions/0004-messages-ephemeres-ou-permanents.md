# 0004 - Messages éphémères ou permanents, au choix de l'auteur

- **Date** : 18/12/2026
- **Statut** : acceptée (décisions du porteur de projet, complétées en conception le 18/12/2026).

## Contexte

Les utilisateurs doivent pouvoir écrire de façon éphémère ou permanente. La première version du cadrage prévoyait de l'éphémère seulement, et rien sur disque.

## Décision

- Chaque message porte un mode, choisi par son auteur avec le bouton de la zone de saisie ou les commandes `/eph` et `/perm`.
- **Par défaut : éphémère.** Le mode choisi reste actif dans la conversation jusqu'à ce qu'on le change, et la zone de saisie l'affiche en toutes lettres.
- **Éphémère** :
  - gardé en mémoire seulement, purgé 12 h après l'envoi ;
  - jamais écrit sur disque ;
  - rattrapé auprès des pairs par un membre revenu dans les 12 h.
- **Permanent** :
  - stocké dans la base locale, chiffré avec la clé du profil (ADR 0009) ;
  - synchronisé avec les pairs du salon.
- Dès sa réception, un message permanent est rechiffré avec la clé du profil. Les anciennes clés d'époque MLS peuvent ainsi être supprimées.
- **Réglages du owner** pour chaque salon, désactivés par défaut :
  - « Ephemeral only » : seuls les messages éphémères sont acceptés. L'activer n'efface pas les messages permanents déjà écrits. Activé d'office et verrouillé dans le lobby ;
  - « History for new members » : un nouveau membre reçoit l'historique permanent d'avant son arrivée, chaque message gardant la signature de son auteur.
- **Suppression pour tous** d'un message permanent : par l'auteur, ou par le owner et les modérateurs dans leur salon. Appliquée par les applications non modifiées, ce que l'interface dit honnêtement.
- **Conversations privées** : chacun choisit son mode, sans réglage imposé.

## Conséquences

- Un profil local protégé par mot de passe devient nécessaire (déverrouillage au lancement).
- L'éphémère coûte de la RAM, et le permanent du disque. L'indicateur de capacité mesure les deux.
- Il faut synchroniser l'historique permanent sans serveur : échange de résumés entre pairs (ADR 0010).
- L'interface distingue les deux modes sans s'appuyer sur la couleur : « EPH » et le temps restant, ou « PERM » encadré.
- En conversation privée, un message n'arrive que si les deux contacts sont en ligne en même temps. Un éphémère non livré en 12 h, ou en attente quand l'expéditeur ferme l'app, est perdu.
- Limites assumées : swap, hibernation, vidages mémoire, et les membres qui copient ce qu'ils lisent.
