# 0018 - Version en ligne de commande (CLI)

- **Date** : 27/12/2026
- **Statut** : proposée (demande du porteur, 27/12/2026). La conception détaillée se fera au lancement de la phase 10, à la fin du développement.

## Contexte

Akiba n'a qu'une interface native Slint (ADR 0007). Le porteur veut aussi une version en ligne de commande, lancée depuis un terminal, avec un logo de lancement en ASCII (police figlet « Rectangles ») de la même couleur que l'application.

## Décision

1. **Un binaire de plus** : `akiba-cli`, dans un nouveau crate `crates/akiba-cli`, au-dessus d'`akiba-core` comme `akiba-ui`. Même profil, même réseau, mêmes règles : la CLI n'est qu'une autre façade, aucune logique de protocole ne vit dedans.
2. **Logo de lancement** : `assets/cli/banner.txt`, affiché au démarrage dans l'ambre de l'application (`Theme.amber`, `#f0c674`), en couleur 24 bits si le terminal la gère, sinon la couleur 256 la plus proche, sans couleur si la sortie n'est pas un terminal ou si `NO_COLOR` est défini.
3. **Interface plein écran** (TUI, choix du porteur, 27/12/2026) : le terminal entier, avec la liste des contacts et des salons, la discussion et la ligne de saisie, sur le modèle des écrans de la fenêtre. Le logo s'affiche au lancement, avant cet écran.
4. **Commandes** : les commandes IRC de la conception (section 5.11), les mêmes que dans la fenêtre.
5. **Sécurité propre au terminal** (complète la règle 5 du `CLAUDE.md`) :
   - tout texte reçu (messages, pseudos, noms et sujets de salon) est nettoyé avant affichage : les caractères de contrôle et les séquences d'échappement ANSI ou OSC sont neutralisés, pour qu'un message ne puisse ni changer l'affichage, ni écrire dans le presse-papiers, ni tromper sur l'auteur ;
   - les images ne sont pas affichées dans le terminal, seulement annoncées ;
   - la phrase de passe du profil est saisie sans écho et jamais passée en argument de ligne de commande.

## Conséquences

- Phase 10 ajoutée à `docs/plan-realisation.md` et à la feuille de route, après la phase 8 (interface) : elle réutilise tout le cœur, il ne reste que la façade.
- Toute bibliothèque de terminal (lecture de ligne, couleurs) passe par la règle 9 : `cargo deny`, `cargo audit` et une justification.
- Le nettoyage du texte reçu est fuzzé comme les parseurs.
- Point à trancher au lancement de la phase : livraison dans le même paquet que la version fenêtrée ou à part.
