# 0012 - Diffusion : première version pour le porteur et ses proches

- **Date** : 18/12/2026
- **Statut** : acceptée (décision du porteur de projet).
- **Remplacée en partie** par l'[ADR 0017](0017-lobby-liste-des-salons.md) (26/12/2026) : plus de clé du owner du lobby, donc plus d'annonce de version signée dans l'app.

## Contexte

Le lobby et les salons publics sont conçus pour accueillir des inconnus. Mais diffuser publiquement suppose des binaires signés, un canal de mise à jour et une revue de sécurité externe préalable (hypothèse H4 du cadrage).

## Décision

- **Première version réservée au porteur et à ses proches.**
- **Binaires transmis à la main**, sans signature payante (ni notarisation Apple, ni certificat Windows). Une notice d'installation explique comment passer les alertes de Gatekeeper et de SmartScreen.
- **Pas de mise à jour automatique.** Une annonce de nouvelle version, signée par la clé du owner du lobby, circule dans le lobby avec l'empreinte SHA-256 de chaque binaire. L'app affiche « Update available » si la signature est valide. Chacun télécharge la nouvelle version à la main et compare l'empreinte.
- **Revue de sécurité externe** avant toute ouverture à des inconnus.

## Conséquences

- Les correctifs urgents (libcrux, arti), une nouvelle clé du owner du lobby ou une migration de suite MLS passent par ce canal manuel.
- Un vol de la clé du owner du lobby permettrait d'annoncer une fausse version. Garder cette clé hors ligne est donc essentiel, et l'empreinte annoncée doit être comparée.
- Coût : aucun pour la diffusion. La signature payante (99 $/an chez Apple, certificat Windows) n'est engagée qu'en cas d'ouverture au public.
