# 0006 - Médias annoncés dans le salon, puis téléchargés à la demande

- **Date** : 18/12/2026
- **Statut** : acceptée (décision du porteur de projet).

## Contexte

Si les images passaient par le gossip comme les messages, chaque nœud relaierait chaque image à ses voisins. Avec une image de 300 Ko pour 100 messages, la capacité d'un salon tomberait de 2 000 à 286 membres (calcul de la section 7 du cadrage).

## Décision

- L'image est nettoyée (ré-encodage) chez l'expéditeur. JPEG, PNG et WebP seulement, 5 Mo et 20 mégapixels au plus.
- Dans un salon privé ou une conversation privée, elle est aussi chiffrée. Dans un salon public, elle ne l'est pas, mais son empreinte est signée par l'expéditeur.
- Une courte annonce circule dans le salon : identifiant, taille, empreinte, mode éphémère ou permanent.
- Chacun télécharge l'image quand il veut la voir, auprès de l'expéditeur ou des membres qui l'ont déjà (essaim).
- Une image éphémère disparaît au bout de 12 h, comme son annonce.

## Conséquences

- La charge réseau ne dépend que des membres qui regardent l'image.
- Si plus personne n'est en ligne avec l'image, elle n'est plus téléchargeable.
- L'empreinte dans l'annonce permet de vérifier que l'image reçue n'a pas été modifiée.
