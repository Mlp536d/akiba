# JetBrains Mono - licence

- **Police** : JetBrains Mono 2.304, police à chasse fixe de toute l'interface (4 graisses et styles embarqués).
- **Auteur** : copyright 2020 The JetBrains Mono Project Authors.
- **Source** : dépôt officiel `github.com/JetBrains/JetBrainsMono`, étiquette `v2.304`, dossier `fonts/ttf`, téléchargé le 23/12/2026 avec l'accord du porteur. Fichiers du dépôt non modifiés.
- **Licence** : SIL Open Font License 1.1, texte complet dans `OFL.txt`.

| Fichier | Octets | SHA-256 |
|---|---|---|
| `JetBrainsMono-Regular.ttf` | 273 900 | `a0bf60ef0f83c5ed4d7a75d45838548b1f6873372dfac88f71804491898d138f` |
| `JetBrainsMono-Bold.ttf` | 277 828 | `5590990c82e097397517f275f430af4546e1c45cff408bde4255dad142479dcb` |
| `JetBrainsMono-Italic.ttf` | 276 840 | `9d0a1f7a708e6af183f1193b7e81d40da294f5c67682c085d8401c60aac8ded4` |
| `JetBrainsMono-BoldItalic.ttf` | 279 832 | `4039d5ce0ed225bf9c8b2c8c6436290ae2f356b7e90d70fa666227238324aa3b` |

## Conséquences pour Akiba

- Embarquer et redistribuer la police avec l'application est autorisé, même dans un produit payant. La vendre seule est interdit.
- Le copyright et la licence doivent accompagner la police : la fenêtre « About » les cite, et les paquets d'installation devront contenir `OFL.txt`.
- **Police modifiée à la compilation** : `crates/akiba-ui-generated/build.rs` renomme la fonction de ligatures (`calt` en `caaa`) dans la copie embarquée, pour que `!=` ou `->` restent les signes tapés dans les messages. Cette copie reste sous la même licence, et la licence ne réserve aucun nom de police.
