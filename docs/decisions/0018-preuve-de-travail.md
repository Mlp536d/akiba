# 0018 - Preuve de travail Equi-X

- **Date** : 26/12/2026 (plan 5, tâche 8)
- **Statut** : acceptée. Calibrage provisoire, fait sur le PC de développement : à refaire sur la machine la plus modeste du porteur, avec la même commande.
- **Complète** : l'[ADR 0016](0016-regles-des-espaces-et-anti-spam.md) (paliers contre le spam) et l'[ADR 0017](0017-lobby-liste-des-salons.md) (demandes d'entrée, liste des salons), décisions 12 et 13 du plan 5.

## Contexte

Les salons publics, les demandes d'entrée, les demandes de contact venues d'un salon public et les entrées de la liste viennent de n'importe qui. Le porteur a décidé une preuve de travail d'environ **0,2 s** par message public, **3 s** par demande ou entrée de la liste et **1 min** par profil, sur une machine modeste. Chaque nœud vérifie la preuve avant de relayer : la vérification doit coûter très peu, sinon le relais devient lui-même une cible. La règle 2 de `CLAUDE.md` interdit toute primitive maison : il faut une bibliothèque reconnue.

## Décision

### 1. Algorithme : Equi-X, crate `equix` du Tor Project

- Equi-X (tevador) est la preuve de travail des services onion de Tor (hs-pow v1). Il combine Equihash (paramètres 60,3) et HashX, une fonction de hachage dont le programme est tiré au hasard pour chaque défi. Une résolution cherche des collisions sur 65 536 valeurs de HashX ; une vérification recalcule 8 valeurs et quelques sommes.
- Crate `equix` 0.8.2, du dépôt d'arti, réécriture en Rust maintenue par le Tor Project. Arti est déjà la bibliothèque Tor d'Akiba (ADR 0002).
- Une preuve (`Work`) tient en 24 octets : un nonce (u64) et une solution Equi-X sous sa forme de 16 octets (`Solution::to_bytes` de la crate).

### 2. Construction : celle de Tor, SHA-256 au lieu de Blake2b

- **Défi** : `challenge(domaine, contenu signé)` = SHA-256 de la longueur du domaine (u64, petit-boutiste), du domaine, puis du contenu signé. La longueur rend la séparation sans ambiguïté. Le profil utilise le domaine `akiba/pow/profile/v1` et sa clé publique d'identité.
- **Chaîne Equi-X** pour un nonce : `défi (32) || nonce (u64 LE) || effort (u32 LE)`. L'effort fait partie de la chaîne : une preuve faite pour un effort ne vaut pour aucun autre.
- **Test d'effort** (Tor, hs-pow v1) : pour chaque solution `S` de cette chaîne, `R` = les 4 premiers octets de `SHA-256(défi || nonce || effort || S)`, lus en gros-boutiste ; la solution est gardée si `R * effort <= u32::MAX` (calcul sur 64 bits, sans débordement). Il faut donc en moyenne `effort` solutions, soit environ `effort / 2` résolutions Equi-X (environ 2 solutions par nonce).
- **Seul écart avec Tor** : SHA-256 au lieu de Blake2b pour `R`, parce que SHA-256 est déjà la fonction de hachage du protocole. Le préfixe de Tor (`Tor hs intro v1`, identité du service, graine) est remplacé par le défi, qui porte déjà le domaine et le contenu.
- **Résoudre** essaie les nonces à partir de 0 ; les quelques chaînes qui ne donnent pas de programme HashX valable sont sautées, comme chez Tor. **Vérifier** fait d'abord le test d'effort (un SHA-256), puis la vérification Equi-X de la crate. La vérification ne résout jamais et ne panique sur aucune entrée (test proptest).

### 3. Efforts

| Sorte (`Effort`) | Usage | Effort | Attendu sur le PC de développement |
|---|---|---|---|
| `Message` | Message d'un salon public | 62 | 0,199 s |
| `Request` | Demande d'entrée, demande de contact venue d'un salon public, entrée de la liste | 930 | 2,98 s |
| `Profile` | Preuve du profil, une fois par identité | 18 600 | 59,6 s |

Les valeurs sont des constantes de `akiba-proto` (`MESSAGE_EFFORT`, `REQUEST_EFFORT`, `PROFILE_EFFORT`). Changer une valeur change le protocole : une preuve faite avec l'ancienne valeur ne vérifie plus. Pour le profil, une preuve rangée qui ne vérifie plus est recalculée à l'ouverture suivante.

### 4. Mesures

Commande : `cargo run -q --release -p akiba-proto --example pow_bench` (options `--trials N`, 20 par défaut pour les messages et les demandes, et `--profile-trials N`, 3 par défaut pour le profil). Elle affiche la durée moyenne d'une résolution Equi-X, le nombre moyen de solutions par nonce, la durée attendue de chaque effort, la durée d'une vérification, puis la durée moyenne de chaque effort sur des défis tirés au hasard.

Machine : PC de développement, AMD Ryzen 7 5800X (8 cœurs), Windows 11, un seul cœur utilisé. La mesure du porteur sur sa machine la plus modeste n'est pas encore disponible : les efforts sont calibrés ici, à refaire avec la même commande.

- HashX compilé (`Compiled`) ; une résolution (un nonce) : **6,29 ms** (même valeur à chaque passage), de 1,92 à 2,11 solutions par nonce selon le passage, 1,96 retenu. HashX interprété : 176 ms par résolution, 28 fois plus.
- Vérification : **39 µs** (HashX interprété, celle d'Akiba), de 33 à 36 µs compilé.
- Efforts calibrés à partir de la durée d'une résolution, la mesure la plus stable (500 nonces), pour 0,2 s, 3 s et 1 min.
- Durées mesurées (le nombre d'essais suit une loi géométrique : l'écart type est de l'ordre de la moyenne, une moyenne sur 20 essais reste à environ 20 % près) :
  - premier passage, 20 essais : message 0,166 s, demande 2,04 s ; profil 48,9 s sur 3 essais (de 3,1 s à 118 s) ;
  - deuxième passage, 100 essais : message 0,222 s, demande 3,08 s ;
  - troisième passage, 20 essais : message 0,186 s, demande 2,88 s ; profil 28,3 s sur 3 essais (de 8,5 s à 57 s).
- Les moyennes sur 100 essais tombent sur la cible (0,2 s et 3 s). Pour le profil, 6 essais ne suffisent pas à juger (moyenne 38,6 s, écart type attendu de l'ordre de 25 s sur une telle moyenne) : la référence est la durée attendue, 59,6 s, tirée de la durée d'une résolution. Un passage plus long : `--trials 0 --profile-trials 20` (environ 20 min).

### 5. Code machine à l'exécution (fonctionnalité `compiler`)

- La fonctionnalité par défaut `compiler` de `equix` est gardée : pour résoudre, HashX est compilé en code machine (x86-64 ou aarch64, avec `dynasmrt`), avec repli sur l'interpréteur si le système refuse. C'est le réglage par défaut des services onion de Tor. Sans lui, une personne honnête paierait bien plus cher qu'un attaquant qui compile, lui : 28 fois plus mesuré ici (176 ms par résolution interprétée au lieu de 6,29 ms). Sur un système qui refuse la compilation (par exemple un macOS durci sans le droit de compiler à la volée), la résolution passe à l'interpréteur : environ 5,5 s pour un message et 28 min pour le profil sur le PC de développement. La ligne « HashX runtime for solving » de `pow_bench` dit lequel sert : à vérifier sur macOS lors de l'essai réel ou en CI.
- **Risque** : de la mémoire exécutable est produite à partir d'une graine, la chaîne Equi-X. Pour résoudre, cette graine vient de notre propre contenu. Pour vérifier, le nonce est choisi par l'expéditeur : Akiba vérifie donc avec HashX **interprété** (`RuntimeOption::InterpretOnly`), sans aucun code machine fait d'une graine choisie par quelqu'un d'autre. Le résultat est le même ; la vérification reste sous la milliseconde (39 µs mesurées, au lieu de 33 µs compilé).
- En test, `equix`, `hashx` et `dynasmrt` sont optimisés (`opt-level = 3`, comme argon2) ; les tests ne résolvent jamais à l'effort d'une demande ni du profil. L'effort du profil peut être abaissé dans les tests seulement (`fast_profile_work_for_tests`, fonctionnalité `test-hooks`, jamais dans une compilation de l'application).

### 6. Ce qu'un GPU change

- Equi-X a été conçu pour que le processeur reste le matériel le plus efficace : chaque nonce donne un programme HashX différent, tiré au hasard et plein de branches et de multiplications, ce qui gêne les GPU (un même code exécuté en lots) et rend un circuit dédié (ASIC) peu rentable. Sa mémoire de résolution est d'environ 1,9 Mo par instance.
- Je ne connais pas de mesure publique fiable d'un solveur Equi-X sur GPU : je ne donne pas de chiffre. Si un tel solveur apparaît, un attaquant gagnerait un facteur sur les messages publics et les demandes ; les plafonds par auteur, les limites de débit et le mode lent (ADR 0016) restent les bornes.
- Un attaquant avec beaucoup de cœurs (machine puissante, réseau de machines) garde un avantage linéaire : la preuve de travail freine, elle n'empêche pas. C'est pourquoi la preuve du profil s'ajoute à celle de chaque message : une nouvelle identité coûte une minute de calcul avant le premier message.

### 7. Licence

- `equix` et `hashx` sont sous **LGPL-3.0-only** ; `dynasm` et `dynasmrt` sous MPL-2.0. `cargo deny` les refuse avec la configuration du projet : une exception par crate est ajoutée dans `deny.toml`, comme pour hpke-rs (MPL-2.0).
- Ces crates sont utilisées sans modification. La LGPL demande qu'un utilisateur puisse remplacer la bibliothèque : le code source d'Akiba est public, on peut le recompiler avec une version modifiée de `equix` ou `hashx`.
- Le porteur a accepté la LGPL le 26/12/2026.
- **Repli** prévu si la LGPL devenait un obstacle : Argon2id (crate `argon2`, déjà là) à petite mémoire, avec le même test d'effort sur sa sortie. La vérification coûterait alors autant qu'une tentative (de l'ordre de la milliseconde à petite mémoire au lieu de quelques dizaines de microsecondes), ce qui pèse sur les relais qui vérifient chaque message public.

## Conséquences

- Nouvelle dépendance directe `equix` dans `akiba-proto` (et `hashx`, `dynasm`, `dynasmrt`, `fixed-capacity-vec`, `proc-macro-error3` par elle), ligne dans `docs/dependances.md`.
- `akiba-proto::pow` : `Effort`, `Work`, `challenge`, `solve`, `verify`, `ProfileWork`. Les messages, demandes et entrées de la liste qui portent une preuve arrivent aux tâches suivantes du plan 5.
- Profil : la preuve est calculée à la création (`Runtime::create_profile`, déjà dans une tâche bloquante de l'interface : environ une minute de plus) et rangée scellée avec la clé du profil (table `Profile`, clé `work`). Un profil plus ancien la calcule une fois, sur un fil à part, à sa prochaine ouverture, et la scelle ; `OpenProfile::profile_work()` vaut `None` jusque-là. Fermer le profil n'attend pas le calcul : il reprend à l'ouverture suivante.
- Le calibrage est à refaire sur la machine la plus modeste du porteur ; changer un effort change le protocole (version à suivre au moment où les salons publics sont livrés).
