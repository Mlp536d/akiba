# 0013 - Exception à `forbid(unsafe_code)` pour le code généré par Slint

- **Date** : 23/12/2026
- **Statut** : acceptée (choix 1 et 15 du [plan 2](../superpowers/plans/2026-12-19-akiba-plan-2-contacts.md), validés par le porteur le 19/12/2026). Seule exception à la règle 8 de `CLAUDE.md`.

## Contexte

La règle 8 interdit `unsafe` sans ADR, et tout le workspace est en `unsafe_code = "forbid"`. L'interface est en Slint (ADR 0007). Or le code Rust que Slint génère à partir des fichiers `.slint` contient des macros marquées `#[allow(unsafe_code)]` : `forbid` les refuse (erreur E0453), seul `deny` les accepte.

Mais sous `deny`, n'importe quel code écrit à la main peut s'exempter de la même façon, par un simple `#[allow(unsafe_code)]`. Passer toute l'interface en `deny` ferait donc perdre la garantie.

## Décision

Deux crates :

| Crate | Contenu | Lint |
|---|---|---|
| `akiba-ui-generated` | Fichiers `.slint`, `build.rs`, et un `src/lib.rs` réduit à `slint::include_modules!();` | `unsafe_code = "deny"`, dans sa propre table `[lints.rust]` |
| `akiba-ui` | Tout le code d'interface écrit à la main, et le binaire `akiba` | `forbid`, celui du workspace |

Le test `no_unsafe_in_handwritten_code` (`crates/akiba-policy/tests/repo.rs`) garde la frontière :

- `src/lib.rs` d'`akiba-ui-generated` ne contient que `include_modules!` et des lignes `pub use` ;
- `akiba-ui-generated` est la seule crate en `deny`, toutes les autres héritent de `forbid` ;
- aucun `unsafe` et aucun assouplissement du lint dans les sources, les tests et les `build.rs` écrits à la main.

Vérifié avec Slint 1.19.1 : les types générés s'utilisent sans restriction depuis `akiba-ui`. Un `#[allow(unsafe_code)]` planté dans `akiba-ui` est refusé par le compilateur et par le test.

## Conséquences

- La macro `slint::slint!` est inutilisable dans `akiba-ui`, tests compris : tout composant passe par un fichier `.slint` d'`akiba-ui-generated`. Les fenêtres qui ne servent qu'aux tests sont dans `ui/test.slint`, compilé seulement avec la fonctionnalité `test-hooks`, que seuls les tests activent.
- L'exception couvre le code généré et les macros de Slint, pas les bibliothèques : comme toute dépendance, Slint et ses crates contiennent leur propre `unsafe`, hors de portée de ce lint.
- **À revérifier à chaque montée de Slint** : si le code généré n'a plus besoin de l'exception, repasser en `forbid` et fusionner les deux crates.
