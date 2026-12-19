# Spike MLS - groupes OpenMLS avec la suite X-Wing

- **Date** : 19/12/2026
- **Plan** : plan 0, tâche 2 (ADR 0003 et 0008)
- **Code** : `spikes/mls-xwing/` (programme `spike-mls`, scénarios en tests `#[test]` dans `src/main.rs`)
- **Machine** : PC de développement sous Windows 11 Pro (10.0.26300), AMD Ryzen 7 5800X (8 cœurs, 16 fils, 4,2 GHz), 64 Go de mémoire. Tests exécutés sous Windows : le spike ne fait que du calcul, Linux et macOS ne font pas partie des mesures.
- **Conclusion** : critère de succès atteint. Les étapes 1 à 4 passent, le commit d'ajout à 100 membres fait au plus 126 Kio (1 membre ajouté) et 268 Kio (99 membres ajoutés d'un coup). Une réserve forte sur les versions : la dernière version stable d'OpenMLS (0.9.2) embarque libcrux-kem 0.0.9, touché par RUSTSEC-2026-0331, et le spike montre que la panique est atteignable par une KeyPackage forgée (étape 7).

## Versions

| Élément | Version |
|---|---|
| Rust | 1.100.1 (`rust-toolchain.toml` du dépôt) |
| openmls | 0.9.2 (publiée le 22/10/2026), fonctionnalité `draft-ietf-mls-pq-ciphersuites` |
| openmls_libcrux_crypto | 0.4.0 (25/08/2026), fonctionnalité `draft-ietf-mls-pq-ciphersuites` |
| openmls_traits | 0.6.0 (25/08/2026) |
| openmls_memory_storage | 0.6.0 (stockage en mémoire, fourni par `openmls_libcrux_crypto::Provider`) |
| hpke-rs, hpke-rs-crypto, hpke-rs-libcrux | 0.7.0 |
| libcrux-kem | 0.0.9 (15/07/2026), imposée par hpke-rs-libcrux 0.7.0 (`=0.0.9`) |
| libcrux-ml-kem | 0.0.10 |
| libcrux-hmac-drbg | 0.0.1, imposée par openmls_libcrux_crypto 0.4.0 |
| libcrux-ed25519 | 0.0.9 |
| libcrux-ecdh, libcrux-curve25519, libcrux-hkdf, libcrux-hmac, libcrux-sha2 | 0.0.8 |
| libcrux-aead, libcrux-chacha20poly1305, libcrux-aes | 0.0.9 |
| libcrux-sha3 | 0.0.10 |

Versions candidates à la date du spike, non stables : openmls 0.10.0-rc.3 et openmls_libcrux_crypto 0.5.0-rc.3 (15/12/2026), qui passent à hpke-rs-libcrux 0.8.3 et libcrux-kem 0.0.12.

Dépendances directes : `openmls`, `openmls_libcrux_crypto`, `openmls_traits`. 96 crates compilées. `openmls_basic_credential` n'est **pas** utilisé : il tire ed25519-dalek, p256, p384 et ml-dsa (RustCrypto). Le spike signe en Ed25519 par le fournisseur libcrux lui-même (un `Signer` de 20 lignes sur `OpenMlsCrypto::sign`), si bien que toutes les primitives viennent de libcrux, à une exception près : l'aléa des encapsulations HPKE (chemins des commits, Welcome) vient de `rand_chacha::ChaCha20Rng`, alimenté par le système, dans hpke-rs-libcrux (crate `chacha20` de RustCrypto). Le reste de l'aléa d'OpenMLS passe par le HMAC-DRBG de libcrux.

## La suite X-Wing

- Nom exact : `Ciphersuite::MLS_256_XWING_CHACHA20POLY1305_SHA256_Ed25519`, code **0x004D**. Elle n'existe qu'avec la fonctionnalité `draft-ietf-mls-pq-ciphersuites` d'`openmls` et d'`openmls_libcrux_crypto`.
- KEM : X-Wing draft-06 (`HpkeKemType::XWingKemDraft6`, code HPKE 0x647A côté hpke-rs). Clé publique de 1 216 octets (ML-KEM-768 1 184 + X25519 32), sortie du KEM de 1 120 octets.
- Fournisseurs : `openmls_libcrux_crypto` 0.4.0 est le seul à l'annoncer. `openmls_rust_crypto` 0.6.0 ne l'annonce pas ; il propose à la place les suites hybrides du brouillon IETF `draft-ietf-mls-pq-ciphersuites` (`MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519`, code provisoire 0x004F, et `..._AES256GCM_SHA384_Ed25519`, 0x004E). `openmls_libcrux_crypto` 0.5.0-rc.3 ajoute ces suites IETF à côté de 0x004D.
- Le test de l'étape 1 vérifie que le groupe utilise bien 0x004D et que les clés de feuille et les clés d'initialisation des KeyPackages font 1 216 octets.

## Le programme

`spikes/mls-xwing/src/main.rs` :

- **Un membre = un `Client`** : son propre fournisseur (`openmls_libcrux_crypto::Provider`, crypto libcrux et stockage en mémoire), sa paire Ed25519, sa `BasicCredential` (le pseudo) et son `MlsGroup`. Tous les messages passent par des octets (`tls_serialize_detached` puis `MlsMessageIn::tls_deserialize_exact`), comme sur le réseau. Format par défaut d'OpenMLS : messages de gestion chiffrés (`PURE_CIPHERTEXT_WIRE_FORMAT_POLICY`), arbre transmis dans le Welcome (`use_ratchet_tree_extension`).
- **Rôles** : donnée applicative, pas MLS. Une table `Roles` associe l'identité (ici le pseudo) à `Owner`, `Moderator { appointed_at }` ou `Member`. Aucune extension MLS n'a été nécessaire.
- **Règle** (`check_proposal`, `check_commit`), appliquée à chaque proposition d'un commit reçu, qu'elle soit dans le commit ou référencée, et à la nouvelle feuille de l'auteur du commit :
  - ajout : seulement par le owner ou un modérateur, et seulement pour une identité nouvelle (ni déjà dans le groupe, ni dans la table des rôles, ni deux fois dans le même commit) ;
  - retrait de sa propre feuille (départ, `/part`) : par n'importe qui. Le départ se reconnaît à l'**index de feuille** (la feuille retirée est celle de l'auteur de la proposition), pas à l'identité ;
  - retrait d'un autre : seulement par le owner ou un modérateur, et jamais celui du owner ;
  - `Update` (ses propres clés) et `SelfRemove` (son propre départ) : par n'importe qui ;
  - **continuité de l'identité** : la nouvelle feuille d'un `Update`, et celle du chemin de mise à jour d'un commit (`StagedCommit::update_path_leaf_node()`), doit porter la même identité que la feuille qu'elle remplace. OpenMLS ne le vérifie pas : il laisse un membre changer de credential (`LeafNodeParameters::builder().with_credential_with_key`). Ce sont les credentials que liste `StagedCommit::credentials_to_verify()` (chemin de mise à jour, `Update`, `Add`) ;
  - tout autre type (PSK, ReInit, ExternalInit, GroupContextExtensions, Custom) : refusé.
  Un bannissement est un retrait plus une inscription dans la liste des bannis (donnée applicative) : même règle que le retrait.
- **Départage** (`rank`, `resolve_epoch`) : clé de tri (classe de rôle, époque de nomination du modérateur, SHA-256 des octets du commit), la plus petite gagne. L'empreinte est calculée par `OpenMlsCrypto::hash` de libcrux.
- **Mesures** (`measure`, `hpke_roundtrip`) : appelées par `main` et par les tests des étapes 5 et 6.

Commandes, depuis `spikes/mls-xwing` :

- `cargo test --release` : 12 tests, tous verts, 3,76 s ;
- `cargo test` (debug) : 12 tests, tous verts, 138 s (surtout l'étape 5) ;
- `cargo run --release` : mesures des étapes 5 et 6, 62 s (lancé 3 fois : 62,3 / 62,0 / 62,8 s), surtout pour remplir l'arbre de 100 membres ;
- `cargo clippy --all-targets -- -D warnings` et `cargo fmt --check` passent. Aucun `unsafe` (`unsafe_code = "forbid"`).

```
running 12 tests
test tests::step4_rank_orders_owner_then_earliest_moderator_then_hash ... ok
test tests::step6_hpke_xwing_roundtrip_2k ... ok
test tests::step7_short_xwing_key_in_key_package_panics_the_adder ... ok
test tests::step2_plain_member_commits_a_moderator_proposal ... ok
test tests::step1_group_of_three_messages_key_renewal_and_removal ... ok
test tests::step3_members_accept_departure_and_own_key_renewal ... ok
test tests::step3_members_refuse_a_member_renaming_herself ... ok
test tests::step4_plain_members_tie_break_on_smallest_hash ... ok
test tests::step3_members_refuse_unauthorized_commits ... ok
test tests::step4_concurrent_commits_owner_wins_and_moderator_retries ... ok
test tests::step3_members_refuse_an_invitee_named_like_a_member ... ok
test tests::step5_sizes_and_timings ... ok

test result: ok. 12 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 3.76s
```

## Étape 1 - Groupe de 3

Test `step1_group_of_three_messages_key_renewal_and_removal`. kenji (owner) crée le groupe et ajoute lina (modératrice, nommée à l'époque 1) et noor dans un seul commit ; elles rejoignent par le Welcome. Le test vérifie :

- la suite du groupe (0x004D) et la taille X-Wing des clés ;
- des messages de kenji, noor et lina, chacun lu par les deux autres avec le texte exact ;
- le renouvellement des clés de noor (`self_update`, commit avec chemin) : clé de feuille changée, kenji et lina acceptent selon la règle, tous à l'époque 2, messages toujours lisibles ;
- le retrait de noor par kenji : lina passe à l'époque 3, le commit reçu par noor indique `self_removed()`, son groupe devient inactif, elle ne peut plus lire le message suivant de kenji.

## Étape 2 - Validation par un simple membre

Test `step2_plain_member_commits_a_moderator_proposal`. Écart assumé : le groupe de l'étape 1 n'a pas de sam, le test part donc d'un salon kenji, lina, noor, sam (décision du contrôleur).

- lina (modératrice) envoie une proposition de retrait de sam (`propose_remove_member`). kenji, noor et sam la reçoivent, la vérifient selon la règle et la rangent (`store_pending_proposal`).
- noor, simple membre, valide par référence (`commit_to_pending_proposals`).
- Chez kenji, lina et sam, le commit préparé contient une seule proposition, **par référence** (`ProposalOrRefType::Reference`), dont l'**auteur est lina** et non noor : la règle porte sur l'auteur de la proposition, pas sur celui qui valide. Le commit est accepté.
- kenji, lina et noor sont à la même époque (départ + 1), sam est inactif, le groupe compte 3 membres et les messages passent.

## Étape 3 - Refus d'une validation non autorisée

### L'API

Un commit reçu se prépare sans s'appliquer :

1. `MlsGroup::process_message(provider, message)` déchiffre et vérifie le commit, et rend `ProcessedMessage` ; `sender()` donne l'auteur du commit (`Sender::Member(index)`), `credential()` son identité.
2. `into_content()` donne `ProcessedMessageContent::StagedCommitMessage(Box<StagedCommit>)`. Rien n'est appliqué à ce stade.
3. `StagedCommit` expose les propositions : `queued_proposals()` (toutes), `add_proposals()`, `remove_proposals()`, `update_proposals()`, `psk_proposals()`. Chaque `QueuedProposal` donne `proposal()` (le contenu, par exemple `Proposal::Remove(r)` et `r.removed()`), `sender()` (l'auteur de la **proposition**, distinct de l'auteur du commit pour une proposition par référence) et `proposal_or_ref_type()`. Aussi : `update_path_leaf_node()` (nouvelle feuille de l'auteur), `self_removed()`, `group_context()`, `epoch()`.
4. Accepter : `MlsGroup::merge_staged_commit(provider, staged)`. Refuser : ne pas l'appliquer, simplement laisser tomber le `StagedCommit`.

Les propositions isolées passent par le même chemin : `ProcessedMessageContent::ProposalMessage(Box<QueuedProposal>)`, à vérifier avant `store_pending_proposal`.

### Ce que montrent les tests

Test `step3_members_refuse_unauthorized_commits`, salon kenji, lina, noor, sam :

- noor valide un commit qui contient sa propre proposition (dans le commit, `ProposalOrRefType::Proposal`) de retrait de kenji. kenji, lina et sam préparent le commit, voient une proposition `Remove(kenji)` dont l'auteur est noor, et la règle répond `OwnerRemoved { proposer: "noor" }`. Le commit n'est pas appliqué : tous restent à l'ancienne époque, sans nouvelle entrée dans leur stockage. Le stockage n'est pas pour autant intact : déchiffrer le commit fait avancer le cliquet de noor chez chacun, et le test vérifie, en comparant toutes les entrées (clés et valeurs) avant et après, que seule l'entrée `MessageSecrets` est réécrite. noor abandonne son commit en attente (`clear_pending_commit`) ; les messages de kenji et de noor passent toujours à l'ancienne époque.
- noor tente de retirer sam : refus `RemoveByPlainMember`. noor tente d'ajouter yuki : refus `AddByPlainMember`.
- noor envoie une proposition isolée de retrait de sam : les autres la refusent et ne la rangent pas. Le commit de noor qui la référence ne peut alors même pas être traité (`process_message` échoue avec `InvalidCommit(MissingProposal)`). Refuser une proposition suffit donc à refuser tout commit qui la reprend.
- Fin du test : tous à l'époque de départ, messages lisibles.

Test `step3_members_refuse_a_member_renaming_herself` :

- noor envoie une proposition `Update` dont la nouvelle feuille porte le credential « kenji » (même clé de signature) : kenji, lina et sam la refusent (`IdentityChanged { member: "noor", claimed: "kenji" }`) ;
- noor fait un commit sans proposition, dont le chemin de mise à jour porte « kenji » : kenji et lina le refusent de même et restent à l'époque de départ ;
- **OpenMLS, lui, l'accepte** : sam l'applique sans la règle, le commit préparé montre « kenji » dans `update_path_leaf_node()` et dans `credentials_to_verify()`, et l'arbre de sam compte ensuite deux « kenji » ;
- sur cette branche, la fausse kenji propose de retirer le vrai : refus `OwnerRemoved`, parce que le départ se reconnaît à l'index de feuille (l'ancienne règle, qui comparait les identités, l'aurait pris pour un départ). Mais son retrait de lina passe la règle, puisque les rôles suivent l'identité : sans la continuité de l'identité, un membre renommé hérite des droits du owner ;
- kenji et lina, qui ont appliqué la règle, gardent un seul « kenji » et échangent toujours.

Test `step3_members_refuse_an_invitee_named_like_a_member` : lina (modératrice) ajoute un invité dont la KeyPackage dit « kenji » : refus `DuplicateIdentity { proposer: "lina", claimed: "kenji" }` ; deux invités « yuki » dans le même commit : même refus ; un seul « yuki » : accepté, il rejoint et lit le salon.

Test `step3_members_accept_departure_and_own_key_renewal` : sam quitte le salon (`leave_group`, proposition de retrait de lui-même), noor valide le départ, tous l'acceptent ; puis noor renouvelle ses clés, accepté aussi. Époques départ + 1 puis + 2.

Un membre malveillant qui appliquerait quand même son propre commit refusé se retrouverait seul sur une branche : les autres ne le suivent pas, il ne peut plus lire ni être lu.

## Étape 4 - Validations simultanées

### kenji contre lina

Test `step4_concurrent_commits_owner_wins_and_moderator_retries`, salon kenji, lina (modératrice nommée à l'époque 1), noor, sam :

- À la même époque, kenji valide l'ajout de yuki et lina le retrait de sam. Aucun des deux n'applique son commit tout de suite.
- Chaque membre reçoit les deux commits, dans un ordre différent (kenji puis lina pour kenji et sam, lina puis kenji pour lina et noor), et applique `resolve_epoch` : préparer chaque commit (ou reconnaître le sien), écarter ceux que la règle refuse, garder le mieux classé, l'appliquer, laisser tomber les autres. Tous gardent celui de kenji ; yuki rejoint par le Welcome de kenji. Tous à l'époque départ + 1, 5 membres, messages lisibles.
- lina refait son retrait de sam sur la nouvelle époque ; tous l'acceptent, y compris yuki. Époque départ + 2.

Test `step4_plain_members_tie_break_on_smallest_hash` : noor et sam renouvellent leurs clés à la même époque ; tous gardent le commit au plus petit SHA-256, le perdant renouvelle ensuite ses clés sur la nouvelle époque. Test `step4_rank_orders_owner_then_earliest_moderator_then_hash` : owner avant modérateurs, modérateur nommé à l'époque 1 avant celui nommé à l'époque 7, modérateurs avant simples membres, puis empreinte.

### Se débarrasser de la validation écartée

- **Chez les autres membres** : le `StagedCommit` écarté n'est pas appliqué, il suffit de le laisser tomber. Une copie qui arrive en retard, après l'application du gagnant, est refusée par OpenMLS lui-même (`ValidationError(WrongEpoch)`) et ne modifie aucune entrée du stockage.
- **Chez son auteur** (lina) : appliquer le commit gagnant (`merge_staged_commit`) efface aussi son commit en attente ; `pending_commit()` revient à `None`. `clear_pending_commit` fait la même chose sans appliquer de commit (cas de noor à l'étape 3). La preuve qu'il ne reste rien est `pending_commit()` à `None`, et le stockage le confirme : pendant l'attente, l'entrée `GroupState` de lina (où vit le commit en attente) diffère de celle de noor ; après l'application du commit de kenji, elle lui est identique octet pour octet, et lina a les mêmes types d'entrées en même nombre que noor, qui n'a rien validé. Le nombre d'entrées seul ne voyait rien : 11 avant, pendant et après.
- **Proposition par référence** : les propositions en attente sont vidées au changement d'époque ; l'auteur doit les renvoyer.

### Ce que le spike ne règle pas

- Le départage suppose que chaque membre **attende** avant d'appliquer un commit, y compris le sien, le temps de recevoir les commits concurrents de la même époque. Un membre qui applique trop tôt un commit perdant se retrouve sur une branche : OpenMLS ne sait pas revenir en arrière une fois le commit appliqué. Pour le plan 2 (conversations à 2), et le plan 3 pour les salons : une fenêtre de collecte par époque, et une sortie de secours. OpenMLS 0.9.2 propose une fonctionnalité `fork-resolution` (retirer puis rajouter les membres partis sur la mauvaise branche, ou recréer le groupe) ; elle n'a pas été essayée.
- Un commit refusé n'envoie aucun refus explicite : son auteur le comprend parce que personne ne le suit. Il faut un délai au bout duquel il abandonne son commit en attente.
- L'identité de la table des rôles est ici le pseudo de la `BasicCredential`. Dans Akiba ce sera la clé publique Ed25519 du membre ; il faudra alors une règle explicite pour le changement de clé de signature (`self_update_with_new_signer`), qui change aussi l'identité.

## Étape 5 - Tailles et temps

Commande : `cargo run --release` (3 lancements ; les tailles sont identiques d'un lancement à l'autre). Temps sur une seule machine, sans réseau : chaque membre est un objet du même processus. « Traitement » = préparation du commit, vérification de la règle et application, médiane sur les membres (maximum entre parenthèses), lancement 1 ; les autres lancements diffèrent de moins de 0,1 ms sauf mention.

Déroulé pour N = 20 et N = 100 : création du groupe par un seul commit qui ajoute N - 1 membres, adhésion de chacun par le Welcome, puis ajout d'un membre de plus (N + 1), message applicatif de 1 Kio, renouvellement des clés d'un simple membre, retrait du dernier arrivé. Deux états de l'arbre :

- **arbre creux** : juste après le commit de création, la plupart des nœuds internes sont vides, donc un commit doit chiffrer le secret de chemin pour presque chaque feuille. C'est le pire cas pour la taille ;
- **arbre plein** : chaque membre a renouvelé ses clés une fois, comme il le fera pour la règle des 12 h. Tous les nœuds internes ont une clé. C'est le régime normal.

### Arbre creux

| Élément | 20 membres | 100 membres |
|---|---|---|
| KeyPackage | 2 670 octets (2,6 Kio), 0,28 ms (max 0,64) | 2 670 octets, 0,27 ms (max 0,37) |
| Commit de création (19 ou 99 ajouts) | 58 476 octets (57,1 Kio), 9,5 ms | **274 834 octets (268,4 Kio)**, 74,8 ms (74,8 à 80,8 ms sur 3 lancements) |
| Welcome de création (19 ou 99 destinataires, arbre inclus) | 57 761 octets (56,4 Kio), adhésion 2,9 ms (max 3,5) | 270 347 octets (264,0 Kio), adhésion 11,9 ms (max 13,2) |
| Arbre exporté | 33 943 octets (33,1 Kio) | 147 249 octets (143,8 Kio) |
| Commit d'ajout d'un membre | 32 607 octets (31,8 Kio), création 2,8 ms, traitement 1,7 ms (max 2,0) | **128 734 octets (125,7 Kio)**, création 7,9 ms, traitement 4,9 ms (max 5,3) |
| Welcome du nouveau membre (arbre de 21 ou 101) | 36 806 octets (35,9 Kio), adhésion 2,9 ms | 150 113 octets (146,6 Kio), adhésion 11,7 ms |
| Message applicatif de 1 Kio | 1 170 octets, chiffrement 0,09 ms, déchiffrement 0,10 ms | 1 170 octets, chiffrement 0,11 ms, déchiffrement 0,10 ms |
| Commit de renouvellement des clés (simple membre) | 22 907 octets (22,4 Kio), création 1,8 ms, traitement 1,6 ms (max 2,5) | 90 927 octets (88,8 Kio), création 5,4 ms, traitement 4,6 ms (max 5,6) |
| Commit de retrait d'un membre | 21 742 octets (21,2 Kio), création 2,0 ms, traitement 1,6 ms (max 1,7) | 89 762 octets (87,7 Kio), création 5,7 ms, traitement 4,6 ms (max 5,5) |

### Arbre plein

KeyPackage, commit et Welcome de création : identiques à l'arbre creux, puisqu'ils précèdent le remplissage.

| Élément | 20 membres | 100 membres |
|---|---|---|
| Arbre exporté | 51 808 octets (50,6 Kio) | 264 208 octets (258,0 Kio) |
| Commit d'ajout d'un membre | 16 209 octets (15,8 Kio), création 2,8 ms, traitement 2,0 ms (max 2,1) | **20 996 octets (20,5 Kio)**, création 8,7 ms (11,9 ms au 3e lancement), traitement 6,4 ms (max 6,7) |
| Welcome du nouveau membre (arbre de 21 ou 101) | 54 671 octets (53,4 Kio), adhésion 3,8 ms | 267 076 octets (260,8 Kio), adhésion 19,2 ms |
| Message applicatif de 1 Kio | 1 170 octets, chiffrement 0,09 ms, déchiffrement 0,10 ms | 1 170 octets, chiffrement 0,11 ms, déchiffrement 0,11 ms |
| Commit de renouvellement des clés (simple membre) | 14 706 octets (14,4 Kio), création 1,9 ms, traitement 1,8 ms (max 1,9) | 19 492 octets (19,0 Kio), création 5,6 ms, traitement 6,2 ms (max 6,4) |
| Commit de retrait d'un membre | 13 541 octets (13,2 Kio), création 2,0 ms, traitement 1,8 ms (max 1,9) | 19 498 octets (19,0 Kio), création 5,8 ms, traitement 6,2 ms (max 7,5) |

Lecture :

- Tout reste très loin de 1 Mo. Le plus gros message est le commit de création d'un salon de 100 en une fois (268 Kio) ; au débit mesuré par le spike Tor (environ 800 Kio/s en envoi), il part en moins d'une demi-seconde.
- Dans un arbre plein, un commit coûte environ 20 Kio à 100 membres, contre 126 Kio dans un arbre creux : renouveler régulièrement les clés garde aussi les commits petits.
- Le Welcome d'un nouveau membre porte tout l'arbre (147 à 261 Kio à 100 membres). On pourrait l'envoyer à part, la taille totale ne change pas.
- Un message de 1 Kio en fait 1 170 : 146 octets de surcoût, sans bourrage (réglage `padding_size` d'OpenMLS à 0 par défaut). La longueur exacte du message se voit ; le plan 2 doit fixer un bourrage.
- Le calcul n'est jamais le facteur limitant : au plus 19 ms pour une adhésion à 100, 6,4 ms (médiane) pour traiter un commit, 0,1 ms par message.

## Étape 6 - HPKE X-Wing

Test `step6_hpke_xwing_roundtrip_2k` et `cargo run --release`. Même fournisseur (`openmls_libcrux_crypto`), configuration HPKE de la suite (`CIPHERSUITE.hpke_config()` : X-Wing draft-06, HKDF-SHA256, ChaCha20-Poly1305), par les fonctions `derive_hpke_keypair`, `hpke_seal` et `hpke_open` du trait `OpenMlsCrypto`.

- Chiffrement puis déchiffrement de 2 048 octets : texte retrouvé à l'identique.
- Tailles : clé publique 1 216 octets, sortie du KEM 1 120 octets, texte chiffré 2 064 octets (2 048 + 16 de tag). Total transmis : 3 184 octets plus l'encodage.
- Temps (3 lancements) : génération de la paire 0,07 / 0,13 / 0,07 ms, chiffrement 0,12 / 0,14 / 0,13 ms, déchiffrement 0,13 ms.
- Refus vérifiés : mauvaises données associées, texte chiffré modifié d'un bit, mauvaise clé privée.

Pas de nouvelle dépendance pour les demandes de contact : HPKE est déjà dans le fournisseur.

## Étape 7 - Versions et avis de sécurité

### `cargo audit`

`cargo audit` sur `spikes/mls-xwing/Cargo.lock` (263 crates dans le fichier, 96 compilées), cargo-audit 0.23.0, base d'avis RustSec du 19/12/2026 (commit `5b2b785` du 19/12/2026 à 08:11, 1 662 avis) : **6 vulnérabilités, 1 avertissement**.

| Crate | Avis | Compilée ? | Effet pour Akiba |
|---|---|---|---|
| libcrux-kem 0.0.9 | **RUSTSEC-2026-0331** (élevée, 8,7) : panique au décodage d'une clé hybride trop courte. Corrigée en 0.0.10 | oui | **Atteignable**, voir ci-dessous |
| libcrux-kem 0.0.9 | RUSTSEC-2026-0330 (moyenne, 5,6) : panique sur une graine d'encapsulation trop courte. Corrigée en 0.0.10 | oui | Non atteinte : la fonction visée est `encapsulate_derand`, et hpke-rs-libcrux appelle `encapsulate` avec le générateur local |
| libcrux-hmac-drbg 0.0.1 | RUSTSEC-2026-0329 (élevée, 8,2) : panique si l'on demande un multiple de 65 536 octets d'aléa. Corrigée en 0.0.2 | oui | Non atteinte : la fonction visée est `HmacDrbgRng::fill_bytes`, et `openmls_libcrux_crypto` appelle `generate` par blocs de 65 536 octets au plus |
| crypto-bigint 0.5.5 | RUSTSEC-2026-0387 | non (seulement dans `Cargo.lock`) | Aucun |
| curve25519-dalek 4.1.3 | RUSTSEC-2026-0620 | non | Aucun |
| libsqlite3-sys 0.35.0 | RUSTSEC-2026-0459 | non | Aucun |
| proc-macro-error2 2.0.1 | RUSTSEC-2026-0173, non maintenue | oui, à la compilation (macros de hax-lib, via libcrux) | Aucun à l'exécution |

Les deux crates libcrux vulnérables sont **figées** par la version stable : hpke-rs-libcrux 0.7.0 exige `libcrux-kem = 0.0.9`, et openmls_libcrux_crypto 0.4.0 exige `libcrux-hmac-drbg ^0.0.1`. Aucune mise à jour possible sans passer à la 0.10 d'OpenMLS.

### RUSTSEC-2026-0331 est atteignable

Test `step7_short_xwing_key_in_key_package_panics_the_adder`. yuki (invité malveillant) forge une KeyPackage dont la clé d'initialisation X-Wing fait 32 octets au lieu de 1 216, et la signe avec sa propre clé. `KeyPackageIn::validate` d'OpenMLS 0.9.2 l'accepte (signature, feuille, durée de vie : tout est valide ; la longueur de la clé n'est pas vérifiée). Quand kenji l'ajoute, `add_members` panique dans libcrux-kem :

```
panicked at ...\libcrux-kem-0.0.9\src\kem.rs:246:61:
range end index 1184 out of range for slice of length 32
```

Conséquence : n'importe quelle KeyPackage reçue peut faire planter le membre qui l'ajoute. Par le même chemin, une clé de feuille trop courte publiée par un membre dans un commit ferait probablement planter le prochain membre qui chiffre vers elle (déduit du code, non testé). La vérification de longueur doit donc porter sur toutes les clés publiques HPKE reçues : clé d'initialisation et feuille d'une KeyPackage, feuilles des `Update`, feuille du chemin d'un commit, chaque nœud de `StagedCommit::export_ratchet_tree(...)` après la préparation et avant `merge_staged_commit` (les commits sont chiffrés, `PURE_CIPHERTEXT_WIRE_FORMAT_POLICY`, donc illisibles avant leur préparation), et l'arbre d'un Welcome avant de rejoindre le groupe.

Même test avec openmls 0.10.0-rc.3 et openmls_libcrux_crypto 0.5.0-rc.3 (copie temporaire du spike, hors dépôt, `cargo test --release`) : les 9 tests des étapes 1 à 6 passent **sans changer une ligne**, et `add_members` rend une erreur au lieu de paniquer : `CreateCommitError(LibraryError(... Error while encrypting group secrets ...))`. Le test de l'étape 7, qui attend une panique, y échoue donc comme prévu. La KeyPackage forgée reste acceptée par `validate` : la vérification de longueur reste à faire côté Akiba. `cargo audit` sur cette copie : plus aucune vulnérabilité, seul l'avertissement `proc-macro-error2` reste.

### Avis GitHub (consultés le 19/12/2026)

- **openmls/openmls** : 7 avis publiés. Les plus récents sont tous corrigés en 0.9.2 :
  - GHSA-94v4-rg25-x625 (moyenne, 22/10/2026), feuilles retirées qui réapparaissent après un commit externe : corrigée en 0.9.2 ;
  - GHSA-p276-g3f3-wwgh (faible, 22/10/2026), message privé rejeté qui fait avancer le cliquet d'un expéditeur : corrigée en 0.9.2 ;
  - GHSA-gc79-23g3-8g52 (élevée, 08/10/2026), récursion sans borne sur des extensions imbriquées : corrigée en 0.9.1 ;
  - GHSA-w62v-gv48-63rh et GHSA-rrmv-c79f-cf5r (moyennes, 25/08/2026), déni de service au décodage : corrigées en 0.9.0 ;
  - GHSA-8x3w-qj7j-gqhf (élevée, 04/02/2026) et GHSA-qr9h-x63w-vqfm (moyenne, 26/09/2025) : antérieures à la branche 0.9.
- **libcrux** (le dépôt `cryspen/libcrux` renvoie maintenant vers `celabshq/libcrux`) : 1 avis publié, GHSA-435g-fcv3-8j26 (moyenne, 12/02/2026), corrections dans libcrux-ecdh (0.0.6), libcrux-ed25519 (0.0.6) et libcrux-psq (0.0.7) ; les versions du spike (0.0.8 et 0.0.9) sont au-delà. Les trois avis RustSec de libcrux-kem et libcrux-hmac-drbg ne figurent **pas** sur cette page : il faut suivre RustSec en plus de GitHub.

## Étape 8 - Décision

Critère de succès : étapes 1 à 4 réussies, commit d'ajout à 100 membres sous 1 Mo.

| Critère | Résultat |
|---|---|
| Étape 1 : groupe de 3, messages, renouvellement, retrait | oui |
| Étape 2 : validation par un simple membre | oui, tous à la même époque |
| Étape 3 : refus d'une validation non autorisée | oui, avant application, par `StagedCommit::queued_proposals()` et `update_path_leaf_node()`, continuité de l'identité comprise ; le groupe reste à l'ancienne époque |
| Étape 4 : validations simultanées, règle de départage | oui, tous gardent le commit de kenji, lina repropose le sien |
| Commit d'ajout à 100 membres sous 1 Mo | oui : 125,7 Kio (arbre creux), 20,5 Kio (arbre plein), 268,4 Kio pour 99 ajouts d'un coup |

- **ADR 0003** : confirmée. Rôles en donnée applicative, règle appliquée au commit préparé, départage applicatif ; ajouts du spike : continuité de l'identité, fenêtre de collecte avant d'appliquer un commit, vérification de longueur des clés reçues, bourrage des messages.
- **ADR 0008** : libcrux confirmé, avec une réserve : la version stable d'OpenMLS embarque un libcrux-kem vulnérable et la panique est atteignable. Le plan 2 part sur OpenMLS 0.10 dès sa sortie stable (ou épingle la RC si elle tarde, décision du porteur), et vérifie dans tous les cas la longueur des clés HPKE reçues.

## Écarts par rapport au plan

- **sam ajouté au salon** pour l'étape 2 (le groupe de l'étape 1 n'a que kenji, lina, noor), décision du contrôleur. Chaque test part de son propre salon.
- **Rôles hors MLS** : table dans le code, aucune extension MLS (décision du contrôleur, OpenMLS ne l'a pas imposé).
- **Pas d'`openmls_basic_credential`** : signature par libcrux pour rester sur une seule bibliothèque.
- **Tests ajoutés** : départ et renouvellement acceptés, membre qui se renomme, invité au nom déjà pris (étape 3), départage entre simples membres et ordre des modérateurs (étape 4), arbre plein en plus de l'arbre creux (étape 5), panique de libcrux-kem (étape 7). Une copie temporaire avec les versions candidates 0.10 a servi de comparaison, elle n'est pas dans le dépôt.
- **Linux et macOS** : hors mesures (calcul pur), tests exécutés sous Windows seulement.

## Points à suivre (plan 2)

1. Monter sur OpenMLS 0.10 et openmls_libcrux_crypto 0.5 dès leur sortie stable (libcrux-kem 0.0.12, plus d'avis RustSec). Rester en 0.9.2 en attendant suppose d'isoler les appels à OpenMLS pour qu'une panique n'arrête pas l'application (`panic = "unwind"` gardé). Dans tous les cas : refuser toute clé publique HPKE qui ne fait pas 1 216 octets, partout où il en arrive une (KeyPackage, feuilles des `Update` et du chemin d'un commit, chaque nœud de `StagedCommit::export_ratchet_tree(...)` avant `merge_staged_commit`, arbre d'un Welcome avant de rejoindre le groupe).
2. Fenêtre de collecte des commits par époque (conversations à 2 ; plan 3 pour les salons), y compris pour ses propres commits, puis règle de départage ; délai d'abandon d'un commit que personne ne suit ; essayer `fork-resolution` pour un membre qui aurait appliqué le mauvais commit.
3. Vérifier chaque proposition isolée avant `store_pending_proposal`, et chaque commit préparé avant `merge_staged_commit`, avec la règle de ce spike, continuité de l'identité comprise (tous les credentials de `credentials_to_verify()`) ; refuser par défaut tout type de proposition non prévu.
4. Fixer un bourrage des messages applicatifs (`padding_size`).
5. Identité de la table des rôles : la clé publique Ed25519, pas le pseudo, avec une règle explicite pour la rotation de la clé de signature.
6. Stockage : OpenMLS écrit son état par le trait `StorageProvider` ; le plan 2 doit le brancher sur redb chiffré (ADR 0009) au lieu du stockage en mémoire.
7. Suivre RustSec **et** les avis GitHub d'OpenMLS et de libcrux ; les avis libcrux-kem n'apparaissent que sur RustSec.
8. Suite IETF : OpenMLS 0.10 ajoute au fournisseur libcrux les suites du brouillon `draft-ietf-mls-pq-ciphersuites` (ML-KEM-768 + X25519, codes provisoires 0x004E et 0x004F). Ce sera la cible de migration quand le brouillon sera publié.
