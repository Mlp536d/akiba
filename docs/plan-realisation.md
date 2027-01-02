# Plan de réalisation - Akiba

Suivi d'avancement : cocher au fur et à mesure. Chaque étape se termine par une vérification (tests ou mesure).

**Ordre retenu** : les contacts par phrase et les salons privés viennent avant le lobby et les salons publics. Ce sont les parties les plus exposées (spam, amorçage), et il vaut mieux les ajouter sur une base solide.

## Phase de conception (avant le code)

- [x] Cadrage (`docs/cadrage.md`, `docs/securite.md`, ADR 0001 à 0006)
- [x] **superpowers:brainstorming** : 12 points ouverts tranchés, maquettes validées, [conception validée](superpowers/specs/2026-12-18-akiba-conception.md) le 18/12/2026, ADR 0007 à 0012
- [ ] **superpowers:writing-plans** : un plan par phase, voir la [feuille de route](superpowers/plans/2026-12-18-akiba-feuille-de-route.md). Plans 0 (spikes), 1 (socle), 2 (contacts) et 3 (salons privés) rédigés et exécutés, les suivants à la fin de chaque phase

## Phase 0 - Spikes (preuves de concept jetables)

Plan 0 exécuté le 19/12/2026, sous Windows seulement. Ce qui reste est repris dans la [feuille de route](superpowers/plans/2026-12-18-akiba-feuille-de-route.md) (« Contraintes reportées du plan 0 »).

- [ ] **Spike Tor** (ADR 0002, 0011, [rapport](spikes/tor.md)) :
  - [x] deux nœuds hébergent chacun un service onion avec arti et échangent des messages, sous Windows (deux instances sur le même PC) ;
  - [ ] la même chose sous macOS et Linux ;
  - [x] « restricted discovery » : fonctionnement et nombre maximal de clés autorisées (365 avec 3 points d'introduction, plafond retenu de 150) ;
  - [x] vanguards (mode « lite » fixé dans la configuration) ;
  - [x] ponts avec lyrebird : amorçage par obfs4 et Snowflake vérifié le 24/12/2026 (lyrebird 0.10.0), connexions capturées dans l'application le 25/12/2026 ; la console noire que lyrebird ouvrait sous Windows est corrigée le 25/12/2026 (Akiba lance lyrebird lui-même, en transport non géré pour arti), constaté le même jour en mode release ;
  - [x] latence, débit, fiabilité au démarrage et aux redémarrages, 100 connexions onion simultanées tenues ;
  - [x] capture réseau complète par pktmon (23/12/2026) : aucune requête DNS, uniquement des relais Tor ; refaite sur l'application le 25/12/2026, même résultat (un seul profil, sans échange de contact) ;
  - [x] `tor-interface` évalué et écarté : trait maison.
- [x] **Spike MLS** (ADR 0003, 0008, [rapport](spikes/mls.md)) : groupe de 3 avec OpenMLS et la suite X-Wing. Création, ajout, retrait, renouvellement des clés, validations simultanées, validation par un simple membre.
- [ ] **Spike interface Slint** (ADR 0007, [rapport](spikes/interface.md)) :
  - [x] sous Windows : BM Biscuit nette à 27, 36, 45 et 54 px (avec une taille calée sur le facteur d'échelle), liste de 10 000 messages, paliers selon la largeur, saisie avec accents et copie de texte par programme, accessibilité au clavier et dans UI Automation, exécutable Windows ;
  - [x] liste de vérifications du porteur (presse-papiers du système, Narrateur, touches mortes, IME japonais, vrai réglage d'échelle, fluidité perçue) : les 9 points validés le 23/12/2026 ;
  - [ ] macOS et Linux, installateurs et paquets.
- [x] **Spike stockage** (ADR 0009) : intégré au plan 1 (tâches 4 et 5), où la base chiffrée est construite pour de vrai avec les mêmes tests.

## Phase 1 - Socle

- [x] Workspace Cargo, CI (clippy, fmt, tests, audit, deny)
- [x] Profil local : mot de passe, Argon2id, base redb chiffrée, identité durable, empreinte courte
- [x] Messages éphémères en mémoire avec durée de vie de 12 h (test avec horloge simulée), et messages permanents chiffrés sur disque, signature interne de l'auteur

## Phase 2 - Contacts et conversations privées

[Plan 2](superpowers/plans/2026-12-19-akiba-plan-2-contacts.md), exécuté du 19 au 23/12/2026 et fusionné dans `main` le 23/12/2026 (CI verte sur les 3 OS), **sauf une partie des ponts** (tâche 19). Essayé dans la vraie application sous Windows seulement : deux profils sur le même PC, par le vrai réseau Tor.

- [x] Contact par phrase code : 6 mots, Argon2id, service onion temporaire, code de vérification, usage unique, expiration, annulation
- [x] Service onion privé avec « restricted discovery », autorisations des contacts
- [x] Conversations privées entre deux contacts (MLS à 2), éphémères ou permanentes
- [x] Premiers écrans : profil, déverrouillage, Tor, contacts, conversations
- [x] **Ponts** : ponts collés et ponts intégrés (7 obfs4 et 2 Snowflake du Tor Expert Bundle 16.0.4, aucun WebTunnel). Les deux tests ignorés de `crates/akiba-tor/tests/bridges.rs` passent avec lyrebird 0.10.0 (24/12/2026). Connexions capturées dans l'application le 25/12/2026 (`scripts/capture-app.ps1`) : obfs4 ne joint que les 7 ponts, Snowflake seulement le courtier, les serveurs STUN et des pairs WebRTC. Sous Windows, une console noire s'ouvrait (vu par le porteur le 25/12/2026), car arti lance lyrebird sans l'option qui la cache : corrigé le 25/12/2026, Akiba lance lyrebird lui-même sans console et le donne à arti en transport non géré (ADR 0002). Constaté le même jour par une nouvelle capture en mode release : aucune fenêtre, mêmes destinations, un seul processus lyrebird par passage
- [ ] **Linux et macOS** : code compilé et testé par la CI, tests sur le vrai réseau Tor (`tor.yml`) verts sur les 3 OS le 25/12/2026. Reste : l'interface n'y a jamais été vue

Le reste est noté dans la [feuille de route](superpowers/plans/2026-12-18-akiba-feuille-de-route.md) (« Contraintes reportées du plan 2 »).

## Phase 3 - Salons privés

[Plan 3](superpowers/plans/2026-12-23-akiba-plan-3-salons.md), exécuté du 23 au 24/12/2026 sous Windows et fusionné dans `main` le 25/12/2026. Les jobs CI de la branche n'ont pas démarré (paiement ou plafond de dépenses GitHub, dépôt encore privé). Le dépôt est public depuis le 25/12/2026, les minutes des runners GitHub sont donc gratuites : après la fusion, la CI de `main` et `tor.yml` sont verts sur Windows, macOS et Linux (25/12/2026), dont `three_runtimes_in_a_room_over_real_tor` en 4 à 5 min. Vérifié par les tests (en mémoire, et `three_runtimes_in_a_room_over_real_tor` : trois profils sur le vrai réseau Tor, phrase de salon, invitation, un message de chacun et `/kick`, en 7 min, le 24/12/2026). Pas encore essayé dans la vraie application.

- [x] Avant les salons : choix de Tor au premier lancement, limite de 200 Mo par contact, « effacer la conversation », supprimer un message pour tous, pseudos trompeurs refusés
- [x] Création, owner, `/op` et `/deop`, `/invite pseudo`, `/invite` avec phrase et confirmation des deux personnes, `/kick`, `/ban`, `/unban`, `/topic`, `/part`, `/owner`
- [x] Réglages du owner : « Ephemeral only », « History for new members »
- [x] Validation par n'importe quel membre, règle d'ordre (owner, modérateur le plus ancien, plus petite empreinte) et tests de conflit
- [x] Départ du owner : transmission, repli sur le modérateur le plus ancien, salon sans owner
- [x] Un service onion privé par salon, liaisons entre membres chiffrées en hybride
- [x] Reprise d'un salon scindé, rattrapage par résumés entre deux membres
- [x] CI de `main` et `tor.yml` sur les 3 OS (25/12/2026)
- [ ] **Essai réel du porteur** : trois profils dans la vraie application, puis à plusieurs PC
  - Commencé le 26/12/2026 (trois profils sur le même PC, exécutable de la phase 3) : création, invitation d'un contact, phrase, messages éphémères et `/part` vus à l'écran. Corrigé : la ligne « Joining #salon... » restait affichée après l'entrée dans le salon, car le cœur ne prévenait pas sa propre fenêtre (`RoomInviteOver`). Dans un salon tout juste rejoint, les membres se voient hors ligne et les messages restent « pending » pendant 2 à 4 min, puis arrivent : c'est le temps de publier le service onion du salon (même ordre que `three_runtimes_in_a_room_over_real_tor`). Pas un bug, mais l'écran pourrait dire que le salon se connecte au lieu de montrer les membres hors ligne

Le reste est noté dans la [feuille de route](superpowers/plans/2026-12-18-akiba-feuille-de-route.md) (« Contraintes reportées du plan 3 »).

## Phase 4 - Mesh

[Plan 4](superpowers/plans/2026-12-25-akiba-plan-4-mesh.md), exécuté le 25/12/2026 sur la branche `plan-4-mesh` et fusionné dans `main` le 26/12/2026 (PR 8), CI verte sur les 3 OS ([ADR 0015](decisions/0015-mesh-des-salons-prives.md)). Pas encore essayé dans la vraie application.

- [x] Gossip à 6 voisins par salon, 12 au plus, rotation au quart d'heure : `a_message_reaches_all_twelve_through_relays`, `seven_members_are_all_linked_and_the_eighth_loses_nothing`, `a_full_member_answers_busy_and_the_caller_finds_another`
- [x] Déduplication avant l'ouverture : `a_seen_key_is_not_opened_again`, `a_false_live_sent_first_does_not_block_the_real_one`, `a_key_that_does_not_match_the_message_cuts_the_link`
- [x] Vérifications avant relais : signature, limite de débit, bannis : `a_message_of_a_banned_or_former_member_is_never_relayed`, `an_author_past_its_limit_is_stored_but_not_relayed`, `a_flooder_is_held_to_its_limit_two_hops_away`. Preuve de travail et sujet opaque : sans objet dans un salon privé (décisions 8 et 9), au plan 5
- [x] Rattrapage à l'échelle du mesh : `an_absent_member_catches_up_from_neighbours_never_linked_to_the_author`, `back_after_a_day_with_old_neighbours_away_finds_new_ones`
- [x] Banc simulé à 20, 200 et 2 000 nœuds, salon privé invisible : `twenty_members_p95_under_5s` (P95 2,17 s), `two_hundred_nodes_in_overlapping_rooms`, `two_thousand_nodes` (P95 4,05 s), `an_outsider_never_sees_the_room`
- [x] Délai d'un saut sur le vrai réseau Tor : 0,12 à 0,37 s, Windows seulement ([spike Tor](spikes/tor.md))
- [x] CI de la branche et `tor.yml` sur les 3 OS (26/12/2026, PR 8) : délai d'un saut de 0,22 à 0,31 s sous macOS, 0,24 à 0,34 s sous Linux, 0,27 à 0,73 s sous Windows (runners GitHub, liaisons neuves) ; `mesh_bench` en 14 à 23 s
- [ ] **Essai réel du porteur** à 8 personnes ou plus, sur plusieurs PC

Le reste est noté dans la [feuille de route](superpowers/plans/2026-12-18-akiba-feuille-de-route.md) (« Contraintes reportées du plan 4 »).

## Phase 5 - Lobby et salons publics

[Plan 5](superpowers/plans/2026-12-26-akiba-plan-5-lobby.md), rédigé le 26/12/2026, en trois parties (une PR chacune). Le lobby n'est plus une discussion : c'est l'écran de la liste des salons, sans clé ni modérateurs, porté par chaque Akiba lancé, sans nœud d'amorçage dédié ([ADR 0017](decisions/0017-lobby-liste-des-salons.md)).

- [x] **A. Règles de l'ADR 0016 dans le code déjà écrit**, exécutée le 26/12/2026 sur la branche `plan-5a-rules`, sous Windows. Fusionnée dans `main` le 26/12/2026 (PR 13, CI et `tor.yml` verts sur les 3 OS).
  - [x] Durée signée par message (1 h à 24 h), protocole version 4 : `the_lifetime_is_signed`, `a_v3_message_reads_as_twelve_hours`, `each_message_expires_at_its_own_time`, `a_relayed_message_with_another_lifetime_is_refused_and_the_real_one_passes`, `a_session_below_version_4_is_refused`, `a_branch_with_v3_certs_still_verifies_after_the_bump`
  - [x] Rattrapage sur 24 h : `catch_up_serves_ephemerals_up_to_24h`, `seen_keeps_a_24h_message_until_it_expires_plus_skew`
  - [x] Durée maximale du salon et choix du mode : `only_the_owner_sets_the_max_lifetime`, `a_day_long_message_lives_4_h_in_a_room_capped_at_4_h`, `held_messages_follow_a_lowered_max_lifetime_and_never_a_raised_one`, `the_mode_of_a_conversation_survives_a_restart`
  - [x] Saisie grisée hors ligne, plus de file d'attente : `the_composer_is_greyed_while_the_contact_is_offline`, `a_message_to_an_offline_contact_is_refused_not_queued`, `messages_queued_by_an_older_version_are_dropped_on_upgrade`, `a_deletion_for_an_offline_contact_is_still_queued`
  - [x] Présence signée et « Moderator required » : `moderator_required_is_off_by_default`, `moderator_required_closes_the_room_after_3_min_without_presence`, `a_one_minute_drop_of_the_only_moderator_keeps_the_room_open`, `writing_in_a_closed_room_says_why`, `a_presence_is_checked_before_it_is_used_or_relayed`
  - [x] `/mute` : `a_mute_lasts_12_h_from_its_date_and_never_touches_the_owner`, `a_muted_member_is_neither_shown_nor_relayed_for_12_h`, `mls_messages_of_a_muted_member_are_still_relayed`, `a_far_future_mute_lifts_no_other_mute`
  - [x] Places d'appel d'une phrase : `a_silent_caller_is_cut_after_15_s`, `four_silent_callers_do_not_keep_the_invitee_out`, `the_third_cut_caller_cancels_the_phrase`
  - [x] Restes de la revue finale du plan 4 : `seen_holds_65536_keys_in_under_4_mib`, `a_liar_cannot_fill_the_early_messages_from_one_link`, `an_early_message_seen_twice_is_held_once`, `relay_sending_stays_below_the_receiving_limit`, `a_resealed_message_far_ahead_does_not_lose_the_next_ones`, `bench_a_called_link_is_admitted_before_incoming`
- [x] **B. Liste des salons et salons publics**, exécutée sur la branche `plan-5b-public`, sous Windows ([ADR 0019](decisions/0019-preuve-de-travail.md), [ADR 0020](decisions/0020-salons-publics-et-liste.md)). Pas encore poussée (PR B à venir) : ni CI ni essai réel.
  - [x] Preuve de travail (0,2 s, 3 s, 1 min) : `a_solved_work_verifies`, `work_for_another_content_fails`, `work_for_a_lower_effort_fails_a_higher_one`, `verify_takes_under_1_ms`, `a_new_profile_carries_its_work`, `an_old_profile_computes_its_work_once_in_the_background`
  - [x] Service public et liaisons publiques : `a_directory_link_shows_no_identity`, `a_room_link_proves_the_identity_and_the_called_address`, `the_public_address_changes_every_session`, `a_flooding_public_link_is_cut`, `an_idle_public_link_is_cut_after_3_min`
  - [x] Liste des salons (entrées et présences signées, 30 jours, « offline » après 3 min) : `a_listing_without_work_is_refused`, `a_listing_signed_by_someone_else_than_the_owner_is_refused`, `a_beacon_from_a_plain_member_is_refused`, `a_room_without_beacon_for_3_min_is_offline_but_listed`, `a_listing_older_than_30_days_is_dropped`, `the_directory_holds_at_most_2000_entries`, `a_listing_reaches_every_node_of_a_twelve_node_directory`, `a_directory_link_that_passes_on_forgeries_is_cut`
  - [x] Premier accès par un contact ou une adresse collée : `a_newcomer_with_a_contact_gets_the_list`, `a_pasted_address_brings_the_list`, `a_stale_pasted_address_says_so_and_does_not_block`, `lobby_peers_are_never_sent_to_a_non_contact`
  - [x] Salons publics (messages signés, 300 caractères) : `an_op_by_a_plain_participant_is_refused`, `two_ops_at_the_same_seq_keep_the_owner_one_everywhere`, `a_301_character_message_is_refused_in_a_public_room`, `a_public_message_without_work_is_not_relayed`, `nobody_enters_nor_writes_a_closed_public_room`, `a_newcomer_catches_up_the_last_24_h`, `twelve_nodes_in_a_public_room_all_get_a_message`
  - [x] Salons privés visibles et `/knock` : `a_listed_room_listing_shows_no_member_nor_count_nor_group_id`, `a_knock_admitted_by_a_moderator_lets_sam_in`, `a_denied_knock_tells_nothing_to_the_knocker`, `a_knock_without_work_is_dropped`, `at_most_50_pending_knocks_per_room`, `after_a_transfer_the_former_owner_lists_no_more`
  - [x] Paliers contre le spam et `/ignore` : `five_in_10_s_pass_and_the_sixth_is_over`, `a_second_overflow_mutes_for_12_h_locally`, `a_ban_is_suggested_once_per_mute`, `a_signed_mute_is_applied_by_every_node`, `an_ignored_author_is_not_relayed_in_a_public_room`
  - [x] Écran du lobby (`/list`, `/join #nom [empreinte]`) : `the_empty_lobby_explains_how_to_find_rooms`, `the_lobby_shows_offline_rooms`, `the_lobby_hides_an_entry_and_takes_a_pasted_address`, `two_rooms_with_the_same_name_show_their_owner_fingerprint`
  - [x] Banc à 2 000 nœuds : `a_public_room_of_2000_p95_under_10s`, `a_listing_reaches_2000_nodes_in_under_60s`, `an_invisible_private_room_is_never_seen_by_outsiders`, `twenty_public_rooms_and_forty_private_ones_on_2000_nodes`
- [ ] **C. Contacts** : demandes de contact depuis un salon (HPKE hybride), « Allow for this session », `/allow` et `/disallow`, rien sur disque pour un contact autorisé
- [ ] **Essai réel du porteur** : un salon public et un salon privé visible, trois profils sur deux PC

## Phase 6 - Médias

- [ ] Ré-encodage JPEG, PNG et WebP, limites d'octets et de pixels
- [ ] Annonce dans le salon, puis téléchargement à la demande en essaim
- [ ] Test : 0 métadonnée restante (exiftool)

## Phase 7 - Capacité

- [ ] Test de la machine (processeur, RAM, disque) et débit observé
- [ ] Estimation affichée localement, comparée au banc de test (écart de 30 % au plus)

## Phase 8 - Interface (Slint)

- [ ] Écrans des maquettes validées (`docs/maquettes/`), en anglais, fenêtre adaptative (paliers 900, 1280 et 1680 px, largeur minimale 640 px)
- [ ] Commandes IRC (conception, section 5.11), distinction éphémère / permanent visible sans la couleur, accessibilité clavier et contraste
- [ ] Fenêtre « About » avec la mention « Made with Slint »

## Phase 9 - Livraison au porteur et à ses proches (ADR 0012)

- [ ] Binaires pour les 3 OS, sans signature payante, notice d'installation (Gatekeeper, SmartScreen)
- [ ] Empreintes SHA-256 des binaires transmises à la main (plus d'annonce de version signée ni de clé du owner du lobby, ADR 0017)
- [ ] Revue de sécurité externe avant toute ouverture à des inconnus

## Méthode (relais superpowers)

1. **superpowers:brainstorming** : fait.
2. **superpowers:writing-plans** : plan d'implémentation.
3. **superpowers:using-git-worktrees** : espace isolé (dépôt git à initialiser à ce moment-là).
4. **superpowers:test-driven-development**, ou **superpowers:subagent-driven-development** pour les tâches indépendantes.
5. **superpowers:systematic-debugging** dès qu'un test échoue.
6. **superpowers:verification-before-completion** avant de déclarer une étape finie.
7. **superpowers:requesting-code-review**, puis **superpowers:finishing-a-development-branch**.
