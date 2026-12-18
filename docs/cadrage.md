# Cadrage - Akiba

Date : 18/12/2026. Version 3 : les points ouverts sont tranchés dans la [conception validée](superpowers/specs/2026-12-18-akiba-conception.md), qui l'emporte sur ce cadrage en cas d'écart.
Détail sécurité : [securite.md](securite.md). Décisions : [decisions/](decisions/). Étapes : [plan-realisation.md](plan-realisation.md).

---

## 1. Objectif et critères de succès

**Besoin en une phrase** : Akiba est une messagerie façon IRC moderne, sans serveur central, dont les pairs sont reliés en mesh par des services onion Tor. On s'y croise dans un lobby public, on devient contacts avec consentement, et on discute dans des salons privés accessibles par phrase code. Le chiffrement de bout en bout est hybride post-quantique, chaque message est éphémère (12 h) ou permanent au choix, et les médias sont débarrassés de leurs métadonnées.

**Terminé** = le MVP de la section 3 livré en binaires Windows, macOS et Linux, avec les critères ci-dessous atteints.

### Décisions prises

- **Plateformes** : application en Rust pour Windows, macOS et Linux.
- **Échelle** : l'application mesure la machine et la connexion, et indique le nombre maximal de personnes. Le mesh doit permettre de grandir.
- **Approche** : construire sa propre application.
- **Accès** :
  - un **lobby** est ouvert à tous ;
  - pour entrer en **contact** avec quelqu'un, il faut son consentement (demande acceptée) ou une phrase code ;
  - pour entrer dans un **salon privé**, il faut une phrase code donnée par le owner ou un de ses modérateurs ;
  - le **owner** nomme les modérateurs de ses salons privés.
- **Messages** : chaque message est éphémère (effacé au bout de 12 h) ou permanent, au choix de son auteur.
- **Médias** : annoncés dans le salon, puis téléchargés à la demande par chacun.
- **Langue** : interface, code, commentaires et commits en anglais. Les documents de projet restent en français.
- **Aspects légaux** : hors périmètre, c'est un projet personnel.

### Hypothèses (tranchées en conception : H1 et H3 confirmées, H2 remplacée par deux façons d'entrer, H4 reprise dans l'ADR 0012)

- **H1 Lobby éphémère uniquement.** Sinon, chaque machine stocke sans limite tout ce qui s'y écrit.
- **H2 Phrase de salon.** Elle est à usage unique, et liée au contact du owner ou du modérateur à qui elle est donnée.
- **H3 Conversations privées.** Deux contacts peuvent discuter en privé, comme `/msg` sur IRC, avec le même choix éphémère ou permanent.
- **H4 Usage.** Projet personnel sans date imposée. Pas d'usage pour des échanges sensibles avant une revue de sécurité externe.

### Critères de succès mesurables

| Domaine | Critère | Vérification |
|---|---|---|
| Lobby | Rejoindre le lobby, voir les présents, envoyer une demande de contact, l'accepter | Test à 3 machines (Windows, macOS, Linux) |
| Contacts | Devenir contact avec une phrase code, sans passer par le lobby | Test automatique |
| Salons privés | Le owner nomme un modérateur, le modérateur donne une phrase, le contact entre. Une personne exclue ne déchiffre plus les nouveaux messages | Tests automatiques |
| Latence | P95 < 5 s pour un message dans un salon de 20 membres | Banc de test, cible à valider au spike |
| Éphémère | Aucun message éphémère lisible après 12 h, et jamais écrit sur disque | Horloge simulée, inspection du disque |
| Permanent | Les messages permanents survivent à un redémarrage et sont chiffrés au repos | Test, inspection du fichier de données |
| Médias | 0 métadonnée EXIF, XMP, IPTC ou GPS restante | exiftool dans les tests |
| Réseau | 100 % du trafic passe par Tor : aucune connexion directe, aucun DNS en clair | Capture réseau |
| Crypto | Toutes les clés de session viennent d'un échange hybride X25519 + ML-KEM-768 | Revue de code, tests |
| Capacité | L'estimation affichée est à plus ou moins 30 % de la capacité mesurée | Banc de test simulé à N nœuds |
| Langue | Interface entièrement en anglais | Revue des écrans |
| Budget | Hébergement limité aux nœuds d'amorçage du lobby (section 6) | Section 7 |

---

## 2. Recherche et benchmark

Vérifié le 18/12/2026. Les versions et dates changent vite. « Source unique » signale un fait que je n'ai trouvé qu'une fois.

### Messageries existantes

| Outil | Réseau | Sans serveur | Post-quantique | Groupes | Éphémère | Plateformes | Activité |
|---|---|---|---|---|---|---|---|
| **SimpleX Chat** | Relais SMP auto-hébergeables, Tor possible | Non (relais) | Oui en discussion directe (sntrup761 + X25519, depuis 2024). **Pas en groupe** | Oui, chaque message envoyé à chaque membre, donc petits groupes | Oui (1 s à 3 mois) | iOS, Android, PC | Active |
| **Quiet** | Tor + libp2p + IPFS (TypeScript) | Oui | Rien trouvé | Oui (équipes) | Rien trouvé | PC, Android, iOS en TestFlight | Mobile 11.3.1, oct. 2026 |
| **Cwtch** | Services onion Tor v3 | Oui en 1:1 (les deux doivent être en ligne). Groupes via un serveur non fiable | Rien trouvé | Expérimental | Rien trouvé | PC, Android | 1.17.2, oct. 2026 (source unique) |
| **Briar** | Tor, Bluetooth, Wi-Fi | Oui | Rien trouvé | Oui | Rien vérifié | Android (pas de version PC confirmée) | 1.5.19, juil. 2026 |
| **Veilid** (framework, pas une appli) | Réseau propre inspiré de Tor, pas Tor | Oui | Rien trouvé | - | - | Rust, PC, mobile, WASM | Actif, API encore mouvante |

Licences : SimpleX en AGPL-3.0, Quiet et Briar en GPL-3.0, Cwtch en MIT. C'est de mémoire, à revérifier avant de réutiliser du code.

### Briques pour construire en Rust

| Brique | Rôle | État | Point d'attention |
|---|---|---|---|
| **arti** (Tor en Rust) | Client Tor et hébergement de services onion | Client mûr. La FAQ officielle (juil. 2026) annonce l'hébergement onion | Aucune version ne le déclare prêt pour la production. Retours de fiabilité mitigés et documentation contradictoire. **Risque n°1** |
| **C tor** (Tor de référence) | Plan B, piloté par son port de contrôle | Mûr. TLS hybride X25519/ML-KEM-768 depuis 0.4.8.17 | Circuits toujours en crypto classique (pas post-quantique). Binaire à embarquer sur 3 OS |
| **OpenMLS** | Chiffrement de groupe (MLS, RFC 9420) | Suite X-Wing (X25519 + ML-KEM-768) disponible mais expérimentale, sans numéro IANA | Convient à un déploiement fermé (un seul client, notre cas). Migration à prévoir quand l'IETF aura fixé ses suites |
| **libcrux** (Cryspen) | ML-KEM, ML-DSA vérifiés formellement | Pré-1.0 | Un article de 2026 (Kobeissi) y signale 13 failles passées à travers la vérification (source unique, correctifs non vérifiés) |
| **libp2p-community-tor** | Transport libp2p sur arti | Appel sortant seulement, peu testé | Ses auteurs avertissent d'un risque de fuite d'informations |

### Conclusion : construire, en réutilisant des briques standard

Rien n'existe qui réunisse ce que tu veux. Les apports propres d'Akiba :

1. **Groupes post-quantiques** : aucun des outils comparés ne l'offre, d'après ce que j'ai trouvé.
2. **Messages éphémères et permanents** mélangés, au choix de l'auteur.
3. **Lobby et salons publics + contacts par consentement** + salons privés sur invitation ou phrase code.
4. Nettoyage systématique des médias.
5. Indicateur de capacité.

On réutilise : arti (ou C tor), OpenMLS et des bibliothèques de crypto auditées. On ne crée **aucune primitive crypto**. On s'inspire de Cwtch (un service onion par personne), de Quiet (mesh sur Tor), de SimpleX (post-quantique dans le ratchet) et de Magic Wormhole (code court pour se retrouver).

---

## 3. Périmètre

### MVP

1. **Tor intégré** : démarrage automatique, état visible (connexion, ponts).
2. **Profil local** :
   - un pseudo et des clés d'identité, protégés par un mot de passe local ;
   - contacts et messages permanents chiffrés sur le disque.
3. **Lobby et salons publics** : qui est présent, discussion publique, demandes de contact, annuaire des salons publics (`/list`). Les salons publics ont été ajoutés en conception.
4. **Contacts** :
   - par demande acceptée ;
   - ou par phrase code : 6 mots, usage unique, expiration, code de vérification affiché des deux côtés.
5. **Conversations privées** entre contacts.
6. **Salons privés** :
   - création ;
   - nomination des modérateurs par le owner ;
   - phrases d'entrée données par le owner ou un modérateur ;
   - exclusion de membres.
7. **Messages texte** :
   - éphémères (12 h, en mémoire) ou permanents (chiffrés sur disque), au choix ;
   - chiffrés en MLS hybride post-quantique, transmis par le mesh.
8. **Commandes IRC** : liste complète dans la conception (section 5.11).
9. **Images** : JPEG, PNG et WebP nettoyées par ré-encodage, 5 Mo maximum, annoncées dans le salon puis téléchargées à la demande.
10. **Indicateur de capacité** : processeur, mémoire, disque et débit observé donnent une estimation du nombre maximal de membres, affichée en local seulement.
11. **Interface en anglais.**
12. **Binaires** pour Windows, macOS et Linux.

### Hors périmètre (MVP)

- Mobile et version navigateur seule.
- Audio, vidéo, appels, partage d'écran.
- Nettoyage des vidéos et des fichiers audio. Ces types de fichiers sont refusés.
- Un même profil sur plusieurs appareils.
- Compatibilité avec IRC ou avec d'autres messageries.
- Bots, extensions, mise en forme riche (le texte reste brut).
- Traductions : l'interface est en anglais seulement.
- Aspects légaux (déclaration ANSSI, RGPD, Chat Control) : projet personnel.

---

## 4. Sécurité et conformité

Résumé. Le modèle de menaces complet est dans [securite.md](securite.md).

- **Identité** : une identité durable par profil (pseudo, clé de signature, clé de chiffrement hybride). Elle est visible dans le lobby. Être présent dans le lobby révèle son pseudo et ses heures de connexion aux autres présents : c'est un compromis assumé.
- **Profil local** : le mot de passe passe par Argon2id pour obtenir la clé qui chiffre la base locale (contacts, messages permanents, clés). Sans le mot de passe, rien n'est lisible. La sécurité du disque dépend donc de la robustesse de ce mot de passe.
- **Accès** :
  - **Lobby** : ouvert à tous. Les messages sont signés. Limites de débit et preuve de travail contre le spam, blocage local.
  - **Contact** : consentement explicite (la demande est chiffrée vers la clé de la personne, en hybride post-quantique) ou phrase code. Code de vérification affiché des deux côtés.
  - **Salon privé** : phrase à usage unique donnée par le owner ou un modérateur. Celui qui a émis la phrase valide l'entrée et ajoute la personne au groupe MLS.
- **Rôles** : le owner nomme et retire les modérateurs. Les modérateurs invitent et excluent. Les membres discutent. Exclure quelqu'un = le retirer du groupe MLS : il ne peut plus déchiffrer les nouveaux messages.
- **Le lobby n'est pas confidentiel.** Tout le monde peut y entrer, donc tout ce qui y est écrit est public. Tor y cache seulement les adresses IP, et les signatures empêchent l'usurpation d'identité.
- **Chiffrement** :
  - en transit : Tor (connexions onion chiffrées de bout en bout), plus MLS hybride X25519 + ML-KEM-768 dans les salons privés et les conversations privées ;
  - au repos : rien pour l'éphémère, chiffrement authentifié (AEAD) avec la clé du profil pour le permanent.
- **Limite post-quantique** : l'authentification MLS reste en Ed25519. C'est acceptable, car la casser demande un ordinateur quantique pendant l'échange. Les circuits Tor ne sont pas post-quantiques : un adversaire qui enregistre le trafic aujourd'hui pourrait plus tard retrouver qui parlait à quelle adresse onion, mais pas le contenu.
- **Secrets** : aucun secret dans le code. Les clés en mémoire sont effacées après usage (`zeroize`). Limite : le swap, l'hibernation et les vidages mémoire peuvent écrire la RAM sur le disque, il faut recommander le chiffrement du disque.
- **Dépendances** : `cargo audit`, `cargo deny`, `cargo vet`, versions épinglées, vecteurs de test officiels NIST pour ML-KEM.
- **Légal** : hors périmètre (projet personnel).
- **LLM** : non concerné.

---

## 5. Interface et parcours

**Utilisateurs** : personnes à l'aise avec un ordinateur mais pas forcément avec Tor. L'interface ne doit jamais demander de comprendre Tor ou la crypto pour être utilisée en sécurité. Tous les textes de l'interface sont en anglais simple.

### Parcours principaux

1. **Premier lancement** :
   - créer un profil (pseudo, mot de passe local, avec un indicateur de robustesse) ;
   - Tor démarre, avec une barre de progression, et l'app propose les ponts s'il est bloqué ;
   - un test de la machine donne une première capacité.
2. **Lobby** : liste des présents, discussion publique éphémère, bouton pour demander à quelqu'un de devenir contact.
3. **Ajouter un contact** :
   - accepter ou refuser une demande reçue ;
   - ou générer ou saisir une phrase code, puis comparer le code de vérification.
4. **Créer un salon privé** : le créer, puis nommer des modérateurs avec `/op`.
5. **Inviter dans un salon** :
   - le owner ou un modérateur choisit un contact, et une phrase est générée ;
   - elle est envoyée en conversation privée ou transmise de vive voix ;
   - le contact la saisit pour entrer.
6. **Discuter** :
   - à gauche : lobby, salons et conversations privées ; au centre : les messages ; à droite : les membres ;
   - un sélecteur éphémère ou permanent dans la zone de saisie ;
   - les messages éphémères affichent leur compte à rebours, les permanents ont une marque distincte.
7. **Envoyer une image** : aperçu avant envoi, avec la liste des métadonnées supprimées.
8. **Quitter et revenir** : l'éphémère est effacé, le permanent reste chiffré sur le disque. Le mot de passe est demandé au lancement suivant.

### Accessibilité

- Tout au clavier, avec des raccourcis de type IRC.
- Contraste AA au minimum, tailles de texte réglables, ne pas indiquer un état par la couleur seule. La différence entre éphémère et permanent doit se voir sans la couleur.

### Style : motifs à éviter

- Dégradés violet-bleu, glassmorphism (verre dépoli), néons « cyber ».
- Cartes arrondies avec ombres portées partout, gros titres d'accueil façon page marketing.
- Emojis dans les titres et les boutons, icônes décoratives sans fonction.
- Viser plutôt une interface dense et lisible, proche d'un client IRC, avec une police à chasse fixe en option.

**Maquette** : à produire pendant la conception, avant le code.

---

## 6. Connectivité et réseau

- **Aucune API ni service tiers.** Le seul réseau est Tor.
- **Amorçage du lobby** : pour trouver le lobby sans serveur central, l'app doit connaître au moins une adresse onion de départ. Proposition : une ou deux instances d'Akiba sans interface, toujours allumées, dont l'adresse est intégrée à l'app. Ensuite, les pairs se découvrent entre eux. Ces nœuds ne voient que ce qui est public (le lobby), et on peut aussi saisir à la main l'adresse d'un pair.
- **Réseaux filtrés** : ponts Tor (obfs4, Snowflake, WebTunnel). Le support des transports enfichables dans arti est à vérifier au spike.
- **Pas de mode hors ligne.** À la reconnexion :
  - les messages éphémères de moins de 12 h sont rattrapés auprès des pairs ;
  - l'historique permanent manquant est synchronisé avec les pairs du salon.
- **Limites** (valeurs de départ) :
  - 4 Ko par message texte, 5 Mo et 20 mégapixels par image ;
  - débit maximal par membre, appliqué par chaque relais ;
  - preuve de travail pour les messages du lobby et les demandes de contact ;
  - files d'attente avec reprises progressives (backoff), reconstruction automatique des circuits.
- **Interface** : native en Rust (Slint, ADR 0007), sans webview. Elle ne charge rien depuis le réseau. Liens non cliquables ou ouverts après un avertissement.
- **Pas de télémétrie**, pas de vérification de mise à jour automatique hors Tor.

---

## 7. Architecture, stack, coûts, risques

### Schéma

```mermaid
flowchart LR
  subgraph App["Akiba (un binaire par OS)"]
    UI["Interface Slint en anglais<br/>native, sans webview"]
    subgraph Core["Cœur Rust"]
      Profil["Profil local chiffré<br/>identité, contacts, messages permanents"]
      Lobby["Lobby et salons publics<br/>présence, annuaire, demandes de contact"]
      Salons["Salons privés et conversations<br/>owner, modérateurs, phrases"]
      Msg["Messages<br/>éphémères en RAM ou permanents"]
      Crypto["Chiffrement de groupe<br/>MLS + X-Wing"]
      Medias["Médias<br/>ré-encodage, téléchargement à la demande"]
      Mesh["Mesh gossip<br/>anti-spam, rattrapage"]
      Cap["Capacité<br/>CPU, RAM, disque, débit"]
      Tor["Abstraction Tor<br/>arti, plan B C tor"]
    end
  end
  UI <-->|canaux| Salons
  UI <-->|canaux| Lobby
  Salons --> Msg --> Crypto --> Mesh
  Msg --> Profil
  Lobby --> Mesh
  Medias --> Crypto
  Cap --> Mesh
  Mesh --> Tor
  Tor <-->|services onion| Pairs["Autres pairs Akiba"]
  Tor <-->|amorçage| Boot["Nœuds d'amorçage du lobby"]
```

### Stack proposée

| Couche | Choix | Pourquoi |
|---|---|---|
| Langage | Rust stable | Ta demande. Sûreté mémoire, utile pour les parseurs et les décodeurs |
| Interface | Slint, native, sans webview (ADR 0007) | Tout en Rust, plus de webview à protéger. Plan B : Iced |
| Asynchrone | tokio | Standard, utilisé par arti |
| Tor | arti (`arti-client`, `tor-hsservice`), lyrebird pour les ponts (ADR 0002) | Tor embarqué dans le binaire. Plan B en C si le spike échoue |
| Groupe | OpenMLS, suite X-Wing | MLS standard : coût en log(n) pour les ajouts et retraits, confidentialité persistante, guérison après compromission |
| Demandes de contact | HPKE avec la même suite hybride | Chiffrer une demande vers la clé publique d'une personne |
| ML-KEM | libcrux, via `openmls_libcrux_crypto` (ADR 0008) | Seul fournisseur OpenMLS qui propose X-Wing |
| Mot de passe et phrases | Argon2id (crate `argon2`) | Rend coûteuse toute recherche par force brute |
| Stockage local chiffré | redb, chiffré enregistrement par enregistrement (ADR 0009) | Tout en Rust. Plan B : SQLCipher |
| Médias | crate `image` (Rust) | Décodage et ré-encodage sûrs en mémoire |
| Sérialisation | Format binaire strict et versionné (par ex. postcard) | Parsing borné, versions de protocole |
| Mémoire | `zeroize`, `secrecy` | Effacement des secrets |
| Tests | `cargo test`, `proptest`, `cargo-fuzz`, exiftool | Parseurs fuzzés, absence de métadonnées vérifiée |

### Modèle de capacité

Ton idée tient : la capacité d'un salon dépend des machines et de leur connexion. Mais **le mesh ne multiplie pas la bande passante**. Il réduit le nombre de connexions Tor par machine. Calcul refait en code, avec des valeurs d'exemple qui seront remplacées par les mesures réelles :

- 500 o par message chiffré ;
- 1 message par minute et par membre ;
- 6 voisins en gossip (valeur par défaut de GossipSub) ;
- 100 Ko/s d'envoi via Tor ;
- 1 Go de RAM pour l'historique éphémère ;
- 1,5 s par saut onion.

| Membres | Connexions par nœud (gossip / mesh complet) | Envoi par nœud, gossip | Envoi par nœud, mesh complet | RAM, 12 h d'éphémère | Disque par jour si tout est permanent | Latence (gossip) |
|---|---|---|---|---|---|---|
| 20 | 6 / 19 | 1 Ko/s | 0,2 Ko/s | 7 Mo | 14 Mo | ~3 s |
| 200 | 6 / 199 | 10 Ko/s | 1,7 Ko/s | 72 Mo | 144 Mo | ~4,5 s |
| 2 000 | 6 / 1 999 | 100 Ko/s | 16,7 Ko/s | 720 Mo | 1,4 Go | ~7,5 s |
| 10 000 | 6 / 9 999 | 500 Ko/s | 83 Ko/s | 3,6 Go | - | ~9 s |

La colonne disque est un plafond : elle suppose que tout le monde écrit 1 message par minute, toute la journée, et tout en permanent.

Formule : N max = le plus petit de trois limites.

- Envoi : `débit d'envoi / (voisins x débit de messages x taille)`, soit **2 000** membres ici.
- Mémoire : `RAM / (débit de messages x taille x 12 h)`, soit **2 778** membres.
- Latence acceptable : environ 154 000 membres, donc jamais limitante ici.

Ce qu'on en retient :

1. **En gossip, chaque nœud envoie plus qu'en mesh complet**, puisqu'il relaie les messages des autres. L'avantage du gossip : 6 connexions Tor par nœud au lieu de N-1. Au-delà de quelques dizaines de connexions onion simultanées, le mesh complet décroche (seuil à mesurer au spike).
2. **L'éphémère coûte de la RAM, le permanent du disque.** 12 h d'éphémère représentent 720 Mo à 2 000 membres actifs, et un salon privé de 200 membres entièrement permanent peut ajouter jusqu'à 144 Mo par jour. L'indicateur doit mesurer la RAM et le disque, pas seulement le processeur.
3. **Les médias ne passent pas par le gossip** (décision prise). Sinon, avec une image de 300 Ko pour 100 messages, la capacité tomberait de 2 000 à **286** membres.
4. **C'est dans le lobby que la capacité compte le plus** : il est ouvert à tous et peut grossir sans contrôle. Les salons privés restent en général petits.
5. **Mesurer le débit Tor demande un pair** : estimation de départ à partir de la machine, puis affinée avec le débit réellement observé.
6. **Le résultat reste local.** Diffuser le profil matériel permettrait de reconnaître une machine.
7. **Un salon est limité par ses relais les plus lents.** Le mesh doit préférer les relais rapides et décharger les petites machines.

### Coûts

| Poste | Montant | Note |
|---|---|---|
| Nœuds d'amorçage du lobby | 0 € sur une machine personnelle toujours allumée, sinon un petit VPS (à chiffrer) | Seul « serveur » du projet, il ne voit que le public |
| Apple Developer Program | 99 $/an, seulement si Akiba est diffusé à d'autres | Notarisation macOS. Sans elle, macOS bloque l'ouverture par défaut |
| Certificat de signature Windows | À chiffrer, seulement si Akiba est diffusé | Sans lui, alerte SmartScreen |
| Revue de sécurité externe | À chiffrer sur devis | Avant tout usage pour des échanges sensibles (H4) |
| Temps de développement | Principal coût | Projet ambitieux : avancer par phases courtes |

### Risques et parades

| Risque | Impact | Parade |
|---|---|---|
| Hébergement onion d'arti pas encore déclaré prêt pour la production | Élevé | Spike en phase 0 sur les 3 OS, abstraction Tor, plan B C tor |
| Bibliothèques post-quantiques pré-1.0, failles publiées en 2026 | Élevé | Toujours en hybride : si ML-KEM casse, X25519 tient encore. Versions épinglées, veille des alertes |
| Suite MLS X-Wing non standardisée | Moyen | Numéro de version de protocole dans chaque message, migration prévue |
| Changements de membres validés par plusieurs personnes sans serveur pour les ordonner | Élevé | Règle d'ordre déterministe de l'ADR 0003 (owner, puis modérateur le plus ancien, puis plus petite empreinte), conflits testés |
| Spam et faux comptes dans le lobby et les salons publics | Élevé | Preuve de travail, limites de débit, bannissements appliqués par les relais, `/ignore`, demandes de contact limitées |
| Nœuds d'amorçage : s'ils tombent, les nouveaux venus ne trouvent plus le lobby | Moyen | Plusieurs nœuds, saisie manuelle de l'adresse d'un pair |
| Synchronisation de l'historique permanent sans serveur | Élevé | Rattrapage par échange de résumés (ADR 0010), tests de reprise |
| Mot de passe local faible | Moyen | Argon2id avec des paramètres forts, indicateur de robustesse |
| Fuite d'IP par la webview | Supprimé | Interface native sans webview (ADR 0007). Tests de capture réseau maintenus pour tout le reste |
| Latence et débit de Tor | Moyen | Indicateur de capacité, médias à la demande, limites de taille |
| Membre malveillant (copie, flood) | Moyen | Limites de débit, exclusion MLS. Limite assumée : on ne peut pas empêcher une capture d'écran |
| Erreur dans le protocole maison | Critique | Briques standard (MLS, HPKE, Argon2id), aucune primitive maison, revue externe |
| Complexité, périmètre qui s'étend (salons publics ajoutés en conception) | Élevé | MVP découpé en phases, salons privés avant le lobby (voir le plan), spikes jetables |
| Vol de la clé du owner du lobby | Élevé | Clé gardée hors ligne, empreintes SHA-256 des binaires à comparer (ADR 0012) |

---

## Points ouverts pour la conception (tous tranchés le 18/12/2026)

| N° | Point | Réponse | Où |
|---|---|---|---|
| 1 | Amorçage du lobby | Une ou deux instances sans interface, adresses intégrées, saisie manuelle d'un pair | Conception 5.1, ADR 0005 |
| 2 | Lobby éphémère uniquement (H1) | Oui, verrouillé | ADR 0004 |
| 3 | Anti-spam et modération du lobby | Preuve de travail, limites de débit, bannissements appliqués par les relais. Le lobby a un owner (clé dédiée hors ligne) et des modérateurs | Conception 5.7 et 6.6, ADR 0005 |
| 4 | Phrase de salon (H2) | Deux façons : `/invite pseudo` pour un contact, ou phrase au porteur avec code de vérification | ADR 0005 |
| 5 | Ordre des changements, départ du owner | Owner, puis modérateur le plus ancien, puis plus petite empreinte. Transmission par `/owner`, sinon le modérateur le plus ancien | ADR 0003, 0005 |
| 6 | Historique pour les nouveaux, suppression pour tous | Réglage du owner, désactivé par défaut. Suppression par l'auteur, le owner ou un modérateur | ADR 0004 |
| 7 | Mode par défaut, mode imposé | Éphémère par défaut. Le owner peut imposer « éphémère uniquement » | ADR 0004 |
| 8 | Mesh | Gossip maison minimal | ADR 0010 |
| 9 | Moteur Tor | arti, confirmé par le spike | ADR 0002, 0011 |
| 10 | Bibliothèque ML-KEM | libcrux, via OpenMLS | ADR 0008 |
| 11 | Stockage local chiffré | redb, chiffré enregistrement par enregistrement | ADR 0009 |
| 12 | Maquette | Ambiance sombre, titre BM Biscuit, fenêtre adaptative | `docs/maquettes/`, ADR 0007 |

Ajouts de la conception : salons publics et annuaire dans le MVP, interface native Slint au lieu de Tauri, diffusion au porteur et à ses proches (ADR 0012).

---

## Sources (consultées le 18/12/2026)

- Quiet : [wiki Protocol](https://github.com/TryQuiet/quiet/wiki/Protocol), [Google Play](https://play.google.com/store/apps/details?id=com.quietmobile)
- SimpleX : [guide de durcissement 2025-2026](https://sparkforge.pro/the-complete-simplex-chat-hardening-guide-2025-2026/), [site officiel](https://simplex.chat/messaging/)
- Cwtch : [Security Handbook](https://docs.openprivacy.ca/cwtch-security-handbook/print.html), [privacytools.io](https://www.privacytools.io/app/cwtch)
- Briar : [site officiel](https://briarproject.org/)
- Veilid : [Wikipedia](https://en.wikipedia.org/wiki/Veilid)
- Arti : [FAQ officielle](https://arti.torproject.org/FAQs/), [capacités et limites](https://arti.torproject.org/guides/capability-limitations/), [rapport de fiabilité](https://github.com/brewsterkahle/onionpress/issues/75)
- Tor post-quantique : [Post Quantum Migration of Tor (ePrint 2025/479)](https://eprint.iacr.org/2025/479.pdf), [forum Tor, TLS post-quantique](https://forum.torproject.org/t/tor-relays-post-quantum-cryptography-in-tors-tls-layer-help-needed/21288)
- libcrux : [Cryspen, ML-KEM vérifié](https://cryspen.com/post/ml-kem-implementation/), [Verification Theatre (ePrint 2026/192)](https://eprint.iacr.org/2026/192)
- OpenMLS post-quantique : [Cryspen, PQ OpenMLS](https://cryspen.com/post/pq-openmls/), [openmls sur pub.dev](https://pub.dev/documentation/openmls/latest/), [brouillon X-Wing](https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/)
- libp2p sur Tor : [libp2p-community-tor](https://docs.rs/libp2p-community-tor/latest)
- Apple Developer Program : [Vibecode Docs](https://www.vibecodeapp.com/docs/guides/apple-developer-account), [ASOGauge](https://asogauge.com/blog/apple-developer-account/)
