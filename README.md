# Analyse du malware `ocr.bin` (Emotet, 2015)

Télécom Paris, 3e année, Forensics des systèmes et réseaux. Auteurs : Jérémy Giudicelli, Thomas Velard.

Analyse statique, dynamique et reverse engineering d'un dropper Emotet. Le rapport complet est dans [Rapport.md](Rapport.md) ([PDF](Rapport.pdf)), les slides de soutenance dans `Soutenance - Analyse du malware ocr.bin.pptx`.

> ⚠️ Ce dépôt ne contient **aucun binaire malveillant** : uniquement le rapport, du pseudo-code décompilé (Ghidra) et des scripts qui transforment des octets sans rien exécuter. L'échantillon et les charges extraites sont restés dans les VM d'analyse.

## Démarche

```mermaid
flowchart LR
    S["1. Analyse statique<br/>file, pedump, strings, capa, diec"] --> D["2. Analyse dynamique<br/>VM Windows 10 + Procmon, Regshot,<br/>INetSim, Wireshark"]
    D --> R["3. Reverse engineering<br/>Ghidra, x32dbg + ScyllaHide"]
    R --> I["4. IoCs + remédiation"]
    R -. corrige .-> S
```

### Laboratoire isolé

```mermaid
flowchart LR
    subgraph malnet["Réseau interne malnet (sans Internet)"]
        W["VM victime Windows 10<br/>exécute ocr.exe"] -->|DNS + HTTP| X["VM REMnux 10.0.0.1<br/>passerelle, INetSim, Wireshark"]
    end
    H["Hôte"] -. dossiers partagés, USB,<br/>presse-papiers coupés .- malnet
```

## Chaîne d'infection reconstituée

```mermaid
flowchart TD
    A["ocr.exe<br/>loader VB6, 96 Ko"] -->|"relit son fichier, extrait l'overlay<br/>entre 2 délimiteurs, XOR clé 32 chiffres"| B["payload.bin<br/>charge C, 50 Ko, sans imports"]
    A -->|"process hollowing<br/>de sa propre copie (RunPE)"| B
    B -->|leurre| L["Faux message d'erreur<br/>Adobe Reader"]
    B -->|"SeDebugPrivilege +<br/>hook NtClose"| E["Module injecté dans explorer.exe<br/>LZNT1, en-têtes effacés"]
    B -->|persistance| P["%LOCALAPPDATA%\{GUID}.exe<br/>+ clé HKCU\...\Run"]
    E -->|"POST /hex/déc.php<br/>port 8080, toutes les 60 s"| C["11 serveurs C2"]
    P -. au démarrage de session .-> A
```

## Contenu

| Fichier | Rôle |
|---|---|
| `Rapport.md` / `Rapport.pdf` | Rapport technique complet (méthodo, analyses, IoCs, remédiation) |
| `figures/`, `image*.png` | Captures référencées par le rapport |
| `dechiffre_overlay.py` | Étape 2 : extrait et déchiffre l'overlay de `ocr.bin` → `payload.bin` |
| `decompresse_module.py` | Étape 3 : décompresse (LZNT1) le module injecté et extrait sa configuration C2 |
| `*_decomp.c`, `*_decomp_renomme.c` | Pseudo-code Ghidra brut puis avec fonctions/variables renommées |
| `ocr_listing.txt`, `payload_decomp.txt` | Listings désassemblés |

Les scripts se lancent **dans la VM d'analyse uniquement** : `python3 -I dechiffre_overlay.py ocr.bin`.

## Indicateurs principaux

| Type | Valeur |
|---|---|
| SHA-256 `ocr.bin` | `6393fe8dd4721190f240e22feeb769675b6194a70cabd5a415c2364686a9089c` |
| SHA-256 charge déchiffrée | `d746baede2c747ba668d4a0e628d8af02850839e55986e7603330d273ae6cc98` |
| Persistance | valeur `{GUID}` sous `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` |
| Réseau | POST `/<hex>/<décimal>.php` sur le port 8080, User-Agent « Windows NT 7.1 » |

Liste complète (11 C2, clés XOR, empreintes des modules) : section 7 du rapport.
