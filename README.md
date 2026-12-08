# Emotet dropper analysis (`ocr.bin`)

Static, dynamic and reverse-engineering analysis of a 2015 Emotet dropper.
Télécom Paris, 3rd year, *Forensics of systems and networks*. Authors: Jérémy Giudicelli, Thomas Velard.

The full report (in French) is in [report/Rapport.md](report/Rapport.md) ([PDF](report/Rapport.pdf)).

> ⚠️ This repository contains **no malicious binary**: only the report, Ghidra pseudo-code and scripts that transform bytes without executing anything. The sample and the extracted payloads never left the analysis VMs.

## Repository layout

```
report/
  Rapport.md / .pdf         full technical report (methodology, analyses, IoCs, remediation)
  Rapport-latex.pdf         LaTeX version of the report
  figures/                  screenshots used by the report (figNN_* REMnux/Windows, kaliNN_* Kali)
  figures/extra/            screenshots not used in the final report
ghidra/
  stage1-vb6-loader/        decompiled loader: raw export, renamed copy, disassembly listing
  stage2-payload/           decompiled payload, incl. the decoy thread at 0x401220
scripts/
  dechiffre_overlay.py      stage 1 → 2: extracts and XOR-decrypts the overlay into payload.bin
  decompresse_module.py     stage 2 → 3: LZNT1-decompresses the injected module, dumps C2 config
slides/                     defense presentation
```

Scripts must be run **inside the analysis VM only**: `python3 -I scripts/dechiffre_overlay.py ocr.bin`.

## Methodology

```mermaid
flowchart LR
    S["1. Static analysis<br/>file, pedump, strings, capa, diec"] --> D["2. Dynamic analysis<br/>Windows 10 VM + Procmon, Regshot,<br/>INetSim, Wireshark"]
    D --> R["3. Reverse engineering<br/>Ghidra, x32dbg + ScyllaHide"]
    R --> I["4. IoCs + remediation"]
    R -. corrects .-> S
```

### Isolated lab

```mermaid
flowchart LR
    subgraph malnet["Internal network malnet (no Internet)"]
        W["Windows 10 victim VM<br/>runs ocr.exe"] -->|DNS + HTTP| X["REMnux VM 10.0.0.1<br/>gateway, INetSim, Wireshark"]
    end
    H["Host"] -. shared folders, USB,<br/>clipboard disabled .- malnet
```

## Reconstructed infection chain

```mermaid
flowchart TD
    A["ocr.exe<br/>VB6 loader, 96 KB"] -->|"reads its own file, extracts the overlay<br/>between 2 delimiters, XOR with 32-digit key"| B["payload.bin<br/>C payload, 50 KB, no imports"]
    A -->|"process hollowing<br/>of its own copy (RunPE)"| B
    B -->|decoy| L["Fake Adobe Reader<br/>error message"]
    B -->|"SeDebugPrivilege +<br/>NtClose hook"| E["Module injected into explorer.exe<br/>LZNT1, headers wiped"]
    B -->|persistence| P["%LOCALAPPDATA%\{GUID}.exe<br/>+ HKCU\...\Run key"]
    E -->|"POST /hex/dec.php<br/>port 8080, every 60 s"| C["11 C2 servers"]
    P -. at logon .-> A
```

## Key indicators

| Type | Value |
|---|---|
| SHA-256 `ocr.bin` | `6393fe8dd4721190f240e22feeb769675b6194a70cabd5a415c2364686a9089c` |
| SHA-256 decrypted payload | `d746baede2c747ba668d4a0e628d8af02850839e55986e7603330d273ae6cc98` |
| Persistence | `{GUID}` value under `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` |
| Network | POST `/<hex>/<decimal>.php` on port 8080, User-Agent “Windows NT 7.1” |

Full list (11 C2s, XOR keys, module hashes): section 7 of the report.
