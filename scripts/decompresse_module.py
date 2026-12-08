#!/usr/bin/env python3
"""
decompresse_module.py - TP analyse de malware, échantillon ocr.bin, étape 3

Le script ne fait que lire et transformer des octets : il n'exécute rien.
Les modules produits sont malveillants : ils doivent rester dans la VM.

"""
import hashlib
import os
import re
import struct
import sys

VA_BLOC = 0x4069E8
VA_CLE_XOR = 0x40643C      # clé XOR de 21 octets des chaînes (g_xorKey21)
TAILLE_ENTETE = 0x70

IPS_C2 = ["119.59.124.163", "192.163.239.60", "188.126.72.179", "200.159.128.132",
          "195.219.57.34", "64.207.134.54", "103.245.153.70", "202.44.54.4",
          "178.23.244.51", "103.228.200.37", "162.144.46.185"]
MOTS_CLES = ["mozilla", "msie", "trident", ".php", "http", "post", "currentversion",
             "\\run", "software\\", "content-", "adobe", "%x", "%s", "%d", ".exe"]


def lznt1(data: bytes) -> bytes:
    """Décompression LZNT1 (format 2 de RtlDecompressBuffer)."""
    out = bytearray()
    i, n = 0, len(data)
    while i + 2 <= n:
        entete = struct.unpack_from("<H", data, i)[0]
        i += 2
        if entete == 0:
            break
        taille = (entete & 0x0FFF) + 1
        bloc = data[i:i + taille]
        i += taille
        if not entete & 0x8000:
            out += bloc
            continue
        dec = bytearray()
        j = 0
        while j < len(bloc):
            drapeaux = bloc[j]
            j += 1
            for bit in range(8):
                if j >= len(bloc):
                    break
                if not (drapeaux >> bit) & 1:
                    dec.append(bloc[j])
                    j += 1
                    continue
                if j + 2 > len(bloc):
                    j = len(bloc)
                    break
                jeton = struct.unpack_from("<H", bloc, j)[0]
                j += 2
                pos, masque, decalage = len(dec) - 1, 0xFFF, 12
                while pos >= 0x10:
                    masque >>= 1
                    decalage -= 1
                    pos >>= 1
                longueur = (jeton & masque) + 3
                distance = (jeton >> decalage) + 1
                for _ in range(longueur):
                    dec.append(dec[-distance])
        if i < n and len(dec) < 0x1000:
            dec += b"\0" * (0x1000 - len(dec))
        out += dec
    return bytes(out)


def va_vers_offset(pe: bytes, va: int) -> int:
    e = struct.unpack_from("<I", pe, 0x3C)[0]
    nsec = struct.unpack_from("<H", pe, e + 6)[0]
    taille_opt = struct.unpack_from("<H", pe, e + 20)[0]
    base = struct.unpack_from("<I", pe, e + 24 + 28)[0]
    rva = va - base
    table = e + 24 + taille_opt
    for k in range(nsec):
        s = table + 40 * k
        vaddr, taille_brute, ptr_brut = struct.unpack_from("<III", pe, s + 12)
        vsize = struct.unpack_from("<I", pe, s + 8)[0]
        if vaddr <= rva < vaddr + max(vsize, taille_brute):
            return ptr_brut + (rva - vaddr)
    raise ValueError("adresse hors des sections")


def restaure_entete(mod: bytearray) -> str:
    """Remet les signatures et champs effacés ; renvoie '32' ou '64'."""
    e = struct.unpack_from("<I", mod, 0x3C)[0]
    taille_opt = struct.unpack_from("<H", mod, e + 20)[0]
    bits = "64" if taille_opt == 0xF0 else "32"
    mod[0:2] = b"MZ"
    mod[e:e + 4] = b"PE\0\0"
    if struct.unpack_from("<H", mod, e + 4)[0] == 0:
        struct.pack_into("<H", mod, e + 4, 0x8664 if bits == "64" else 0x14C)
    if struct.unpack_from("<H", mod, e + 24)[0] == 0:
        struct.pack_into("<H", mod, e + 24, 0x20B if bits == "64" else 0x10B)
    return bits


def chaines_xor(mod: bytes, cle: bytes, debut: int = 0, mini: int = 6):
    """Chaînes chiffrées par XOR (clé redémarrée au début de chaque chaîne)."""
    res, s = [], debut
    while s < len(mod):
        i = 0
        while s + i < len(mod) and 0x20 <= (mod[s + i] ^ cle[i % len(cle)]) < 0x7F:
            i += 1
        if i >= mini:
            res.append((s, bytes(mod[s + k] ^ cle[k % len(cle)] for k in range(i)).decode()))
            s += i
        else:
            s += 1
    return res


def tri(mod: bytes, cle: bytes) -> None:
    ascii_ = [m.group().decode() for m in re.finditer(rb"[\x20-\x7e]{5,}", mod)]
    utf16 = [m.group().decode("utf-16le") for m in re.finditer(rb"(?:[\x20-\x7e]\x00){5,}", mod)]
    print(f"    chaînes : {len(ascii_)} ASCII, {len(utf16)} UTF-16")
    for nom, liste in (("ASCII", ascii_), ("UTF-16", utf16)):
        for c in liste:
            if any(k in c.lower() for k in MOTS_CLES) or re.search(r"\d+\.\d+\.\d+\.\d+", c):
                print(f"      [{nom}] {c[:120]}")
    print("    chaînes déchiffrées (XOR, clé de la charge) ; un caractère parasite peut suivre la fin réelle :")
    for pos, c in chaines_xor(mod, cle):
        lisible = sum(ch.isalnum() or ch in " .,'()/;:" for ch in c) / len(c)
        if any(k in c for k in (".dll", "%s", "%x", "%u", "%X")) or (len(c) >= 8 and lisible > 0.75):
            print(f"      0x{pos:05x}  {c[:200]}")
    trouves = 0
    for ip in IPS_C2:
        octets = bytes(int(x) for x in ip.split("."))
        for forme, motif in (("texte", ip.encode()), ("DWORD", octets[::-1]), ("octets", octets)):
            pos = mod.find(motif)
            if pos >= 0:
                trouves += 1
                print(f"      IP C2 {ip} trouvée ({forme}) à 0x{pos:x}")
                break
    if trouves:
        print(f"    {trouves} IP C2 sur 11 retrouvées dans le module")
    else:
        print("      aucune des 11 IP C2 en clair (texte ou binaire) : configuration probablement chiffrée")


def analyse(bloc: bytes, cle: bytes, dossier: str, ecrire: bool = True) -> None:
    taille_a, taille_b = struct.unpack_from("<II", bloc, 0)
    parties = [(TAILLE_ENTETE, taille_a), (TAILLE_ENTETE + taille_a, taille_b)]
    for debut, taille in parties:
        partie = bloc[debut:debut + taille]
        attendu = struct.unpack_from("<I", partie, 0)[0]
        mod = bytearray(lznt1(partie[8:]))
        print(f"[+] partie à +0x{debut:x} : {taille} octets compressés -> {len(mod)} octets (attendu {attendu})")
        if len(mod) != attendu:
            print("[-] taille inattendue : partie ignorée")
            continue
        bits = restaure_entete(mod)
        e = struct.unpack_from("<I", mod, 0x3C)[0]
        nsec = struct.unpack_from("<H", mod, e + 6)[0]
        print(f"    module {bits} bits, {nsec} sections (en-tête PE effacé puis restauré)")
        print(f"    MD5    {hashlib.md5(mod).hexdigest()}")
        print(f"    SHA-256 {hashlib.sha256(mod).hexdigest()}")
        if ecrire:
            sortie = os.path.join(dossier, f"module_{bits}.bin")
            if os.path.exists(sortie):
                os.chmod(sortie, 0o600)
            with open(sortie, "wb") as f:
                f.write(mod)
            os.chmod(sortie, 0o400)
            print(f"    écrit dans {sortie} (lecture seule)")
        tri(bytes(mod), cle)


def main() -> None:
    if len(sys.argv) != 2:
        sys.exit("usage : python3 -I decompresse_module.py payload.bin")
    chemin = sys.argv[1]
    pe = open(chemin, "rb").read()
    if pe[:2] != b"MZ":
        sys.exit("[-] payload.bin ne commence pas par MZ")
    off = va_vers_offset(pe, VA_BLOC)
    taille_a, taille_b = struct.unpack_from("<II", pe, off)
    bloc = pe[off:off + TAILLE_ENTETE + taille_a + taille_b]
    print(f"[+] bloc à 0x{VA_BLOC:x} (offset fichier 0x{off:x}) : parties de {taille_a} et {taille_b} octets")
    off_cle = va_vers_offset(pe, VA_CLE_XOR)
    cle = pe[off_cle:off_cle + 21]
    print(f"[+] clé XOR des chaînes : {cle.hex()}")
    analyse(bloc, cle, os.path.dirname(os.path.abspath(chemin)))


if __name__ == "__main__":
    main()
