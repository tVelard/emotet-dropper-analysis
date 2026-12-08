#!/usr/bin/env python3
"""
dechiffre_overlay.py - TP analyse de malware, échantillon ocr.bin

Le script ne fait que lire et transformer des octets : il n'exécute rien.
payload.bin est un exécutable malveillant : il doit rester dans la VM.
"""
import hashlib
import os
import struct
import sys
from datetime import datetime, timezone

DELIMITEUR = b"5665778782565768827838"
CLE = b"57576736879580478257258376974939"


def dechiffre(bloc: bytes) -> bytes:
    n = len(CLE)
    return bytes(b ^ CLE[i % n] ^ (0xFF - (i % 256)) for i, b in enumerate(bloc))


def main() -> None:
    if len(sys.argv) != 2:
        sys.exit("usage : python3 -I dechiffre_overlay.py ocr.bin")
    chemin = sys.argv[1]
    data = open(chemin, "rb").read()
    print(f"[+] {chemin} : {len(data)} octets")

    debut = data.find(DELIMITEUR)
    fin = data.find(DELIMITEUR, debut + len(DELIMITEUR)) if debut >= 0 else -1
    if debut < 0 or fin < 0:
        sys.exit("[-] délimiteurs introuvables")
    print(f"[+] délimiteur 1 à l'offset {hex(debut)}, délimiteur 2 à l'offset {hex(fin)}")

    bloc = data[debut + len(DELIMITEUR):fin]
    print(f"[+] bloc chiffré : {len(bloc)} octets")
    clair = dechiffre(bloc)

    if clair[:2] != b"MZ":
        sys.exit("[-] le résultat ne commence pas par MZ : rien n'est écrit")
    e_lfanew = struct.unpack_from("<I", clair, 0x3C)[0]
    if clair[e_lfanew:e_lfanew + 4] != b"PE\0\0":
        sys.exit("[-] signature PE absente : rien n'est écrit")

    sortie = os.path.join(os.path.dirname(os.path.abspath(chemin)), "payload.bin")
    if os.path.exists(sortie):
        os.chmod(sortie, 0o600)
    with open(sortie, "wb") as f:
        f.write(clair)
    os.chmod(sortie, 0o400)
    print(f"[+] charge écrite dans {sortie} (lecture seule)")

    machine, nsec, horodatage = struct.unpack_from("<HHI", clair, e_lfanew + 4)
    opt = e_lfanew + 24
    point_entree, = struct.unpack_from("<I", clair, opt + 16)
    image_base, = struct.unpack_from("<I", clair, opt + 28)
    print(f"    machine 0x{machine:04x}, {nsec} sections")
    print(f"    compilation : {datetime.fromtimestamp(horodatage, timezone.utc)} (0x{horodatage:08x})")
    print(f"    point d'entrée RVA 0x{point_entree:x}, ImageBase 0x{image_base:x}")
    print(f"    MD5    {hashlib.md5(clair).hexdigest()}")
    print(f"    SHA-1  {hashlib.sha1(clair).hexdigest()}")
    print(f"    SHA-256 {hashlib.sha256(clair).hexdigest()}")


if __name__ == "__main__":
    main()
