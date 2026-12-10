#!/usr/bin/env python3
"""Sentetik şerit kipi testi.

MAJIN'in şerit döngüsünü koddan bağımsız olarak yeniden yazan küçük bir emülatörle
rastgele anahtarlı bir test dosyası şifreler, ardından majin_decrypt.py ile:
  1) anahtarla tam çözmenin orijinali bayt bayt geri verdiğini,
  2) anahtarsız kurtarmada (salvage) şifresiz bölgelerin birebir korunduğunu
denetler. Gerçek fidye yazılımı kullanılmaz; hiçbir gerçek anahtar içermez.

Kullanım: python3 tests/test_serit.py [--mb 400] [--profil varsayilan|hizli]
"""
import argparse, os, struct, subprocess, sys, tempfile, random
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

TOOL = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "tools", "majin_decrypt.py")
PROFILES = {"varsayilan": (5, 30, 0), "hizli": (3, 10, 300 << 20)}


def ks_xor(data, key, nonce):
    enc = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    nb = (len(data) + 15) // 16
    ks = enc.update(b"".join(nonce + i.to_bytes(8, "little") for i in range(nb)))
    return bytes(a ^ b for a, b in zip(data, ks))


def encrypt(path, pub, profile):
    """Şifreleyicinin şerit kipini taklit eder; şifreli bölgelerin listesini döndürür."""
    n, permille, cap = PROFILES[profile]
    size = os.path.getsize(path); key = os.urandom(32); nonce = os.urandom(8)
    L = (size // 1000) * permille
    if L * n < (size // 100) * 2: L = (size // 100) * 2 // n
    L = max(L, 0x1E00000)
    if cap: L = min(L, cap)
    regs = []
    with open(path, "r+b") as f:
        for i in range(n):
            o = 0 if i == 0 else size - L if i == n - 1 else min((i * size) // (n - 1), size - L)
            nn = nonce[:7] + bytes([nonce[7] ^ i])
            f.seek(o); pt = f.read(L); f.seek(o); f.write(ks_xor(pt, key, nn)); regs.append((o, L))
        st = b"SCT2" + bytes([2, 0, 0, 0]) + struct.pack("<QQ", L, n) + key + nonce
        f.seek(0, 2); f.write(pub.encrypt(st, padding.PKCS1v15())[::-1] + b"ENCRYPTEDAES256!")
    os.rename(path, path + ".majin")
    return regs


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--mb", type=int, default=400)
    ap.add_argument("--profil", choices=PROFILES, default="varsayilan"); a = ap.parse_args()
    with tempfile.TemporaryDirectory() as d:
        priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        pem = os.path.join(d, "test.pem")
        open(pem, "wb").write(priv.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()))
        random.seed(1); words = b"fatura musteri hesap rapor tutar tarih banka odeme toplam vergi".split()
        block = b"\n".join(b" ".join(random.choice(words) for _ in range(12)) for _ in range(20000))[: 1 << 20]
        src = os.path.join(d, "ornek.db"); size = a.mb * (1 << 20) + 12345
        with open(src, "wb") as f:
            for i in range(size // len(block)): f.write(block[:-8] + i.to_bytes(8, "big"))
            f.write(block[: size % len(block)])
        orig = open(src, "rb").read()
        regs = encrypt(src, priv.public_key(), a.profil)
        enc = src + ".majin"
        subprocess.run([sys.executable, TOOL, "decrypt", "--key", pem, enc, "-o", os.path.join(d, "cozulen")], check=True)
        ok1 = open(os.path.join(d, "cozulen", "ornek.db"), "rb").read() == orig
        subprocess.run([sys.executable, TOOL, "salvage", enc, "-o", os.path.join(d, "kismi")], check=True)
        sal = open(os.path.join(d, "kismi", "ornek.db.majin.kismi"), "rb").read()
        mask = bytearray(len(orig))
        for o, L in regs: mask[o:o + L] = b"\1" * L
        ok2 = len(sal) == len(orig) and all(sal[i:i + (1 << 16)] == orig[i:i + (1 << 16)] for i in range(0, len(orig), 1 << 16) if not any(mask[i:i + (1 << 16)]))
        print(f"anahtarla tam çözme: {'GEÇTİ' if ok1 else 'KALDI'}")
        print(f"anahtarsız kurtarma (şifresiz bölgeler birebir): {'GEÇTİ' if ok2 else 'KALDI'}")
        sys.exit(0 if ok1 and ok2 else 1)


if __name__ == "__main__":
    main()
