#!/usr/bin/env python3
"""Majinahanashi / MAJIN (.majin) şifre çözme ve kısmi kurtarma aracı.

Dosya düzeni (şifreleyicinin kodundan, FUN_140008400 ve FUN_140005xxx; gerçek kurban dosyasında doğrulandı):
  [içerik: AES-256-CTR][256 bayt RSA-2048 PKCS#1 v1.5, CryptoAPI ters bayt sırası]["ENCRYPTEDAES256!"]
  RSA bloğu açılınca 64 bayt:
    0  "SCT2"            4  mod (0 = tam dosya, 2 = şerit)    8  şerit uzunluğu (u64)
    16 şerit sayısı (u64) 24 AES-256 anahtarı (32 bayt)        56 nonce (8 bayt)
  Sayaç bloğu: nonce || sayaç (8 bayt, little-endian), her şerit için sıfırdan başlar.
  Şerit modunda şerit i'nin nonce'unun son baytı i ile XOR'lanır.
  Şerit konumları: 0. şerit dosya başında, sonuncusu dosya sonunda, aradakiler i * boyut / (N - 1).

Komutlar:
  decrypt --key KURBAN.pem dosya.majin [-o klasör]   anahtarla tam çözme
  info    --key KURBAN.pem dosya.majin               yapıyı gösterir, yazmaz
  map     dosya.majin                                 anahtarsız: hangi bölgeler şifreli (şerit haritası)
  salvage dosya.majin [-o klasör]                     anahtarsız: şifreli şeritleri sıfırlayıp kalanı kurtarır
Orijinal dosyaya dokunmaz.
"""
import argparse, math, os, struct, sys, collections
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

MARKER = b"ENCRYPTEDAES256!"
TAIL = 256 + len(MARKER)
MB = 1 << 20
MIN_STRIPE = 0x1E00000          # 30 MB
STRIPE_THRESHOLD = 0x12C00000   # 300 MB; bundan büyük dosyalar şeritli şifrelenir
PROFILES = {"varsayilan": (5, 30, 0), "hizli": (3, 10, 300 * MB)}   # (şerit sayısı, binde pay, üst sınır)


# ---------------------------------------------------------------- yapı
def footer(path):
    size = os.path.getsize(path)
    with open(path, "rb") as f:
        f.seek(size - TAIL); tail = f.read()
    if not tail.endswith(MARKER):
        raise ValueError("Majin işareti (ENCRYPTEDAES256!) yok; dosya Majin ile şifrelenmemiş olabilir")
    return size - TAIL, tail[:256]


def rsa_open(blob, pem):
    """CryptoAPI CryptEncrypt çıktısı ters bayt sıralıdır; dolgu elle doğrulanır (kütüphanenin örtük reddi yüzünden)."""
    key = serialization.load_pem_private_key(open(pem, "rb").read(), password=None)
    pn = key.private_numbers(); n, d = pn.public_numbers.n, pn.d
    for name, b in (("ters (CryptoAPI)", blob[::-1]), ("düz", blob)):
        c = int.from_bytes(b, "big")
        if c >= n: continue
        m = pow(c, d, n).to_bytes(256, "big")
        sep = m.find(b"\x00", 2)
        if m[:2] == b"\x00\x02" and sep >= 10:
            return m[sep + 1:], name
    raise ValueError("RSA bloğu bu anahtarla açılamadı: anahtar bu kurbana ait değil")


def parse_struct(s):
    if len(s) != 64 or s[:4] != b"SCT2":
        raise ValueError(f"beklenmeyen yapı ({len(s)} bayt, başlık {s[:4]!r})")
    mode = s[4]
    stripe_len, stripe_cnt = struct.unpack("<QQ", s[8:24])
    return dict(mode=mode, stripe_len=stripe_len, stripe_cnt=stripe_cnt, key=s[24:56], nonce=s[56:64])


# ---------------------------------------------------------------- şerit düzeni
def stripe_offsets(size, length, count):
    """FUN_140005xxx'teki döngü: 0, i*size/(N-1), son şerit size-length; taşan konum size-length'e çekilir."""
    offs, last = [], size - length
    for i in range(count):
        if count == 1 or i == 0:
            o = 0 if length <= size else last
        elif i == count - 1:
            o = last
        else:
            o = (i * size) // (count - 1)
            if o + length > size: o = last
        offs.append(max(0, o))
    return offs


def predicted_stripe_len(size, profile):
    n, permille, cap = PROFILES[profile]
    length = (size // 1000) * permille if permille > 0 else MIN_STRIPE
    floor2 = (size // 100) * 2
    if length * n < floor2: length = floor2 // n
    length = max(length, MIN_STRIPE)
    if cap > 0: length = min(length, cap)
    return n, length


# ---------------------------------------------------------------- AES-CTR
def ctr_xor(f, nonce, key, start, length, stripe_base=0):
    """Şerit içi ofset (start - stripe_base) üzerinden sayaçla çözer."""
    rel = start - stripe_base
    blk, skip = rel // 16, rel % 16
    f.seek(start - skip); ct = f.read(length + skip)
    enc = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    nb = (len(ct) + 15) // 16
    ks = enc.update(b"".join(nonce + (blk + i).to_bytes(8, "little") for i in range(nb)))
    return bytes(a ^ b for a, b in zip(ct, ks))[skip:]


def regions(info, data_len):
    if info["mode"] == 0:
        return [(0, data_len, info["nonce"])]
    out = []
    for i, o in enumerate(stripe_offsets(data_len, info["stripe_len"], info["stripe_cnt"])):
        nonce = info["nonce"][:7] + bytes([info["nonce"][7] ^ i])
        out.append((o, min(info["stripe_len"], data_len - o), nonce))
    return out


def decrypt(path, pem, out_dir):
    data_len, blob = footer(path)
    s, order = rsa_open(blob, pem); info = parse_struct(s)
    os.makedirs(out_dir, exist_ok=True)
    dst = os.path.join(out_dir, os.path.basename(path)[:-6] if path.endswith(".majin") else os.path.basename(path) + ".cozulen")
    with open(path, "rb") as f, open(dst, "wb") as d:
        # önce dosyanın şifresiz gövdesini kopyala, sonra şifreli bölgeleri üzerine yaz
        f.seek(0); rem = data_len
        while rem:
            b = f.read(min(rem, 8 * MB)); d.write(b); rem -= len(b)
        for o, ln, nonce in regions(info, data_len):
            pos = o
            while pos < o + ln:
                n = min(8 * MB, o + ln - pos)
                d.seek(pos); d.write(ctr_xor(f, nonce, info["key"], pos, n, stripe_base=o)); pos += n
    return dst, info, order


# ---------------------------------------------------------------- anahtarsız harita
def entropy(b):
    if not b: return 0.0
    c = collections.Counter(b); n = len(b)
    return -sum(v / n * math.log2(v / n) for v in c.values())


def scan_map(path, step=MB, sample=64 * 1024):
    """1 MB'lık adımlarla örnek alıp entropisi 7.9 üstü (şifreli görünen) bölgeleri listeler."""
    data_len, _ = footer(path)
    hi = []
    with open(path, "rb") as f:
        for pos in range(0, data_len, step):
            f.seek(pos); hi.append(entropy(f.read(min(sample, data_len - pos))) > 7.9)
    runs, cur = [], None
    for i, h in enumerate(hi):
        if h and cur is None: cur = i
        if not h and cur is not None: runs.append((cur * step, i * step)); cur = None
    if cur is not None: runs.append((cur * step, data_len))
    return data_len, runs


def match_profile(data_len, runs):
    """Ölçülen şifreli bölgeleri kodun iki profiliyle karşılaştırır. Bir profil ancak şerit sayısı ölçülen
    bölge sayısına eşitse ve her tahmini şeridin ortası ölçülen bir bölgeye düşüyorsa kabul edilir."""
    best = None
    for prof in PROFILES:
        n, ln = predicted_stripe_len(data_len, prof)
        pred = [(o, o + ln) for o in stripe_offsets(data_len, ln, n)]
        hit = sum(any(a <= (s + e) // 2 < b for a, b in runs) for s, e in pred)
        exact = hit == n and len(runs) == len(set(pred))
        score = (exact, hit - abs(len(runs) - n))
        if best is None or score > best[0]: best = (score, prof, hit, pred, n, ln, exact)
    _, prof, hit, pred, n, ln, exact = best
    return prof, hit, pred, n, ln, exact


def refine(path, runs, data_len, win=4096):
    """Profil eşleşmezse şifreli bölge kenarlarını 4 KB çözünürlüğe indirir."""
    out = []
    with open(path, "rb") as f:
        def enc_at(pos):
            f.seek(pos); return entropy(f.read(win)) > 7.5
        for s, e in runs:
            lo = max(0, s - MB)
            while lo < s and not enc_at(lo): lo += win
            hi = e
            while hi < min(data_len, e + MB) and enc_at(hi): hi += win
            out.append((lo, min(hi, data_len)))
    return out


def salvage(path, out_dir, prof=None):
    data_len, runs = scan_map(path)
    regions_, how = refine(path, runs, data_len), "ölçüm (4 KB çözünürlük)"
    if data_len > STRIPE_THRESHOLD:
        prof_, hit, pred, n, ln, exact = match_profile(data_len, runs)
        if exact: regions_, how = pred, f"kod formülü, {prof_} profili (bayt düzeyinde kesin)"
    os.makedirs(out_dir, exist_ok=True)
    dst = os.path.join(out_dir, os.path.basename(path) + ".kismi")
    with open(path, "rb") as f, open(dst, "wb") as d:
        rem = data_len
        while rem:
            b = f.read(min(rem, 8 * MB)); d.write(b); rem -= len(b)
        for s, e in regions_:
            d.seek(s); left = e - s
            while left:
                n = min(left, 8 * MB); d.write(b"\0" * n); left -= n
    enc = sum(e - s for s, e in regions_)
    return dst, regions_, enc, data_len, how


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sp = ap.add_subparsers(dest="cmd", required=True)
    for c in ("decrypt", "info"):
        p = sp.add_parser(c); p.add_argument("file"); p.add_argument("--key", required=True); p.add_argument("-o", "--out", default="cozulen")
    p = sp.add_parser("map"); p.add_argument("file")
    p = sp.add_parser("salvage"); p.add_argument("file"); p.add_argument("-o", "--out", default="kismi")
    a = ap.parse_args()
    if a.cmd == "info":
        data_len, blob = footer(a.file); s, order = rsa_open(blob, a.key); i = parse_struct(s)
        print(f"RSA bloğu {order} bayt sırasıyla açıldı; mod {i['mode']} ({'tam dosya' if i['mode'] == 0 else 'şerit'})")
        if i["mode"]: print(f"şerit: {i['stripe_cnt']} adet × {i['stripe_len'] / MB:.1f} MB")
        for o, ln, _ in regions(i, data_len): print(f"  şifreli bölge: {o / MB:10.1f} MB  +{ln / MB:.1f} MB")
    elif a.cmd == "decrypt":
        dst, i, order = decrypt(a.file, a.key, a.out)
        print(f"çözüldü → {dst} (mod {i['mode']}, RSA {order})")
    elif a.cmd == "map":
        data_len, runs = scan_map(a.file); enc = sum(e - s for s, e in runs)
        print(f"içerik {data_len / MB:.1f} MB, şifreli görünen {enc / MB:.1f} MB (%{100 * enc / max(1, data_len):.1f})")
        for s, e in runs: print(f"  {s / MB:10.1f} – {e / MB:10.1f} MB")
        if data_len > STRIPE_THRESHOLD:
            prof, hit, pred, n, ln, exact = match_profile(data_len, runs)
            print(f"kodla en uyumlu profil: {prof} ({hit}/{n} şerit, şerit {ln / MB:.1f} MB) → {'KESİN EŞLEŞME' if exact else 'eşleşme yok, ölçüm kullanılacak'}")
        else:
            print("300 MB altı: şifreleyici bu dosyaları baştan sona şifreler; anahtarsız kurtarılacak bölge beklenmez")
    elif a.cmd == "salvage":
        dst, regs, enc, data_len, how = salvage(a.file, a.out)
        print(f"bölge kaynağı: {how}")
        print(f"{dst}: şifreli {len(regs)} bölge sıfırlandı ({enc / MB:.1f} MB), kurtarılan {(data_len - enc) / MB:.1f} MB (%{100 * (data_len - enc) / data_len:.1f})")


if __name__ == "__main__":
    main()
