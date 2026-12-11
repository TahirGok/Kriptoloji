"""olcum.py - Anahtar dağıtım yöntemlerinin performans ölçümü (RSA, DH, ECC, Kyber).

Raporun 4. bölümündeki tabloyu üretir: her yöntem için N ölçümün (varsayılan 10)
ortalaması ve standart sapması.

Ölçülenler (bütün yöntemlerde aynı kural):
  1. Anahtar üretimi (ms):
     El sıkışmada üretilen bütün anahtar çiftlerinin üretilip açık anahtarın ağa
     gönderilecek biçime (PEM / raw) çevrilmesi.
       RSA, Kyber : yalnızca sunucu anahtar çifti üretir.
       DH, ECC    : sunucu ve istemci ayrı ayrı anahtar çifti üretir (ikisi toplanır).
     DH-2048 parametre üretimi bu süreye dahil DEĞİLDİR: sunucu parametreleri açılışta
     bir kez üretip bütün bağlantılarda kullanır. Bu süre ayrıca yazdırılır.
  2. Anahtar değişimi (ms):
     Açık anahtarın alınmasından iki tarafın da aynı 16 baytlık AES anahtarına
     ulaşmasına kadar geçen hesaplama süresi (ağ gecikmesi hariç).
       RSA   : açık anahtarı yükleme + AES anahtarını OAEP ile şifreleme + sunucuda çözme
       DH/ECC: karşı açık anahtarı yükleme + ortak sır hesabı + HKDF (iki taraf)
               Not: DH'de PEM içinde p ve g parametreleri de gelir ve yüklenirken
               kütüphane 2048 bitlik asal sayıyı doğrular (~180 ms, iki tarafta da).
               DH değişim süresinin büyük kısmı budur; ortak sır hesabı ~1-2 ms'dir.
       Kyber : açık anahtarı yükleme + encapsulate + decapsulate + HKDF (iki taraf)
  3. Paket boyutu (bayt):
     El sıkışma sırasında iki yönde ağa giden uygulama verisi: protokol.anahtar_gonder'in
     4 baytlık uzunluk öneki + veri. Sunucu->İstemci ve İstemci->Sunucu ayrı, toplamı da
     verilir. TCP/IP başlıkları dahil değildir; Wireshark'taki paketler bu yüzden
     daha büyük görünür.

Ek sütun - El sıkışma (soket, ms):
  Aynı el sıkışma gerçek bir soket çifti üzerinden, projenin istemci kodu
  (istemci_cekirdek.client_*_handshake) ve sunucudaki el sıkışmanın aynısıyla çalıştırılır.
  Anahtar üretimi + değişim + soket iletimi dahil toplam süredir. Soketten geçen
  bayt sayısı yukarıdaki paket boyutuyla karşılaştırılır.

Her yöntemden önce 1 ısınma turu yapılır ve ölçüme katılmaz.

Çalıştırma:
    python olcum.py            # 10 ölçüm
    python olcum.py -n 20      # 20 ölçüm
Çıktılar (bu dosyanın klasörüne):
    olcum_sonuclari.csv  - ortalama ve standart sapma tablosu (rapor için)
    olcum_ham.csv        - her ölçümün ayrı değerleri
"""
import argparse
import csv
import os
import platform
import socket
import statistics
import threading
import time
import warnings

from cryptography.utils import CryptographyDeprecationWarning

# DH (FFDH) için kütüphanenin verdiği "eskidi" uyarısını gizler
warnings.filterwarnings("ignore", category=CryptographyDeprecationWarning)

import cryptography
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import dh, ec, padding, rsa
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

try:
    from cryptography.hazmat.primitives.asymmetric import mlkem
except ImportError:
    mlkem = None

import istemci_cekirdek as ic
from protokol import anahtar_al, anahtar_gonder

KLASOR = os.path.dirname(os.path.abspath(__file__))
ONEK = 4  # protokol.anahtar_gonder'in her mesajın başına eklediği uzunluk öneki (bayt)

PEM = dict(encoding=serialization.Encoding.PEM,
           format=serialization.PublicFormat.SubjectPublicKeyInfo)
OAEP = padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()),
                    algorithm=hashes.SHA256(), label=None)


def hkdf16(ortak_sir):
    """Ortak sırdan 16 baytlık AES-128 anahtarı türetir (sunucu/istemci ile aynı parametreler)."""
    return HKDF(algorithm=hashes.SHA256(), length=16, salt=None,
                info=b'handshake data').derive(ortak_sir)


def simdi():
    return time.perf_counter()


def ms(baslangic):
    return (time.perf_counter() - baslangic) * 1000


# ---------------------------------------------------------------------------
# 1) Hesaplama ölçümleri: her fonksiyon tek bir el sıkışmayı adım adım ölçer.
#    Dönüş: (üretim_ms, değişim_ms, sunucu->istemci bayt, istemci->sunucu bayt)
# ---------------------------------------------------------------------------
def olc_rsa(_parametre):
    # Anahtar üretimi (sunucu)
    t = simdi()
    s_gizli = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    s_acik_b = s_gizli.public_key().public_bytes(**PEM)
    uretim = ms(t)

    # Anahtar değişimi
    t = simdi()
    s_acik = serialization.load_pem_public_key(s_acik_b)   # istemci
    aes_i = os.urandom(16)
    sifreli = s_acik.encrypt(aes_i, OAEP)
    aes_s = s_gizli.decrypt(sifreli, OAEP)                 # sunucu
    degisim = ms(t)

    assert aes_i == aes_s
    return uretim, degisim, len(s_acik_b) + ONEK, len(sifreli) + ONEK


def olc_dh(parametreler):
    # Anahtar üretimi (sunucu + istemci)
    t = simdi()
    s_gizli = parametreler.generate_private_key()
    s_acik_b = s_gizli.public_key().public_bytes(**PEM)
    uretim = ms(t)

    t = simdi()
    s_acik = serialization.load_pem_public_key(s_acik_b)   # istemci, parametreleri buradan alır
    degisim = ms(t)

    t = simdi()
    i_gizli = s_acik.parameters().generate_private_key()
    i_acik_b = i_gizli.public_key().public_bytes(**PEM)
    uretim += ms(t)

    # Anahtar değişimi (kalan kısım)
    t = simdi()
    aes_i = hkdf16(i_gizli.exchange(s_acik))
    aes_s = hkdf16(s_gizli.exchange(serialization.load_pem_public_key(i_acik_b)))
    degisim += ms(t)

    assert aes_i == aes_s
    return uretim, degisim, len(s_acik_b) + ONEK, len(i_acik_b) + ONEK


def olc_ecc(_parametre):
    # Anahtar üretimi (sunucu + istemci)
    t = simdi()
    s_gizli = ec.generate_private_key(ec.SECP256R1())
    s_acik_b = s_gizli.public_key().public_bytes(**PEM)
    i_gizli = ec.generate_private_key(ec.SECP256R1())
    i_acik_b = i_gizli.public_key().public_bytes(**PEM)
    uretim = ms(t)

    # Anahtar değişimi
    t = simdi()
    aes_i = hkdf16(i_gizli.exchange(ec.ECDH(), serialization.load_pem_public_key(s_acik_b)))
    aes_s = hkdf16(s_gizli.exchange(ec.ECDH(), serialization.load_pem_public_key(i_acik_b)))
    degisim = ms(t)

    assert aes_i == aes_s
    return uretim, degisim, len(s_acik_b) + ONEK, len(i_acik_b) + ONEK


def olc_kyber(_parametre):
    # Anahtar üretimi (sunucu)
    t = simdi()
    s_gizli = mlkem.MLKEM768PrivateKey.generate()
    s_acik_b = s_gizli.public_key().public_bytes_raw()
    uretim = ms(t)

    # Anahtar değişimi
    t = simdi()
    s_acik = mlkem.MLKEM768PublicKey.from_public_bytes(s_acik_b)   # istemci
    sir_i, kapsul = s_acik.encapsulate()
    aes_i = hkdf16(sir_i)
    aes_s = hkdf16(s_gizli.decapsulate(kapsul))                    # sunucu
    degisim = ms(t)

    assert aes_i == aes_s
    return uretim, degisim, len(s_acik_b) + ONEK, len(kapsul) + ONEK


# ---------------------------------------------------------------------------
# 2) Soket üzerinden el sıkışma. Sunucu tarafı server.py'deki fonksiyonların aynısıdır
#    (server.py içe aktarılınca sunucuyu başlattığı için buraya kopyalandı).
#    İstemci tarafı doğrudan istemci_cekirdek.py'deki gerçek fonksiyonlardır.
# ---------------------------------------------------------------------------
def sunucu_rsa(conn, _parametre):
    gizli = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    anahtar_gonder(conn, gizli.public_key().public_bytes(**PEM))
    return gizli.decrypt(anahtar_al(conn), OAEP)


def sunucu_dh(conn, parametreler):
    gizli = parametreler.generate_private_key()
    anahtar_gonder(conn, gizli.public_key().public_bytes(**PEM))
    return hkdf16(gizli.exchange(serialization.load_pem_public_key(anahtar_al(conn))))


def sunucu_ecc(conn, _parametre):
    gizli = ec.generate_private_key(ec.SECP256R1())
    anahtar_gonder(conn, gizli.public_key().public_bytes(**PEM))
    return hkdf16(gizli.exchange(ec.ECDH(), serialization.load_pem_public_key(anahtar_al(conn))))


def sunucu_kyber(conn, _parametre):
    gizli = mlkem.MLKEM768PrivateKey.generate()
    anahtar_gonder(conn, gizli.public_key().public_bytes_raw())
    return hkdf16(gizli.decapsulate(anahtar_al(conn)))


class SayanSoket:
    """Gönderilen baytları sayan ince soket sarmalayıcısı."""
    def __init__(self, sock):
        self.sock = sock
        self.gonderilen = 0

    def sendall(self, veri):
        self.gonderilen += len(veri)
        self.sock.sendall(veri)

    def recv(self, n):
        return self.sock.recv(n)


def soket_el_sikisma(sunucu_fn, istemci_fn, parametre):
    """Bir el sıkışmayı soket çifti üzerinde çalıştırır.
    Dönüş: (toplam_ms, sunucu->istemci bayt, istemci->sunucu bayt)"""
    a, b = socket.socketpair()
    try:
        s_sock, i_sock = SayanSoket(a), SayanSoket(b)
        sonuc = {}

        def sunucu():
            try:
                sonuc["anahtar"] = sunucu_fn(s_sock, parametre)
            except Exception as e:  # hata ana thread'de raporlansın
                sonuc["hata"] = e

        th = threading.Thread(target=sunucu)
        t = simdi()
        th.start()
        aes_i = istemci_fn(i_sock)
        th.join()
        sure = ms(t)
        if "hata" in sonuc:
            raise sonuc["hata"]
        assert aes_i == sonuc["anahtar"], "Sunucu ve istemci farklı AES anahtarına ulaştı"
        return sure, s_sock.gonderilen, i_sock.gonderilen
    finally:
        a.close()
        b.close()


# ---------------------------------------------------------------------------
YONTEMLER = [
    # (ad, hesaplama ölçümü, sunucu el sıkışması, istemci el sıkışması)
    ("RSA-2048", olc_rsa, sunucu_rsa, ic.client_rsa_handshake),
    ("Diffie-Hellman 2048", olc_dh, sunucu_dh, ic.client_dh_handshake),
    ("ECC (ECDH P-256)", olc_ecc, sunucu_ecc, ic.client_ecc_handshake),
]
if mlkem is not None:
    YONTEMLER.append(("Kyber (ML-KEM-768)", olc_kyber, sunucu_kyber, ic.client_kyber_handshake))


def ort_ss(degerler):
    ort = statistics.mean(degerler)
    ss = statistics.stdev(degerler) if len(degerler) > 1 else 0.0
    return ort, ss


def main():
    ap = argparse.ArgumentParser(description="Anahtar dağıtım yöntemlerinin performans ölçümü")
    ap.add_argument("-n", "--tekrar", type=int, default=10, help="ölçüm sayısı (varsayılan 10)")
    args = ap.parse_args()
    n = args.tekrar
    if n < 1:
        ap.error("ölçüm sayısı en az 1 olmalı")

    print(f"Python {platform.python_version()} | cryptography {cryptography.__version__} | "
          f"{platform.system()} {platform.release()} | {platform.processor() or platform.machine()}")
    if mlkem is None:
        print("UYARI: Bu cryptography sürümünde ML-KEM yok, Kyber ölçülmeyecek "
              "(pip install -r requirements.txt).")

    print("\nDH-2048 parametreleri üretiliyor (birkaç saniye ile birkaç dakika sürebilir)...")
    t = simdi()
    dh_parametreleri = dh.generate_parameters(generator=2, key_size=2048)
    dh_param_ms = ms(t)
    print(f"DH parametre üretimi (bir kerelik, tabloya dahil değil): {dh_param_ms:.0f} ms")

    sonuclar, ham = [], []
    for ad, olc, sunucu_fn, istemci_fn in YONTEMLER:
        parametre = dh_parametreleri if olc is olc_dh else None
        print(f"\n{ad}: 1 ısınma + {n} ölçüm...", end="", flush=True)
        olc(parametre)                                          # ısınma
        soket_el_sikisma(sunucu_fn, istemci_fn, parametre)      # ısınma

        uretim, degisim, s2i, i2s, soket = [], [], [], [], []
        uyusmazlik = False
        for i in range(n):
            u, d, a, b = olc(parametre)
            sure, sa, sb = soket_el_sikisma(sunucu_fn, istemci_fn, parametre)
            # Soket ölçümü ayrı bir anahtarla yapılır. DH açık değerinin baştaki sıfır baytları
            # yüzünden PEM birkaç bayt kısalabilir; küçük fark normaldir, büyük fark
            # protokolle uyuşmazlık demektir.
            if abs((sa + sb) - (a + b)) > 16:
                uyusmazlik = True
            uretim.append(u); degisim.append(d); s2i.append(a); i2s.append(b); soket.append(sure)
            ham.append([ad, i + 1, round(u, 4), round(d, 4), a, b, a + b, round(sure, 4)])
            print(".", end="", flush=True)
        print(" tamam")
        if uyusmazlik:
            print(f"  UYARI: {ad} için soketten geçen bayt sayısı hesaplanan paket boyutuyla uyuşmuyor!")

        toplam = [x + y for x, y in zip(s2i, i2s)]
        sonuclar.append({
            "ad": ad,
            "uretim": ort_ss(uretim), "degisim": ort_ss(degisim),
            "s2i": statistics.mean(s2i), "i2s": statistics.mean(i2s),
            "toplam": statistics.mean(toplam), "soket": ort_ss(soket),
        })

    # --- Konsol tablosu ---
    basliklar = ["Yöntem", "Anahtar üretimi (ms)", "Anahtar değişimi (ms)",
                 "S→İ (B)", "İ→S (B)", "Toplam paket (B)", "El sıkışma soket (ms)"]
    satirlar = []
    for r in sonuclar:
        satirlar.append([
            r["ad"],
            f"{r['uretim'][0]:.3f} ± {r['uretim'][1]:.3f}",
            f"{r['degisim'][0]:.3f} ± {r['degisim'][1]:.3f}",
            f"{r['s2i']:.0f}", f"{r['i2s']:.0f}", f"{r['toplam']:.0f}",
            f"{r['soket'][0]:.3f} ± {r['soket'][1]:.3f}",
        ])
    genislik = [max(len(str(x)) for x in sutun) for sutun in zip(basliklar, *satirlar)]
    cizgi = "-+-".join("-" * g for g in genislik)
    print(f"\n{n} ölçümün ortalaması ± standart sapma")
    print(" | ".join(b.ljust(g) for b, g in zip(basliklar, genislik)))
    print(cizgi)
    for s in satirlar:
        print(" | ".join(str(x).ljust(g) for x, g in zip(s, genislik)))
    print("\nNot: DH değişim süresinin çoğu, PEM içindeki 2048 bitlik p parametresinin "
          "yüklenirken doğrulanmasıdır (her iki tarafta); ortak sır hesabı ~1-2 ms'dir.")
    print("S→İ: sunucudan istemciye, İ→S: istemciden sunucuya giden el sıkışma verisi "
          "(4 B uzunluk öneki dahil, TCP/IP başlıkları hariç).")

    # --- CSV dosyaları (utf-8-sig: Excel Türkçe karakterleri doğru açar) ---
    ozet_yol = os.path.join(KLASOR, "olcum_sonuclari.csv")
    with open(ozet_yol, "w", newline="", encoding="utf-8-sig") as f:
        w = csv.writer(f, delimiter=";")
        w.writerow(["Yöntem", "Ölçüm sayısı",
                    "Anahtar üretimi ort (ms)", "Anahtar üretimi ss (ms)",
                    "Anahtar değişimi ort (ms)", "Anahtar değişimi ss (ms)",
                    "Sunucu->İstemci (B)", "İstemci->Sunucu (B)", "Toplam paket (B)",
                    "El sıkışma soket ort (ms)", "El sıkışma soket ss (ms)"])
        for r in sonuclar:
            w.writerow([r["ad"], n,
                        f"{r['uretim'][0]:.4f}", f"{r['uretim'][1]:.4f}",
                        f"{r['degisim'][0]:.4f}", f"{r['degisim'][1]:.4f}",
                        f"{r['s2i']:.0f}", f"{r['i2s']:.0f}", f"{r['toplam']:.0f}",
                        f"{r['soket'][0]:.4f}", f"{r['soket'][1]:.4f}"])
        w.writerow([])
        w.writerow(["DH-2048 parametre üretimi (bir kerelik, ms)", f"{dh_param_ms:.1f}"])
        w.writerow(["Ortam", f"Python {platform.python_version()}, cryptography "
                    f"{cryptography.__version__}, {platform.system()} {platform.release()}"])

    ham_yol = os.path.join(KLASOR, "olcum_ham.csv")
    with open(ham_yol, "w", newline="", encoding="utf-8-sig") as f:
        w = csv.writer(f, delimiter=";")
        w.writerow(["Yöntem", "Ölçüm", "Anahtar üretimi (ms)", "Anahtar değişimi (ms)",
                    "Sunucu->İstemci (B)", "İstemci->Sunucu (B)", "Toplam paket (B)",
                    "El sıkışma soket (ms)"])
        w.writerows(ham)

    print(f"\nKaydedildi: {ozet_yol}\nKaydedildi: {ham_yol}")


if __name__ == "__main__":
    main()
