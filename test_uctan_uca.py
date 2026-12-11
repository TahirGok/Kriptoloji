# test_uctan_uca.py
"""Uçtan uca testler: gerçek sunucu (server.py) ayrı bir süreçte başlatılır, iki istemci
istemci_cekirdek.IstemciBaglantisi ile bağlanır ve sunucu üzerinden haberleşir.

Denenenler:
- Her anahtar yöntemi (RSA, ECC, DH, Kyber) x her AES uygulaması (kütüphaneli, manuel) ile iki yönlü metin
- Bir istemci manuel, diğeri kütüphaneli AES kullanırken haberleşme (çapraz uyumluluk)
- Güvensiz mod ve güvenli/güvensiz karışık istemciler
- PDF aktarımı: alınan dosya gönderilenle bayt bayt aynı mı, gönderen onay alıyor mu
- Geçersiz PDF'in gönderilmeden reddedilmesi

Sunucu 65432 portunu kullanır; port meşgulse (örneğin sunucu zaten açıksa) testler atlanır.
Gelen dosyalar geçici bir klasöre yazılır.

Bilinen yarış durumu: istemcinin baglan() çağrısı, istemci kendi tarafındaki el sıkışmayı
bitirince döner. Sunucu ise istemciyi alıcı listesine kendi tarafındaki hesap bitince ekler
(DH'de ~1 saniye). Bu aralıkta gönderilen mesaj yeni istemciye ulaşmaz. Sunucu el sıkışma
sonunda bir onay gönderene kadar testler, gerçek mesajdan önce alıcının hazır olmasını bekler
(alici_hazir_bekle).

Çalıştırma:  python -m unittest test_uctan_uca -v
"""
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest

from istemci_cekirdek import ANAHTAR_YONTEMLERI, AES_MODULLERI, BaglantiHatasi, IstemciBaglantisi

SUNUCU_IP = "127.0.0.1"
SUNUCU_PORT = 65432
PROJE_KLASORU = os.path.dirname(os.path.abspath(__file__))
BEKLEME_SURESI = 30  # saniye; DH parametre üretimi ilk bağlantıda uzun sürebilir

# Testte kullanılacak yöntemler: el sıkışması yazılmış olanlar (Kyber eklenince kendiliğinden dahil olur)
YONTEMLER = {tus: ad for tus, (ad, el_sikisma) in ANAHTAR_YONTEMLERI.items() if el_sikisma}


def port_acik_mi(port):
    with socket.socket() as s:
        s.settimeout(0.5)
        return s.connect_ex((SUNUCU_IP, port)) == 0


def ornek_pdf(boyut):
    """Belirtilen boyutta, %PDF- imzasıyla başlayan rastgele içerikli bir PDF verisi üretir."""
    baslik = b"%PDF-1.4\n% test\n"
    return baslik + os.urandom(boyut - len(baslik))


class TestIstemcisi:
    """IstemciBaglantisi'ni saran, gelen olayları biriktiren ve belli bir olayı bekleyebilen yardımcı."""

    def __init__(self, gelen_klasor):
        self.olaylar = []
        self._kosul = threading.Condition()
        self.baglanti = IstemciBaglantisi(self._olay, gelen_klasor=gelen_klasor)

    def _olay(self, tur, metin):
        with self._kosul:
            self.olaylar.append((tur, metin))
            self._kosul.notify_all()

    def bekle(self, icerik, tur=None, sure=BEKLEME_SURESI):
        """İçinde `icerik` geçen (ve türü `tur` olan) bir olay gelene kadar bekler, olayı döner."""
        def bul():
            return next(((t, m) for t, m in self.olaylar if icerik in m and (tur is None or t == tur)), None)
        with self._kosul:
            self._kosul.wait_for(bul, timeout=sure)
            return bul()


class UctanUcaTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if port_acik_mi(SUNUCU_PORT):
            raise unittest.SkipTest(f"{SUNUCU_PORT} portu meşgul (sunucu zaten açık olabilir), testler atlandı.")
        cls.sunucu = subprocess.Popen(
            [sys.executable, "-u", "server.py"], cwd=PROJE_KLASORU,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        bitis = time.time() + 10
        while not port_acik_mi(SUNUCU_PORT):
            if time.time() > bitis or cls.sunucu.poll() is not None:
                cls.sunucu.kill()
                raise RuntimeError("Sunucu başlatılamadı.")
            time.sleep(0.1)

    @classmethod
    def tearDownClass(cls):
        cls.sunucu.terminate()
        cls.sunucu.wait(timeout=10)

    def setUp(self):
        self.gecici = tempfile.TemporaryDirectory()
        self.istemciler = []

    def tearDown(self):
        for istemci in self.istemciler:
            istemci.baglanti.kapat()
        time.sleep(0.2)  # sunucunun ayrılan istemcileri listeden çıkarması için
        self.gecici.cleanup()

    def istemci(self, guvenli=True, yontem="1", aes_modulu="sifreleme"):
        """Yeni bir istemci bağlar. Her istemcinin gelen dosyaları kendi alt klasörüne yazılır."""
        klasor = os.path.join(self.gecici.name, f"istemci{len(self.istemciler)}")
        ist = TestIstemcisi(klasor)
        ist.baglanti.baglan(SUNUCU_IP, SUNUCU_PORT, guvenli=guvenli, yontem=yontem, aes_modulu=aes_modulu)
        self.istemciler.append(ist)
        return ist

    def alici_hazir_bekle(self, gonderen, alici, sure=15):
        """Sunucu alıcıyı listesine ekleyene kadar küçük deneme mesajları gönderir (bkz. dosya başı)."""
        bitis = time.time() + sure
        deneme = 0
        while time.time() < bitis:
            deneme += 1
            gonderen.baglanti.metin_gonder(f"__hazir_{deneme}__")
            if alici.bekle(f"__hazir_{deneme}__", "gelen", sure=0.5):
                return
        self.fail("Alıcı, sunucuya kaydolmadı (deneme mesajları ulaşmadı).")

    def iki_yonlu_metin(self, a, b, etiket):
        self.alici_hazir_bekle(a, b)
        a.baglanti.metin_gonder(f"A->B {etiket} çğıöşü")
        self.assertIsNotNone(b.bekle(f"A->B {etiket} çğıöşü", "gelen"), f"B, A'nın mesajını almadı ({etiket})")
        b.baglanti.metin_gonder(f"B->A {etiket}")
        self.assertIsNotNone(a.bekle(f"B->A {etiket}", "gelen"), f"A, B'nin mesajını almadı ({etiket})")

    # ---------------- Metin ----------------
    def test_her_yontem_ve_aes_ile_metin(self):
        for tus, ad in YONTEMLER.items():
            for aes_modulu, aes_adi in AES_MODULLERI.items():
                with self.subTest(yontem=ad, aes=aes_adi):
                    a = self.istemci(yontem=tus, aes_modulu=aes_modulu)
                    b = self.istemci(yontem=tus, aes_modulu=aes_modulu)
                    self.iki_yonlu_metin(a, b, f"{ad}/{aes_adi}")
                    for ist in (a, b):
                        ist.baglanti.kapat()
                        self.istemciler.remove(ist)
                    time.sleep(0.2)

    def test_manuel_ve_kutuphaneli_aes_birbirini_anlar(self):
        a = self.istemci(yontem="2", aes_modulu="sifreleme_manuel")
        b = self.istemci(yontem="1", aes_modulu="sifreleme")
        self.iki_yonlu_metin(a, b, "çapraz")

    def test_guvensiz_mod(self):
        a = self.istemci(guvenli=False)
        b = self.istemci(guvenli=False)
        self.iki_yonlu_metin(a, b, "güvensiz")

    def test_guvenli_ve_guvensiz_karisik(self):
        # Sunucu mesajı her alıcı için ayrı paketler: güvenli olana şifreli, güvensiz olana düz gider
        a = self.istemci(guvenli=True, yontem="1")
        b = self.istemci(guvenli=False)
        self.iki_yonlu_metin(a, b, "karışık")

    def test_bilinmeyen_yontem_reddedilir(self):
        with self.assertRaises(BaglantiHatasi):
            self.istemci(yontem="9")

    # ---------------- PDF ----------------
    def pdf_aktar(self, gonderen, alici, boyut):
        veri = ornek_pdf(boyut)
        yol = os.path.join(self.gecici.name, f"deneme_{boyut}.pdf")
        with open(yol, "wb") as dosya:
            dosya.write(veri)

        self.alici_hazir_bekle(gonderen, alici)
        ilerlemeler = []
        gonderen.baglanti.dosya_gonder(yol, lambda g, t: ilerlemeler.append((g, t)))
        self.assertEqual(ilerlemeler[-1], (boyut, boyut), "ilerleme %100'e ulaşmadı")

        olay = alici.bekle(f"deneme_{boyut}.pdf alındı", "gelen")
        self.assertIsNotNone(olay, "alıcı dosyayı almadı")
        self.assertIn("SHA-256 doğrulandı", olay[1])
        alinan_yol = olay[1].split("-> ", 1)[1]
        with open(alinan_yol, "rb") as dosya:
            self.assertEqual(dosya.read(), veri, "alınan dosya gönderilenden farklı")
        self.assertIsNotNone(gonderen.bekle(f"'deneme_{boyut}.pdf' alındı, doğrulandı"),
                             "gönderen sunucudan onay almadı")

    def test_pdf_kutuphaneli_aes(self):
        # Parça boyutunun (16 KB) katı olmayan bir boyut: son parça eksik dolu kalır
        a = self.istemci(yontem="1", aes_modulu="sifreleme")
        b = self.istemci(yontem="2", aes_modulu="sifreleme")
        self.pdf_aktar(a, b, 200_003)

    def test_pdf_manuel_aesten_kutuphaneliye(self):
        a = self.istemci(yontem="2", aes_modulu="sifreleme_manuel")
        b = self.istemci(yontem="1", aes_modulu="sifreleme")
        self.pdf_aktar(a, b, 40_000)

    def test_pdf_guvensiz_mod(self):
        a = self.istemci(guvenli=False)
        b = self.istemci(guvenli=False)
        self.pdf_aktar(a, b, 50_000)

    def test_gecersiz_pdf_gonderilmez(self):
        a = self.istemci()
        sahte = os.path.join(self.gecici.name, "sahte.pdf")
        with open(sahte, "wb") as dosya:
            dosya.write(b"bu bir PDF degil")
        with self.assertRaises(ValueError):
            a.baglanti.dosya_gonder(sahte)


if __name__ == "__main__":
    unittest.main(verbosity=2)
