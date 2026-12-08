# test_aes_manual.py
"""aes_manual.py için otomatik testler.

Her parça (anahtar genişletme, tek blok şifreleme/çözme, PKCS#7 dolgu, CBC modu)
resmi test vektörleriyle ayrı ayrı doğrulanır, ardından rastgele girdilerle
kütüphaneli AES'e karşı çapraz kontrol yapılır.

Kaynaklar:
- FIPS-197 (AES standardı) Ek A.1, Ek B ve Ek C.1
- NIST SP 800-38A (blok şifre çalışma modları) Ek F.2.1 / F.2.2 (CBC-AES128)

Çalıştırma:  python -m unittest test_aes_manual -v
"""
import os
import unittest

from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

import aes_manual

# FIPS-197 ve SP 800-38A'nın ortak kullandığı örnek anahtar
NIST_ANAHTAR = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")

# SP 800-38A F.2.1: CBC-AES128 için IV, 4 açık blok ve beklenen 4 şifreli blok
CBC_IV = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
CBC_ACIK = bytes.fromhex(
    "6bc1bee22e409f96e93d7e117393172a"
    "ae2d8a571e03ac9c9eb76fac45af8e51"
    "30c81c46a35ce411e5fbc1191a0a52ef"
    "f69f2445df4f9b17ad2b417be66c3710"
)
CBC_SIFRELI = bytes.fromhex(
    "7649abac8119b246cee98e9b12e9197d"
    "5086cb9b507219ee95db113a917678b2"
    "73bed6b8e3c1743b7116e69e22229516"
    "3ff1caa1681fac09120eca307586e1a7"
)


def round_anahtari_baytlari(round_key):
    """aes_manual'ın 4x4 [satır][sütun] matrisini standarttaki sütun sırasına göre 16 bayta çevirir."""
    return bytes(round_key[satir][sutun] for sutun in range(4) for satir in range(4))


class AnahtarGenisletmeTesti(unittest.TestCase):
    def test_round_sayisi(self):
        # AES-128: ilk AddRoundKey + 10 round = 11 round anahtarı
        self.assertEqual(len(aes_manual.key_expansion(NIST_ANAHTAR)), 11)

    def test_ilk_round_anahtari_ana_anahtardir(self):
        round_keys = aes_manual.key_expansion(NIST_ANAHTAR)
        self.assertEqual(round_anahtari_baytlari(round_keys[0]), NIST_ANAHTAR)

    def test_fips197_ek_a1_son_round_anahtari(self):
        # FIPS-197 Ek A.1: w[40..43] = d014f9a8 c9ee2589 e13f0cc8 b6630ca6
        round_keys = aes_manual.key_expansion(NIST_ANAHTAR)
        self.assertEqual(round_anahtari_baytlari(round_keys[10]).hex(),
                         "d014f9a8c9ee2589e13f0cc8b6630ca6")


class TekBlokTesti(unittest.TestCase):
    VEKTORLER = [
        # (kaynak, anahtar, açık blok, beklenen şifreli blok)
        ("FIPS-197 Ek B", NIST_ANAHTAR.hex(),
         "3243f6a8885a308d313198a2e0370734", "3925841d02dc09fbdc118597196a0b32"),
        ("FIPS-197 Ek C.1", "000102030405060708090a0b0c0d0e0f",
         "00112233445566778899aabbccddeeff", "69c4e0d86a7b0430d8cdb78070b4c55a"),
    ]

    def test_sifreleme(self):
        for kaynak, anahtar, acik, beklenen in self.VEKTORLER:
            with self.subTest(kaynak=kaynak):
                round_keys = aes_manual.key_expansion(bytes.fromhex(anahtar))
                self.assertEqual(aes_manual.encrypt_block(bytes.fromhex(acik), round_keys).hex(), beklenen)

    def test_cozme(self):
        for kaynak, anahtar, acik, sifreli in self.VEKTORLER:
            with self.subTest(kaynak=kaynak):
                round_keys = aes_manual.key_expansion(bytes.fromhex(anahtar))
                self.assertEqual(aes_manual.decrypt_block(bytes.fromhex(sifreli), round_keys).hex(), acik)


class Pkcs7Testi(unittest.TestCase):
    def test_dolgu_uzunluklari(self):
        # 0..32 bayt arası her uzunlukta sonuç 16'nın katı olmalı ve en az 1 bayt dolgu eklenmeli
        for uzunluk in range(33):
            with self.subTest(uzunluk=uzunluk):
                dolgulu = aes_manual.pkcs7_pad(bytes(uzunluk))
                self.assertEqual(len(dolgulu) % 16, 0)
                self.assertEqual(len(dolgulu), (uzunluk // 16 + 1) * 16)
                self.assertEqual(aes_manual.pkcs7_unpad(dolgulu), bytes(uzunluk))

    def test_tam_blok_icin_ek_blok(self):
        self.assertEqual(aes_manual.pkcs7_pad(b"A" * 16), b"A" * 16 + bytes([16]) * 16)

    def test_kutuphane_dolgusuyla_ayni(self):
        for uzunluk in (0, 1, 15, 16, 17, 31, 32):
            with self.subTest(uzunluk=uzunluk):
                veri = os.urandom(uzunluk)
                dolgulayici = padding.PKCS7(128).padder()
                beklenen = dolgulayici.update(veri) + dolgulayici.finalize()
                self.assertEqual(aes_manual.pkcs7_pad(veri), beklenen)

    def test_gecersiz_dolgular_reddedilir(self):
        gecersizler = {
            "boş veri": b"",
            "16'nın katı değil": b"A" * 15,
            "dolgu baytı 0": b"A" * 15 + b"\x00",
            "dolgu baytı 16'dan büyük": b"A" * 15 + b"\x11",
            "dolgu baytları tutarsız": b"A" * 13 + b"\x01\x02\x03",
        }
        for aciklama, veri in gecersizler.items():
            with self.subTest(aciklama):
                with self.assertRaises(ValueError):
                    aes_manual.pkcs7_unpad(veri)


class CbcTesti(unittest.TestCase):
    def setUp(self):
        self.round_keys = aes_manual.key_expansion(NIST_ANAHTAR)

    def test_sp800_38a_sifreleme(self):
        # encrypt_cbc PKCS#7 dolgu ekler; 64 baytlık girdide sona 1 dolgu bloğu gelir.
        # İlk 4 blok standarttaki değerlerle birebir aynı olmalı.
        sifreli = aes_manual.encrypt_cbc(CBC_ACIK, self.round_keys, CBC_IV)
        self.assertEqual(len(sifreli), 80)
        self.assertEqual(sifreli[:64], CBC_SIFRELI)

    def test_sp800_38a_cozme(self):
        # Dolgu bloğu eklenmiş tam şifreli metin çözüldüğünde standarttaki açık metin çıkmalı
        sifreli = aes_manual.encrypt_cbc(CBC_ACIK, self.round_keys, CBC_IV)
        self.assertEqual(aes_manual.decrypt_cbc(sifreli, self.round_keys, CBC_IV), CBC_ACIK)

    def test_yanlis_iv_boyu(self):
        with self.assertRaises(ValueError):
            aes_manual.encrypt_cbc(b"veri", self.round_keys, bytes(8))
        with self.assertRaises(ValueError):
            aes_manual.decrypt_cbc(bytes(32), self.round_keys, bytes(8))

    def test_bozuk_sifreli_veri_boyu(self):
        for boy in (0, 15, 17):
            with self.subTest(boy=boy):
                with self.assertRaises(ValueError):
                    aes_manual.decrypt_cbc(bytes(boy), self.round_keys, CBC_IV)


class KutuphaneyleCaprazTest(unittest.TestCase):
    """Rastgele anahtar, IV ve farklı uzunluklarda veriyle kütüphaneli AES'e karşı kontrol."""

    def test_rastgele_girdiler(self):
        for uzunluk in (0, 1, 15, 16, 17, 100, 1000):
            with self.subTest(uzunluk=uzunluk):
                anahtar, iv, veri = os.urandom(16), os.urandom(16), os.urandom(uzunluk)
                round_keys = aes_manual.key_expansion(anahtar)

                dolgulayici = padding.PKCS7(128).padder()
                dolgulu = dolgulayici.update(veri) + dolgulayici.finalize()
                sifreleyici = Cipher(algorithms.AES(anahtar), modes.CBC(iv)).encryptor()
                kutuphane = sifreleyici.update(dolgulu) + sifreleyici.finalize()

                manuel = aes_manual.encrypt_cbc(veri, round_keys, iv)
                self.assertEqual(manuel, kutuphane)
                self.assertEqual(aes_manual.decrypt_cbc(kutuphane, round_keys, iv), veri)


if __name__ == "__main__":
    unittest.main(verbosity=2)
