# sifreleme_manuel.py
"""sifreleme.py ile aynı arayüzü sunan, kütüphanesiz (manuel) AES-128-CBC sürümü.

Paket biçimi sifreleme.py ile birebir aynıdır:   IV (16 bayt) + şifreli veri
Bu sayede bir taraf manuel AES ile şifreler, diğer taraf kütüphaneli AES ile
çözebilir (ve tersi). Kullanmak için import satırını değiştirmek yeterli:

    from sifreleme_manuel import aes_sifrele, aes_coz

Not: Saf Python olduğu için kütüphaneden çok yavaştır. Metin mesajları için
sorun olmaz, büyük PDF dosyalarında belirgin gecikme yaratır.

Çalıştırma (çapraz uyumluluk testi):  python sifreleme_manuel.py
"""
import os

import aes_manual

IV_BOYUTU = 16


def aes_sifrele(anahtar, veri):
    """veri (bytes) -> IV + şifreli veri (bytes). anahtar 16 bayt olmalı."""
    if len(anahtar) != 16:
        raise ValueError("AES-128 anahtarı 16 bayt olmalıdır.")
    iv = os.urandom(IV_BOYUTU)
    round_keys = aes_manual.key_expansion(anahtar)
    return iv + aes_manual.encrypt_cbc(veri, round_keys, iv)


def aes_coz(anahtar, paket):
    """IV + şifreli veri -> düz veri. Paket bozuksa ya da anahtar yanlışsa ValueError verir."""
    if len(anahtar) != 16:
        raise ValueError("AES-128 anahtarı 16 bayt olmalıdır.")
    if len(paket) < IV_BOYUTU + 16 or (len(paket) - IV_BOYUTU) % 16 != 0:
        raise ValueError("Şifreli paket geçersiz uzunlukta.")
    iv, sifreli = paket[:IV_BOYUTU], paket[IV_BOYUTU:]
    round_keys = aes_manual.key_expansion(anahtar)
    return aes_manual.decrypt_cbc(sifreli, round_keys, iv)


if __name__ == "__main__":
    import sifreleme  # kütüphaneli sürüm, yalnızca test için

    anahtar = os.urandom(16)
    ornekler = [b"", b"Merhaba", b"16_BAYTLIK_METIN", "Türkçe karakterler: çğıöşü".encode("utf-8"),
                os.urandom(1000)]

    hepsi_tamam = True
    for veri in ornekler:
        manuel_to_kutuphane = sifreleme.aes_coz(anahtar, aes_sifrele(anahtar, veri)) == veri
        kutuphane_to_manuel = aes_coz(anahtar, sifreleme.aes_sifrele(anahtar, veri)) == veri
        hepsi_tamam &= manuel_to_kutuphane and kutuphane_to_manuel
        print(f"{len(veri):5d} bayt | manuel şifrele -> kütüphane çöz: {manuel_to_kutuphane} | "
              f"kütüphane şifrele -> manuel çöz: {kutuphane_to_manuel}")

    try:
        aes_coz(os.urandom(16), aes_sifrele(anahtar, b"gizli mesaj"))
        print("Yanlış anahtar: hata verilmedi (dolgu tesadüfen geçerli çıktı)")
    except ValueError:
        print("Yanlış anahtar: ValueError verildi (beklenen)")

    print("SONUÇ:", "Tüm testler başarılı" if hepsi_tamam else "HATA VAR")
