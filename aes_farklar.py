# aes_farklar.py
"""Manuel AES'in doğruluğunu resmi test vektörüyle kanıtlar ve rapordaki
"farkların nedenleri" (çalışma modu, IV, padding) kısmı için örnek çıktılar üretir.

Çalıştırma:  python aes_farklar.py
"""
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
import aes_manual


def kutuphane_ecb(anahtar, veri):
    sifreleyici = Cipher(algorithms.AES(anahtar), modes.ECB()).encryptor()
    return sifreleyici.update(veri) + sifreleyici.finalize()


def bloklara_bol(veri):
    """Hex çıktıyı 16 baytlık bloklara ayırır, tekrar eden blokları görmek kolaylaşır."""
    return " | ".join(veri[i:i + 16].hex() for i in range(0, len(veri), 16))


def baslik(metin):
    print()
    print("=" * 70)
    print(metin)
    print("=" * 70)


def fips197_testi():
    """FIPS-197 Ek C.1: AES-128 için standarttaki resmi örnek."""
    baslik("1) FIPS-197 Ek C.1 resmi test vektörü (AES-128)")
    anahtar = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    acik = bytes.fromhex("00112233445566778899aabbccddeeff")
    beklenen = bytes.fromhex("69c4e0d86a7b0430d8cdb78070b4c55a")

    manuel = aes_manual.encrypt_block(acik, aes_manual.key_expansion(anahtar))
    kutuphane = kutuphane_ecb(anahtar, acik)

    print(f"Beklenen (standart): {beklenen.hex()}")
    print(f"Manuel AES         : {manuel.hex()}  -> {'DOĞRU' if manuel == beklenen else 'YANLIŞ'}")
    print(f"Kütüphane AES      : {kutuphane.hex()}  -> {'DOĞRU' if kutuphane == beklenen else 'YANLIŞ'}")


def mod_farki(round_keys):
    """Aynı iki blok ECB'de aynı şifreli bloğu verir, CBC'de vermez."""
    baslik("2) Çalışma modu farkı: ECB ve CBC")
    acik = b"AYNI_BLOK_16BAYT" * 2  # iki özdeş 16 baytlık blok
    iv = bytes(16)
    ecb = b"".join(aes_manual.encrypt_block(acik[i:i + 16], round_keys) for i in (0, 16))
    cbc = aes_manual.encrypt_cbc(acik, round_keys, iv)[:32]  # padding bloğunu göstermiyoruz

    print(f"Açık metin: {acik.decode()} (iki özdeş blok)")
    print(f"ECB: {bloklara_bol(ecb)}")
    print(f"CBC: {bloklara_bol(cbc)}")
    print("ECB'de iki blok aynı: desen sızar. CBC'de her blok bir öncekiyle")
    print("XOR'landığı için aynı açık bloklar farklı şifreli bloklara dönüşür.")


def iv_farki(round_keys):
    """Aynı metin ve anahtar, farklı IV ile farklı şifreli metin verir."""
    baslik("3) IV farkı: aynı metin ve anahtar, farklı IV")
    acik = b"Merhaba Kriptoloji"
    iv1 = bytes(16)
    iv2 = bytes.fromhex("000102030405060708090a0b0c0d0e0f")

    print(f"IV1 = {iv1.hex()} -> {aes_manual.encrypt_cbc(acik, round_keys, iv1).hex()}")
    print(f"IV2 = {iv2.hex()} -> {aes_manual.encrypt_cbc(acik, round_keys, iv2).hex()}")
    print("Manuel ve kütüphane çıktısının eşit olması için IV'nin de aynı olması gerekir.")


def padding_farki(round_keys):
    """PKCS#7 dolgusu şifreli metnin boyunu değiştirir."""
    baslik("4) Padding farkı: PKCS#7")
    for acik in (b"16_BAYTLIK_METIN", b"20 baytlik bir metin"):
        dolgulu = aes_manual.pkcs7_pad(acik)
        sifreli = aes_manual.encrypt_cbc(acik, round_keys, bytes(16))
        print(f"{len(acik):2d} baytlık metin -> dolgulu {len(dolgulu)} bayt, "
              f"eklenen dolgu: {dolgulu[len(acik):].hex()} -> şifreli {len(sifreli)} bayt")
    print("Tam 16 baytlık metne bile 16 baytlık bir dolgu bloğu eklenir.")
    print("Biri dolgulu, diğeri dolgusuz şifrelerse çıktılar eşit olmaz.")

    try:
        kutuphane_ecb(b"0123456789abcdef", b"20 baytlik bir metin")
    except ValueError as hata:
        print(f"Kütüphane, dolgusuz ve 16'nın katı olmayan veride hata verir: {hata}")


def main():
    fips197_testi()
    anahtar = b"0123456789abcdef"
    round_keys = aes_manual.key_expansion(anahtar)
    mod_farki(round_keys)
    iv_farki(round_keys)
    padding_farki(round_keys)


if __name__ == "__main__":
    main()
