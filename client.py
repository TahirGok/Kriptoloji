"""Terminal istemcisi. Ağ kodunun tamamı istemci_cekirdek.py'dedir (arayüz de onu kullanır).

Kullanım:   python client.py [sunucu_ip]
Komutlar:   /dosya <PDF yolu>   seçilen PDF'i gönderir
            cikis               programdan çıkar
"""
import sys

from istemci_cekirdek import (
    IstemciBaglantisi, BaglantiHatasi, ANAHTAR_YONTEMLERI, AES_MODULLERI, VARSAYILAN_PORT,
)

ETIKETLER = {"sistem": "[Sistem]", "gelen": "", "hata": "[HATA]"}


def olay(tur, metin):
    on_ek = ETIKETLER.get(tur, "")
    print(f"{on_ek} {metin}".strip())


def secim_sor(baslik, secenekler, varsayilan):
    """secenekler: {tus: ad}. Boş bırakılırsa varsayılan seçilir."""
    print(baslik)
    for tus, ad in secenekler.items():
        print(f"  {tus} - {ad}" + ("  (varsayılan)" if tus == varsayilan else ""))
    while True:
        secim = input("Seçiminiz: ").strip() or varsayilan
        if secim in secenekler:
            return secim
        print("Geçersiz seçim, tekrar deneyin.")


def main():
    ip = sys.argv[1] if len(sys.argv) > 1 else input("Sunucu IP adresi [127.0.0.1]: ").strip() or "127.0.0.1"

    mod = secim_sor("Çalışma modu:", {"1": "Güvenli mod (AES ile şifreli)", "2": "Güvensiz mod (şifresiz)"}, "1")
    guvenli = mod == "1"
    yontem, aes_modulu = "1", "sifreleme"
    if guvenli:
        yontem = secim_sor("Anahtar dağıtım yöntemini seçin:",
                           {tus: ad for tus, (ad, fonk) in ANAHTAR_YONTEMLERI.items() if fonk}, "1")
        aes_tus = secim_sor("AES uygulaması:", {"1": "Kütüphaneli AES", "2": "Manuel AES (yavaş)"}, "1")
        aes_modulu = list(AES_MODULLERI)[int(aes_tus) - 1]

    bag = IstemciBaglantisi(olay)
    try:
        bag.baglan(ip, VARSAYILAN_PORT, guvenli, yontem, aes_modulu)
    except BaglantiHatasi as e:
        print(f"[HATA] {e}")
        return

    print("Mesaj yazıp Enter'a basın. PDF göndermek için: /dosya <yol>   Çıkmak için: cikis")
    try:
        while bag.bagli:
            mesaj = input()
            if mesaj.strip().lower() in ("cikis", "çıkış"):
                break
            if not mesaj.strip():
                continue
            try:
                if mesaj.startswith("/dosya"):
                    yol = mesaj[len("/dosya"):].strip().strip('"').strip("'")
                    if not yol:
                        print("[HATA] Kullanım: /dosya <PDF yolu>")
                        continue
                    son = [-1]

                    def ilerleme(gonderilen, toplam):
                        yuzde = gonderilen * 100 // toplam
                        if yuzde // 25 > son[0] // 25:
                            son[0] = yuzde
                            print(f"[Sistem] Gönderiliyor... %{yuzde}")
                    bag.dosya_gonder(yol, ilerleme)
                    print("[Sistem] Dosya gönderildi, sunucunun onayı bekleniyor.")
                else:
                    bag.metin_gonder(mesaj)
            except ValueError as e:         # geçersiz dosya
                print(f"[HATA] {e}")
            except BaglantiHatasi as e:
                print(f"[HATA] {e}")
                break
    except (KeyboardInterrupt, EOFError):
        pass
    finally:
        bag.kapat()


if __name__ == "__main__":
    main()
