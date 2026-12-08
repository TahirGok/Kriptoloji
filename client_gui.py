# client_gui.py
"""İstemci için Tkinter arayüzü.

Bu sürümde bağlantı ayarları, renkli ve zaman damgalı mesaj alanı, metin
gönderme, PDF seçme (doğrulamalı), sohbeti temizleme ve kaydetme var.
Ağ bağlantısı (soket, el sıkışma, AES) sonraki adımda baglan() ve gonder()
fonksiyonlarına eklenecek.

Çalıştırma:  python client_gui.py
"""
import importlib
import ipaddress
import os
import tkinter as tk
from tkinter import filedialog, messagebox, ttk
from tkinter.scrolledtext import ScrolledText
from datetime import datetime

from protokol import MAX_VERI

VARSAYILAN_IP = "127.0.0.1"
VARSAYILAN_PORT = 65432
PDF_IMZASI = b"%PDF-"  # Her geçerli PDF dosyası bu 5 baytla başlar

# Mesaj türü -> mesaj alanındaki görünüm
MESAJ_STILLERI = {
    "sistem": {"foreground": "gray40"},
    "ben": {"foreground": "#1f5fbf"},
    "gelen": {"foreground": "#1d7a35"},
    "hata": {"foreground": "#c0392b"},
}

# Arayüzde görünen ad -> sunucuya gönderilecek seçim baytı (client.py ile aynı tuşlar)
ANAHTAR_YONTEMLERI = {
    "RSA-2048": "1",
    "ECC (ECDH)": "2",
    "DH-2048": "3",
    "Kyber (ML-KEM-768)": "4",
}

# Arayüzde görünen ad -> AES fonksiyonlarını sağlayan modül adı.
# İki modül de aynı paket biçimini (IV + şifreli veri) kullandığı için birbiriyle uyumludur.
AES_UYGULAMALARI = {
    "Kütüphaneli AES": "sifreleme",
    "Manuel AES": "sifreleme_manuel",
}


class IstemciArayuzu(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Güvenli Haberleşme - İstemci")
        self.geometry("760x560")
        self.minsize(640, 440)

        self.ip = tk.StringVar(value=VARSAYILAN_IP)
        self.port = tk.StringVar(value=str(VARSAYILAN_PORT))
        self.mod = tk.StringVar(value="guvenli")
        self.yontem = tk.StringVar(value="RSA-2048")
        self.aes_turu = tk.StringVar(value="Kütüphaneli AES")
        self.mesaj = tk.StringVar()
        self.durum = tk.StringVar(value="Bağlı değil")

        self._baglanti_paneli()
        self._mesaj_alani()
        self._gonderme_paneli()
        ttk.Label(self, textvariable=self.durum, anchor="w", relief="sunken").pack(fill="x", side="bottom")

    # ---------------- Arayüz parçaları ----------------
    def _baglanti_paneli(self):
        panel = ttk.LabelFrame(self, text="Bağlantı", padding=8)
        panel.pack(fill="x", padx=8, pady=(8, 4))

        ttk.Label(panel, text="Sunucu IP:").grid(row=0, column=0, sticky="w")
        ttk.Entry(panel, textvariable=self.ip, width=16).grid(row=0, column=1, padx=4)
        ttk.Label(panel, text="Port:").grid(row=0, column=2, sticky="w")
        ttk.Entry(panel, textvariable=self.port, width=7).grid(row=0, column=3, padx=4)

        ttk.Radiobutton(panel, text="Güvenli mod", variable=self.mod, value="guvenli",
                        command=self._mod_degisti).grid(row=1, column=0, sticky="w", pady=(6, 0))
        ttk.Radiobutton(panel, text="Güvensiz mod", variable=self.mod, value="guvensiz",
                        command=self._mod_degisti).grid(row=1, column=1, sticky="w", pady=(6, 0))

        ttk.Label(panel, text="Anahtar yöntemi:").grid(row=2, column=0, sticky="w", pady=(6, 0))
        self.yontem_kutusu = ttk.Combobox(panel, textvariable=self.yontem, state="readonly",
                                          values=list(ANAHTAR_YONTEMLERI), width=20)
        self.yontem_kutusu.grid(row=2, column=1, columnspan=2, sticky="w", padx=4, pady=(6, 0))

        ttk.Label(panel, text="AES uygulaması:").grid(row=3, column=0, sticky="w", pady=(6, 0))
        self.aes_dugmeleri = []
        for sutun, ad in enumerate(AES_UYGULAMALARI, start=1):
            dugme = ttk.Radiobutton(panel, text=ad, variable=self.aes_turu, value=ad)
            dugme.grid(row=3, column=sutun, sticky="w", pady=(6, 0))
            self.aes_dugmeleri.append(dugme)

        self.baglan_butonu = ttk.Button(panel, text="Bağlan", command=self.baglan)
        self.baglan_butonu.grid(row=0, column=4, rowspan=4, padx=(16, 0), sticky="ns")

    def _mesaj_alani(self):
        self.mesajlar = ScrolledText(self, state="disabled", wrap="word", height=15)
        self.mesajlar.pack(fill="both", expand=True, padx=8, pady=4)
        for tur, stil in MESAJ_STILLERI.items():
            self.mesajlar.tag_configure(tur, **stil)
        self.mesajlar.tag_configure("zaman", foreground="gray55")

    def _gonderme_paneli(self):
        panel = ttk.Frame(self, padding=(8, 0, 8, 8))
        panel.pack(fill="x")
        giris = ttk.Entry(panel, textvariable=self.mesaj)
        giris.pack(side="left", fill="x", expand=True)
        giris.bind("<Return>", lambda _olay: self.gonder())
        ttk.Button(panel, text="Gönder", command=self.gonder).pack(side="left", padx=(6, 0))
        ttk.Button(panel, text="PDF Seç", command=self.pdf_sec).pack(side="left", padx=(6, 0))
        ttk.Button(panel, text="Temizle", command=self.temizle).pack(side="left", padx=(6, 0))
        ttk.Button(panel, text="Kaydet", command=self.kaydet).pack(side="left", padx=(6, 0))

    # ---------------- Olaylar ----------------
    def _mod_degisti(self):
        """Güvensiz modda anahtar yöntemi ve AES seçilemez, çünkü şifreleme yapılmaz."""
        guvenli = self.mod.get() == "guvenli"
        self.yontem_kutusu.configure(state="readonly" if guvenli else "disabled")
        for dugme in self.aes_dugmeleri:
            dugme.configure(state="normal" if guvenli else "disabled")

    def aes_fonksiyonlari(self):
        """Seçilen AES uygulamasının (aes_sifrele, aes_coz) fonksiyonlarını döner.
        Modül, yalnızca seçildiği anda yüklenir."""
        modul = importlib.import_module(AES_UYGULAMALARI[self.aes_turu.get()])
        return modul.aes_sifrele, modul.aes_coz

    def mesaj_ekle(self, metin, tur="sistem"):
        """Mesaj alanının sonuna saatli ve türüne göre renkli bir satır ekler.
        tur: "sistem", "ben", "gelen" ya da "hata". Alan kullanıcıya salt okunurdur."""
        self.mesajlar.configure(state="normal")
        self.mesajlar.insert("end", datetime.now().strftime("[%H:%M:%S] "), "zaman")
        self.mesajlar.insert("end", metin + "\n", tur)
        self.mesajlar.configure(state="disabled")
        self.mesajlar.see("end")

    def _adres_gecerli_mi(self, adres):
        """IPv4/IPv6 adresi ya da 'localhost' kabul edilir."""
        if adres == "localhost":
            return True
        try:
            ipaddress.ip_address(adres)
            return True
        except ValueError:
            return False

    def baglan(self):
        ip = self.ip.get().strip()
        if not self._adres_gecerli_mi(ip):
            messagebox.showerror("Hata", f"Geçersiz IP adresi: {ip!r}\nÖrnek: 192.168.1.20")
            return
        try:
            port = int(self.port.get())
            if not 1 <= port <= 65535:
                raise ValueError
        except ValueError:
            messagebox.showerror("Hata", "Port 1-65535 arasında bir sayı olmalı.")
            return
        if self.mod.get() == "guvenli":
            ayar = f"güvenli mod, {self.yontem.get()}, {self.aes_turu.get()}"
        else:
            ayar = "güvensiz mod"
        self.mesaj_ekle(f"[Sistem] {ip}:{port} adresine {ayar} ile bağlanılacak.")
        self.mesaj_ekle("[Sistem] Ağ bağlantısı henüz eklenmedi (sonraki adım).")

    def gonder(self):
        metin = self.mesaj.get().strip()
        if not metin:
            return
        self.mesaj_ekle(f"[Ben] {metin}", "ben")
        self.mesaj.set("")

    def pdf_sec(self):
        yol = filedialog.askopenfilename(title="Gönderilecek PDF'i seçin",
                                         filetypes=[("PDF dosyaları", "*.pdf")])
        if not yol:
            return
        hata = self.pdf_dogrula(yol)
        if hata:
            self.mesaj_ekle(f"[Hata] {os.path.basename(yol)}: {hata}", "hata")
            return
        boyut_kb = os.path.getsize(yol) / 1024
        self.mesaj_ekle(f"[Ben] PDF seçildi: {os.path.basename(yol)} ({boyut_kb:.1f} KB)", "ben")

    @staticmethod
    def pdf_dogrula(yol):
        """Dosya gönderilebilir bir PDF ise None, değilse hatanın açıklamasını döner."""
        boyut = os.path.getsize(yol)
        if boyut == 0:
            return "Dosya boş."
        # Şifreleme IV ve dolgu ekler; çerçeve sınırını aşmamak için 64 bayt pay bırakılır
        if boyut > MAX_VERI - 64:
            return f"Dosya çok büyük ({boyut / 1024 / 1024:.1f} MB). Sınır: {MAX_VERI // 1024 // 1024} MB."
        with open(yol, "rb") as dosya:
            if dosya.read(len(PDF_IMZASI)) != PDF_IMZASI:
                return "Dosya PDF değil (uzantısı .pdf olsa bile içeriği PDF imzasıyla başlamıyor)."
        return None

    def temizle(self):
        self.mesajlar.configure(state="normal")
        self.mesajlar.delete("1.0", "end")
        self.mesajlar.configure(state="disabled")

    def kaydet(self):
        """Sohbet geçmişini UTF-8 bir .txt dosyasına kaydeder (rapor ve sunum için)."""
        yol = filedialog.asksaveasfilename(title="Sohbeti kaydet", defaultextension=".txt",
                                           filetypes=[("Metin dosyası", "*.txt")])
        if not yol:
            return
        with open(yol, "w", encoding="utf-8") as dosya:
            dosya.write(self.mesajlar.get("1.0", "end-1c"))
        self.mesaj_ekle(f"[Sistem] Sohbet kaydedildi: {os.path.basename(yol)}")

if __name__ == "__main__":
    IstemciArayuzu().mainloop()
