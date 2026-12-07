# client_gui.py
"""İstemci için Tkinter arayüzü.

Bu sürüm yalnızca pencere iskeletidir: bağlantı ayarları, mesaj alanı,
metin gönderme ve PDF seçme kontrolleri. Ağ bağlantısı (soket, el sıkışma,
AES) sonraki adımda baglan() ve gonder() fonksiyonlarına eklenecek.

Çalıştırma:  python client_gui.py
"""
import os
import tkinter as tk
from tkinter import filedialog, messagebox, ttk
from tkinter.scrolledtext import ScrolledText

VARSAYILAN_IP = "127.0.0.1"
VARSAYILAN_PORT = 65432

# Arayüzde görünen ad -> sunucuya gönderilecek seçim baytı (client.py ile aynı tuşlar)
ANAHTAR_YONTEMLERI = {
    "RSA-2048": "1",
    "ECC (ECDH)": "2",
    "DH-2048": "3",
    "Kyber (ML-KEM-768)": "4",
}


class IstemciArayuzu(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Güvenli Haberleşme - İstemci")
        self.geometry("640x520")
        self.minsize(520, 420)

        self.ip = tk.StringVar(value=VARSAYILAN_IP)
        self.port = tk.StringVar(value=str(VARSAYILAN_PORT))
        self.mod = tk.StringVar(value="guvenli")
        self.yontem = tk.StringVar(value="RSA-2048")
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

        self.baglan_butonu = ttk.Button(panel, text="Bağlan", command=self.baglan)
        self.baglan_butonu.grid(row=0, column=4, rowspan=3, padx=(16, 0), sticky="ns")

    def _mesaj_alani(self):
        self.mesajlar = ScrolledText(self, state="disabled", wrap="word", height=15)
        self.mesajlar.pack(fill="both", expand=True, padx=8, pady=4)

    def _gonderme_paneli(self):
        panel = ttk.Frame(self, padding=(8, 0, 8, 8))
        panel.pack(fill="x")
        giris = ttk.Entry(panel, textvariable=self.mesaj)
        giris.pack(side="left", fill="x", expand=True)
        giris.bind("<Return>", lambda _olay: self.gonder())
        ttk.Button(panel, text="Gönder", command=self.gonder).pack(side="left", padx=(6, 0))
        ttk.Button(panel, text="PDF Seç", command=self.pdf_sec).pack(side="left", padx=(6, 0))

    # ---------------- Olaylar ----------------
    def _mod_degisti(self):
        """Güvensiz modda anahtar yöntemi seçilemez, çünkü anahtar paylaşımı yapılmaz."""
        self.yontem_kutusu.configure(state="readonly" if self.mod.get() == "guvenli" else "disabled")

    def mesaj_ekle(self, metin):
        """Mesaj alanının sonuna bir satır ekler (alan kullanıcıya salt okunurdur)."""
        self.mesajlar.configure(state="normal")
        self.mesajlar.insert("end", metin + "\n")
        self.mesajlar.configure(state="disabled")
        self.mesajlar.see("end")

    def baglan(self):
        try:
            port = int(self.port.get())
            if not 1 <= port <= 65535:
                raise ValueError
        except ValueError:
            messagebox.showerror("Hata", "Port 1-65535 arasında bir sayı olmalı.")
            return
        if self.mod.get() == "guvenli":
            ayar = f"güvenli mod, {self.yontem.get()}"
        else:
            ayar = "güvensiz mod"
        self.mesaj_ekle(f"[Sistem] {self.ip.get()}:{port} adresine {ayar} ile bağlanılacak.")
        self.mesaj_ekle("[Sistem] Ağ bağlantısı henüz eklenmedi (sonraki adım).")

    def gonder(self):
        metin = self.mesaj.get().strip()
        if not metin:
            return
        self.mesaj_ekle(f"[Ben] {metin}")
        self.mesaj.set("")

    def pdf_sec(self):
        yol = filedialog.askopenfilename(title="Gönderilecek PDF'i seçin",
                                         filetypes=[("PDF dosyaları", "*.pdf")])
        if yol:
            boyut_kb = os.path.getsize(yol) / 1024
            self.mesaj_ekle(f"[Ben] PDF seçildi: {os.path.basename(yol)} ({boyut_kb:.1f} KB)")


if __name__ == "__main__":
    IstemciArayuzu().mainloop()
