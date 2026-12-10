# aes_manual.py

# Standart Rijndael S-Box
S_BOX = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16
]

INV_S_BOX = [0] * 256
for idx, val in enumerate(S_BOX):
    INV_S_BOX[val] = idx

RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36]

def xtime(a):
    return ((a << 1) ^ 0x1B) & 0xFF if (a & 0x80) else (a << 1)

def gmul(a, b):
    """GF(2^8) çarpımı (yavaş ama açık yöntem). Yalnızca aşağıdaki tabloları üretmek için kullanılır."""
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        a = xtime(a)
        b >>= 1
    return p


# --- Hızlandırma 1: GF(2^8) çarpım tabloları ---
# MixColumns her blokta yüzlerce kez 2, 3 (şifreleme) ve 9, 11, 13, 14 (çözme) ile çarpar.
# Bu çarpımların sonuçları modül yüklenirken bir kez hesaplanır; sonra gmul(3, x) yerine MUL3[x]
# okunur. Sonuç birebir aynıdır, sadece her çarpım 8 adımlık döngü yerine tek liste erişimidir.
MUL2 = [gmul(x, 2) for x in range(256)]
MUL3 = [gmul(x, 3) for x in range(256)]
MUL9 = [gmul(x, 9) for x in range(256)]
MUL11 = [gmul(x, 11) for x in range(256)]
MUL13 = [gmul(x, 13) for x in range(256)]
MUL14 = [gmul(x, 14) for x in range(256)]

def key_expansion(key_bytes):
    w = [list(key_bytes[i:i+4]) for i in range(0, 16, 4)]
    for i in range(4, 44):
        temp = list(w[i - 1])
        if i % 4 == 0:
            temp = [S_BOX[b] for b in temp[1:] + temp[:1]]
            temp[0] ^= RCON[(i // 4) - 1]
        w.append([w[i - 4][j] ^ temp[j] for j in range(4)])
    round_keys = []
    for r in range(11):
        round_keys.append([[w[r*4 + c][row] for c in range(4)] for row in range(4)])
    return round_keys

# --- Hızlandırma 2: düz (16 elemanlı) durum dizisi ---
# Durum (state) 4x4 matris yerine standarttaki sütun sırasıyla 16 elemanlı tek liste olarak tutulur:
#   indeks = satir + 4 * sutun   (girdi bloğunun bayt sırasıyla aynı)
# Böylece blok doğrudan listeye çevrilir, her sütun ardışık 4 elemandır ve ShiftRows
# önceden hesaplanmış bir indeks permütasyonuyla tek adımda yapılır.

# ShiftRows: satır r, r kadar sola kaydırılır -> yeni[r + 4c] = eski[r + 4((c + r) mod 4)]
SHIFT_ROWS = [r + 4 * ((c + r) % 4) for c in range(4) for r in range(4)]
INV_SHIFT_ROWS = [r + 4 * ((c - r) % 4) for c in range(4) for r in range(4)]


def round_keys_flat(round_keys):
    """key_expansion'ın 4x4 [satır][sütun] round anahtarlarını düz durum sırasına çevirir."""
    return [[rk[r][c] for c in range(4) for r in range(4)] for rk in round_keys]


def add_round_key(state, rk):
    state[:] = [s ^ k for s, k in zip(state, rk)]


def sub_bytes(state, inv=False):
    box = INV_S_BOX if inv else S_BOX
    state[:] = [box[b] for b in state]


def shift_rows(state, inv=False):
    sira = INV_SHIFT_ROWS if inv else SHIFT_ROWS
    state[:] = [state[i] for i in sira]


def mix_columns(state, inv=False):
    for c in range(0, 16, 4):
        s0, s1, s2, s3 = state[c:c + 4]
        if not inv:
            state[c] = MUL2[s0] ^ MUL3[s1] ^ s2 ^ s3
            state[c + 1] = s0 ^ MUL2[s1] ^ MUL3[s2] ^ s3
            state[c + 2] = s0 ^ s1 ^ MUL2[s2] ^ MUL3[s3]
            state[c + 3] = MUL3[s0] ^ s1 ^ s2 ^ MUL2[s3]
        else:
            state[c] = MUL14[s0] ^ MUL11[s1] ^ MUL13[s2] ^ MUL9[s3]
            state[c + 1] = MUL9[s0] ^ MUL14[s1] ^ MUL11[s2] ^ MUL13[s3]
            state[c + 2] = MUL13[s0] ^ MUL9[s1] ^ MUL14[s2] ^ MUL11[s3]
            state[c + 3] = MUL11[s0] ^ MUL13[s1] ^ MUL9[s2] ^ MUL14[s3]


def _encrypt_block_flat(block, rk):
    """rk: round_keys_flat çıktısı. CBC döngüsü anahtarları her blokta yeniden çevirmesin diye ayrıdır."""
    state = list(block)
    add_round_key(state, rk[0])
    for r in range(1, 10):
        sub_bytes(state)
        shift_rows(state)
        mix_columns(state)
        add_round_key(state, rk[r])
    sub_bytes(state)
    shift_rows(state)
    add_round_key(state, rk[10])
    return bytes(state)


def _decrypt_block_flat(block, rk):
    state = list(block)
    add_round_key(state, rk[10])
    for r in range(9, 0, -1):
        shift_rows(state, inv=True)
        sub_bytes(state, inv=True)
        add_round_key(state, rk[r])
        mix_columns(state, inv=True)
    shift_rows(state, inv=True)
    sub_bytes(state, inv=True)
    add_round_key(state, rk[0])
    return bytes(state)


def encrypt_block(block, round_keys):
    return _encrypt_block_flat(block, round_keys_flat(round_keys))


def decrypt_block(block, round_keys):
    return _decrypt_block_flat(block, round_keys_flat(round_keys))


def pkcs7_pad(data):
    padding_length = 16 - len(data) % 16
    return data + bytes([padding_length]) * padding_length


def pkcs7_unpad(data):
    if not data or len(data) % 16:
        raise ValueError("Doldurulmuş veri boş olamaz ve 16 baytın katı olmalıdır.")
    padding_length = data[-1]
    if padding_length < 1 or padding_length > 16:
        raise ValueError("PKCS#7 dolgusu geçersiz.")
    if data[-padding_length:] != bytes([padding_length]) * padding_length:
        raise ValueError("PKCS#7 dolgusu geçersiz.")
    return data[:-padding_length]


def encrypt_cbc(data, round_keys, iv):
    if len(iv) != 16:
        raise ValueError("CBC IV değeri 16 bayt olmalıdır.")

    rk = round_keys_flat(round_keys)
    padded_data = pkcs7_pad(data)
    ciphertext = bytearray()
    previous_block = iv
    for offset in range(0, len(padded_data), 16):
        block = padded_data[offset:offset + 16]
        mixed_block = bytes(a ^ b for a, b in zip(block, previous_block))
        encrypted_block = _encrypt_block_flat(mixed_block, rk)
        ciphertext.extend(encrypted_block)
        previous_block = encrypted_block
    return bytes(ciphertext)


def decrypt_cbc(ciphertext, round_keys, iv):
    if len(iv) != 16:
        raise ValueError("CBC IV değeri 16 bayt olmalıdır.")
    if not ciphertext or len(ciphertext) % 16:
        raise ValueError("CBC şifreli veri 16 baytlık bloklardan oluşmalıdır.")

    rk = round_keys_flat(round_keys)
    plaintext = bytearray()
    previous_block = iv
    for offset in range(0, len(ciphertext), 16):
        block = ciphertext[offset:offset + 16]
        decrypted_block = _decrypt_block_flat(block, rk)
        plaintext.extend(a ^ b for a, b in zip(decrypted_block, previous_block))
        previous_block = block
    return pkcs7_unpad(bytes(plaintext))