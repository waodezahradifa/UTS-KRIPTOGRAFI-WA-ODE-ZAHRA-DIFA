import time
import sys
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes

# 1. SIAPKAN DATA SAMPEL
plaintext = b"Ini adalah data rahasia mahasiswa yang digunakan untuk menguji performa kriptografi."
print(f"Ukuran Plaintext Asli: {len(plaintext)} bytes\n")

# ==========================================
# A. IMPLEMENTASI KRIPTOGRAFI SIMETRIS (Fernet/AES)
# ==========================================
print("--- Menguji Kriptografi Simetris (Fernet/AES) ---")

# Pembuatan Kunci
start_time = time.perf_counter()
simetris_key = Fernet.generate_key()
fernet = Fernet(simetris_key)
key_gen_simetris_time = time.perf_counter() - start_time

# Enkripsi
start_time = time.perf_counter()
ciphertext_simetris = fernet.encrypt(plaintext)
enc_simetris_time = time.perf_counter() - start_time

# Dekripsi
start_time = time.perf_counter()
decrypted_simetris = fernet.decrypt(ciphertext_simetris)
dec_simetris_time = time.perf_counter() - start_time

print(f"Waktu Enkripsi  : {enc_simetris_time:.6f} detik")
print(f"Waktu Dekripsi  : {dec_simetris_time:.6f} detik")
print(f"Ukuran Ciphertext: {len(ciphertext_simetris)} bytes")


# ==========================================
# B. IMPLEMENTASI KRIPTOGRAFI ASIMETRIS (RSA)
# ==========================================
print("\n--- Menguji Kriptografi Asimetris (RSA-2048) ---")

# Pembuatan Pasangan Kunci (Public & Private)
start_time = time.perf_counter()
private_key = rsa.generate_private_key(
    public_exponent=65537,
    key_size=2048
)
public_key = private_key.public_key()
key_gen_asimetris_time = time.perf_counter() - start_time

# Enkripsi (Menggunakan Public Key)
start_time = time.perf_counter()
ciphertext_asimetris = public_key.encrypt(
    plaintext,
    padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None
    )
)
enc_asimetris_time = time.perf_counter() - start_time

# Dekripsi (Menggunakan Private Key)
start_time = time.perf_counter()
decrypted_asimetris = private_key.decrypt(
    ciphertext_asimetris,
    padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None
    )
)
dec_asimetris_time = time.perf_counter() - start_time

print(f"Waktu Enkripsi  : {enc_asimetris_time:.6f} detik")
print(f"Waktu Dekripsi  : {dec_asimetris_time:.6f} detik")
print(f"Ukuran Ciphertext: {len(ciphertext_asimetris)} bytes")