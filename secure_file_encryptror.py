# Step 1: Basic AES-256-GCM file encryption/decryption
import secrets
from getpass import getpass
from pathlib import Path

from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# Constants
SALT_SIZE = 16
NONCE_SIZE = 12
KEY_LEN = 32
PBKDF2_ITERS = 200_000

def derive_key(password: bytes, salt: bytes) -> bytes:
    """Derive a 256-bit AES key from a password and salt."""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=KEY_LEN,
        salt=salt,
        iterations=PBKDF2_ITERS
    )
    return kdf.derive(password)

def encrypt_file(in_path: str, out_path: str, password: str):
    salt = secrets.token_bytes(SALT_SIZE)
    key = derive_key(password.encode(), salt)
    nonce = secrets.token_bytes(NONCE_SIZE)

    data = Path(in_path).read_bytes()
    aesgcm = AESGCM(key)
    ciphertext = aesgcm.encrypt(nonce, data, None)

    Path(out_path).write_bytes(salt + nonce + ciphertext)
    print(f"File encrypted: {out_path}")

def decrypt_file(in_path: str, out_path: str, password: str):
    file_bytes = Path(in_path).read_bytes()
    salt = file_bytes[:SALT_SIZE]
    nonce = file_bytes[SALT_SIZE:SALT_SIZE+NONCE_SIZE]
    ciphertext = file_bytes[SALT_SIZE+NONCE_SIZE:]

    key = derive_key(password.encode(), salt)
    aesgcm = AESGCM(key)
    plaintext = aesgcm.decrypt(nonce, ciphertext, None)

    Path(out_path).write_bytes(plaintext)
    print(f"File decrypted: {out_path}")

if __name__ == "__main__":
    choice = input("Encrypt or Decrypt? (e/d): ").strip().lower()
    infile = input("Enter input file path: ")
    outfile = input("Enter output file path: ")
    pwd = getpass("Enter password: ")

    if choice == "e":
        encrypt_file(infile, outfile, pwd)
    elif choice == "d":
        decrypt_file(infile, outfile, pwd)
    else:
        print("Invalid choice.")
