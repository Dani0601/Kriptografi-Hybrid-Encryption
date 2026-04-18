import os
import argparse
import time

from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

MAGIC = b'SMSG'

# KEY GENERATION
def generate_keypair(name, password):
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048
    )
    public_key = private_key.public_key()

    pem_private = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.BestAvailableEncryption(password.encode())
    )

    with open(f"{name}_private.pem", "wb") as f:
        f.write(pem_private)

    pem_public = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )

    with open(f"{name}_public.pem", "wb") as f:
        f.write(pem_public)

    print(f"[+] Keypair for {name} generated")

# LOAD KEYS
def load_public_key(path):
    with open(path, "rb") as f:
        return serialization.load_pem_public_key(f.read())

def load_private_key(path, password):
    with open(path, "rb") as f:
        return serialization.load_pem_private_key(f.read(), password=password.encode())

# RSA BASIC
def rsa_encrypt(pub, data):
    return pub.encrypt(
        data,
        padding.OAEP(
            mgf=padding.MGF1(hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

def rsa_decrypt(priv, data):
    return priv.decrypt(
        data,
        padding.OAEP(
            mgf=padding.MGF1(hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

# RSA FULL (CHUNK)
def rsa_encrypt_full(pub, data):
    chunk_size = 190
    chunks = [data[i:i+chunk_size] for i in range(0, len(data), chunk_size)]
    return b''.join([rsa_encrypt(pub, c) for c in chunks])

def rsa_decrypt_full(priv, data):
    chunk_size = 256
    chunks = [data[i:i+chunk_size] for i in range(0, len(data), chunk_size)]
    return b''.join([rsa_decrypt(priv, c) for c in chunks])

# HYBRID ENCRYPT
def hybrid_encrypt(pub, plaintext):
    session_key = os.urandom(32)

    aes = AESGCM(session_key)
    nonce = os.urandom(12)
    ciphertext = aes.encrypt(nonce, plaintext, None)

    c_key = rsa_encrypt(pub, session_key)
    ckey_len = len(c_key).to_bytes(2, 'big')

    return MAGIC + ckey_len + c_key + nonce + ciphertext

# HYBRID DECRYPT
def hybrid_decrypt(priv, package):
    if package[:4] != MAGIC:
        raise ValueError("Invalid header")

    ckey_len = int.from_bytes(package[4:6], 'big')

    c_key = package[6:6+ckey_len]
    nonce = package[6+ckey_len:6+ckey_len+12]
    ciphertext = package[6+ckey_len+12:]

    session_key = rsa_decrypt(priv, c_key)
    aes = AESGCM(session_key)

    return aes.decrypt(nonce, ciphertext, None)

# CLI FUNCTIONS
def cmd_keygen(args):
    password = input("Passphrase: ")
    generate_keypair(args.name, password)

def cmd_encrypt(args):
    pub = load_public_key(args.to)

    with open(args.infile, 'rb') as f:
        data = f.read()

    start = time.perf_counter()
    enc = hybrid_encrypt(pub, data)
    end = time.perf_counter()

    with open(args.out, 'wb') as f:
        f.write(enc)

    print(f"[Hybrid] Encrypt: {end - start:.6f} s")

def cmd_decrypt(args):
    password = input("Passphrase: ")
    priv = load_private_key(args.as_user, password)

    with open(args.infile, 'rb') as f:
        data = f.read()

    try:
        start = time.perf_counter()
        dec = hybrid_decrypt(priv, data)
        end = time.perf_counter()

        with open(args.out, 'wb') as f:
            f.write(dec)

        print(f"[Hybrid] Decrypt: {end - start:.6f} s")

    except Exception as e:
        print("[!] ERROR:", e)

def cmd_rsa_test(args):
    pub = load_public_key(args.pub)
    priv = load_private_key(args.priv, input("Passphrase: "))

    with open(args.infile, 'rb') as f:
        data = f.read()

    start = time.perf_counter()
    enc = rsa_encrypt_full(pub, data)
    end = time.perf_counter()
    print(f"[RSA] Encrypt: {end - start:.6f} s")

    start = time.perf_counter()
    dec = rsa_decrypt_full(priv, enc)
    end = time.perf_counter()
    print(f"[RSA] Decrypt: {end - start:.6f} s")

    print("Match:", dec == data)

# MAIN CLI
def main():
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers()

    # keygen
    k = sub.add_parser('keygen')
    k.add_argument('--name', required=True)
    k.set_defaults(func=cmd_keygen)

    # encrypt
    e = sub.add_parser('encrypt')
    e.add_argument('--to', required=True)
    e.add_argument('--in', dest='infile', required=True)
    e.add_argument('--out', required=True)
    e.set_defaults(func=cmd_encrypt)

    # decrypt
    d = sub.add_parser('decrypt')
    d.add_argument('--as', dest='as_user', required=True)
    d.add_argument('--in', dest='infile', required=True)
    d.add_argument('--out', required=True)
    d.set_defaults(func=cmd_decrypt)

    # rsa test
    r = sub.add_parser('rsa_test')
    r.add_argument('--pub', required=True)
    r.add_argument('--priv', required=True)
    r.add_argument('--in', dest='infile', required=True)
    r.set_defaults(func=cmd_rsa_test)

    args = parser.parse_args()

    if hasattr(args, 'func'):
        args.func(args)
    else:
        parser.print_help()

if __name__ == "__main__":
    main()