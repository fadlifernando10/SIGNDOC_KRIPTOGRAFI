import os
import json
import base64
import hashlib
import argparse
import pwinput

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey
)

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.backends import default_backend


# =========================================================
# HELPER
# =========================================================

def sha256_file(filepath):
    sha256 = hashlib.sha256()

    with open(filepath, "rb") as f:
        while chunk := f.read(4096):
            sha256.update(chunk)

    return sha256.hexdigest()


def input_password():
    return pwinput.pwinput(
        prompt="Masukkan password private key: ",
        mask="*"
    )


# =========================================================
# KEY GENERATION
# =========================================================

def keygen(name):

    password = input_password()

    private_key = Ed25519PrivateKey.generate()

    public_key = private_key.public_key()

    encrypted_private = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.BestAvailableEncryption(
            password.encode()
        )
    )

    public_bytes = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )

    priv_file = f"{name}.priv"
    pub_file = f"{name}.pub"

    with open(priv_file, "wb") as f:
        f.write(encrypted_private)

    with open(pub_file, "wb") as f:
        f.write(public_bytes)

    print("\n✓ Key pair berhasil dibuat")
    print(f"Private key : {priv_file}")
    print(f"Public key  : {pub_file}")


# =========================================================
# SIGN FILE
# =========================================================

def sign_file(keyfile, filepath):

    password = input_password()

    with open(keyfile, "rb") as f:
        private_key = serialization.load_pem_private_key(
            f.read(),
            password=password.encode()
        )

    with open(filepath, "rb") as f:
        data = f.read()

    file_hash = hashlib.sha256(data).hexdigest()

    signature = private_key.sign(data)

    sigfile = filepath + ".sig"

    with open(sigfile, "wb") as f:
        f.write(signature)

    print("\n✓ File berhasil ditandatangani")
    print(f"File      : {filepath}")
    print(f"SHA-256   : {file_hash}")
    print(f"Signature : {sigfile}")


# =========================================================
# VERIFY
# =========================================================

def verify_file(pubkey_file, filepath, sigfile):

    with open(pubkey_file, "rb") as f:
        public_key = serialization.load_pem_public_key(
            f.read()
        )

    with open(filepath, "rb") as f:
        data = f.read()

    with open(sigfile, "rb") as f:
        signature = f.read()

    file_hash = hashlib.sha256(data).hexdigest()

    print("\n═══════════════════════════════════════════════")
    print("Hasil Verifikasi Tanda Tangan Digital")
    print("═══════════════════════════════════════════════")

    print(f"File      : {os.path.basename(filepath)}")
    print("Algoritma : Ed25519")
    print(f"Hash      : {file_hash}")

    try:

        public_key.verify(signature, data)

        print("Status    : ✓ VALID")
        print("Pesan     : Dokumen asli. Tanda tangan sah.")

    except Exception:

        print("Status    : ✗ INVALID")
        print("Pesan     : Dokumen telah dimodifikasi atau signature palsu.")

    print("═══════════════════════════════════════════════")


# =========================================================
# MANIFEST
# =========================================================

def create_manifest(keyfile, folder):

    password = input_password()

    with open(keyfile, "rb") as f:
        private_key = serialization.load_pem_private_key(
            f.read(),
            password=password.encode()
        )

    manifest = []

    for filename in os.listdir(folder):

        path = os.path.join(folder, filename)

        if os.path.isfile(path):

            with open(path, "rb") as f:
                data = f.read()

            file_hash = hashlib.sha256(data).hexdigest()

            signature = private_key.sign(data)

            manifest.append({
                "file": filename,
                "sha256": file_hash,
                "signature": base64.b64encode(signature).decode()
            })

    manifest_path = os.path.join(folder, "manifest.json")

    with open(manifest_path, "w") as f:
        json.dump(manifest, f, indent=4)

    print("\n✓ Manifest berhasil dibuat")
    print(f"Lokasi : {manifest_path}")


# =========================================================
# CLI
# =========================================================

parser = argparse.ArgumentParser(
    description="Digital Document Signature - Ed25519"
)

subparsers = parser.add_subparsers(dest="command")


# =========================================================
# KEYGEN
# =========================================================

keygen_parser = subparsers.add_parser("keygen")

keygen_parser.add_argument(
    "--name",
    required=True
)


# =========================================================
# SIGN
# =========================================================

sign_parser = subparsers.add_parser("sign")

sign_parser.add_argument(
    "--key",
    required=True
)

sign_parser.add_argument(
    "--file",
    required=True
)


# =========================================================
# VERIFY
# =========================================================

verify_parser = subparsers.add_parser("verify")

verify_parser.add_argument(
    "--key",
    required=True
)

verify_parser.add_argument(
    "--file",
    required=True
)

verify_parser.add_argument(
    "--sig",
    required=True
)


# =========================================================
# MANIFEST
# =========================================================

manifest_parser = subparsers.add_parser("manifest")

manifest_parser.add_argument(
    "--key",
    required=True
)

manifest_parser.add_argument(
    "--folder",
    required=True
)


# =========================================================
# EXECUTION
# =========================================================

args = parser.parse_args()


if args.command == "keygen":

    keygen(args.name)

elif args.command == "sign":

    sign_file(args.key, args.file)

elif args.command == "verify":

    verify_file(args.key, args.file, args.sig)

elif args.command == "manifest":

    create_manifest(args.key, args.folder)

else:

    parser.print_help()