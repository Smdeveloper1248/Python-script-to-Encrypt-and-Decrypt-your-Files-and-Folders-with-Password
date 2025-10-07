import os
import sys
import base64
import argparse
import shutil
import tempfile
import zipfile
import getpass
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.backends import default_backend
from cryptography.fernet import Fernet


def derive_key(password: str, salt: bytes) -> bytes:
    """Derive a strong key from a plain password + salt"""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=100_000,
        backend=default_backend()
    )
    return base64.urlsafe_b64encode(kdf.derive(password.encode()))


def encrypt_file(password: str, infile: str, outfile: str):
    salt = os.urandom(16)
    key = derive_key(password, salt)
    f = Fernet(key)

    with open(infile, "rb") as f_in:
        data = f_in.read()

    encrypted = f.encrypt(data)

    with open(outfile, "wb") as f_out:
        f_out.write(salt + encrypted)  # prepend salt


def decrypt_file(password: str, infile: str, outfile: str):
    with open(infile, "rb") as f_in:
        content = f_in.read()

    salt, encrypted = content[:16], content[16:]
    key = derive_key(password, salt)
    f = Fernet(key)

    decrypted = f.decrypt(encrypted)

    with open(outfile, "wb") as f_out:
        f_out.write(decrypted)


def encrypt_folder(password: str, folder: str, outfile: str):
    tmp_zip = tempfile.mktemp(suffix=".zip")
    shutil.make_archive(tmp_zip[:-4], "zip", folder)
    encrypt_file(password, tmp_zip, outfile)
    os.remove(tmp_zip)


def decrypt_folder(password: str, infile: str, outdir: str):
    tmp_zip = tempfile.mktemp(suffix=".zip")
    decrypt_file(password, infile, tmp_zip)
    with zipfile.ZipFile(tmp_zip, "r") as zip_ref:
        zip_ref.extractall(outdir)
    os.remove(tmp_zip)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Encrypt/Decrypt files and folders with password")
    parser.add_argument("mode", choices=["encrypt", "decrypt"], help="Mode: encrypt or decrypt")
    parser.add_argument("input", help="Input file/folder")
    parser.add_argument("output", nargs="?", help="(Optional) Output file/folder")
    args = parser.parse_args()

    # 🔑 Ask for password securely
    # password = getpass.getpass("Enter password: ")
    
    # 🔑 Ask for password (visible typing)
    password = input("Enter password: ")

    # Auto-detect if input is a file or folder
    is_folder = os.path.isdir(args.input)
    is_file = os.path.isfile(args.input)

    if args.mode == "encrypt":
        # Auto-assign output name
        if not args.output:
            args.output = args.input.rstrip("/\\") + ".enc"

        if is_folder:
            encrypt_folder(password, args.input, args.output)
            print(f"✅ Encrypted folder {args.input} → {args.output}")
        elif is_file:
            encrypt_file(password, args.input, args.output)
            print(f"✅ Encrypted file {args.input} → {args.output}")
        else:
            print("❌ Input does not exist!")

    else:  # decrypt mode
        if not args.output:
            # Remove .enc if present, else create _decrypted
            if args.input.endswith(".enc"):
                args.output = args.input[:-4]
            else:
                args.output = args.input + "_decrypted"

        try:
            # Detect if it's a folder encryption (it was zipped before)
            # We'll try to unzip after decryption → if fails, it's a file
            tmp_zip = tempfile.mktemp(suffix=".zip")
            try:
                decrypt_file(password, args.input, tmp_zip)
                with zipfile.ZipFile(tmp_zip, "r") as zip_ref:
                    zip_ref.extractall(args.output)
                os.remove(tmp_zip)
                print(f"✅ Decrypted folder {args.input} → {args.output}")
            except Exception:
                # If not a valid zip, then it's a file
                if os.path.exists(tmp_zip):
                    os.remove(tmp_zip)
                decrypt_file(password, args.input, args.output)
                print(f"✅ Decrypted file {args.input} → {args.output}")

        except Exception:
            print("❌ Decryption failed! Wrong password or corrupted file.")

