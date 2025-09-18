import argparse
import hashlib
from pathlib import Path
from typing import Optional
import zipfile
import sys
import getpass

# Generation deps
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization


# ---------- Helpers ----------

def addr_from_pub_bytes(pub_bytes: bytes) -> str:
    """Derive a simple hex 'address' from a public key (SHA-256)."""
    return hashlib.sha256(pub_bytes).hexdigest()

def pubkey_path(name: str) -> Path:
    return Path(f"{name}_public.pem")

def privkey_path(name: str) -> Path:
    return Path(f"{name}_private.pem")

def address_path(name: str) -> Path:
    return Path(f"{name}_address.txt")

def read_address_if_any(name: str) -> Optional[str]:
    p = address_path(name)
    if p.exists():
        try:
            return p.read_text(encoding="utf-8").strip()
        except Exception:
            return None
    return None

def ensure_address_for_name(name: str) -> Optional[str]:
    """
    Return the wallet address for 'name'. If the address file is missing
    but the public key exists, derive it and save the address file.
    """
    addr = read_address_if_any(name)
    if addr:
        return addr

    pp = pubkey_path(name)
    if pp.exists():
        pub_bytes = pp.read_bytes()
        addr = addr_from_pub_bytes(pub_bytes)
        address_path(name).write_text(addr + "\n", encoding="utf-8")
        return addr

    return None


# ---------- Commands ----------

def cmd_generate(name: str, encrypt: bool, password: Optional[str]):
    print(f">>> generate() called with name={name}")

    # Generate keys
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_key = private_key.public_key()

    # ---- Encryption handling for private key
    enc_algo: serialization.KeySerializationEncryption
    if encrypt or (password is not None):
        if password is None:
            # Prompt (hidden) and confirm
            while True:
                p1 = getpass.getpass("Enter passphrase for private key: ")
                p2 = getpass.getpass("Confirm passphrase: ")
                if p1 != p2:
                    print("Passphrases do not match. Try again.")
                elif len(p1) == 0:
                    print("Passphrase cannot be empty. Try again.")
                else:
                    password = p1
                    break
        enc_algo = serialization.BestAvailableEncryption(password.encode("utf-8"))
        print("(Private key will be ENCRYPTED with your passphrase.)")
    else:
        enc_algo = serialization.NoEncryption()
        print("(Private key will be saved UNENCRYPTED — keep the file safe!)")

    # Save private key
    priv_bytes = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=enc_algo,
    )
    privkey_path(name).write_bytes(priv_bytes)

    # Save public key
    pub_bytes = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )
    pubkey_path(name).write_bytes(pub_bytes)

    print(f"Wallet generated! Keys saved as {name}_private.pem and {name}_public.pem")

    # Show public key
    print("\nYour Public Key:\n")
    print(pub_bytes.decode())

    # Derive & show address
    address = addr_from_pub_bytes(pub_bytes)
    short_addr = address[:40] + "..."
    print(f"\nWallet Address: {short_addr}")

    # Save address
    address_path(name).write_text(address + "\n", encoding="utf-8")
    print(f"Address saved to {name}_address.txt")

def cmd_show(name: str):
    print(f">>> show() called with name={name}")

    pp = pubkey_path(name)
    if not pp.exists():
        print(f"❌ No public key found for '{name}'. Expected file: {pp.name}")
        return

    pub_bytes = pp.read_bytes()
    print("\nPublic Key:\n")
    print(pub_bytes.decode())

    address = ensure_address_for_name(name)
    if address:
        print(f"\nWallet Address: {address}")
        print(f"(stored in {address_path(name).name})")
    else:
        print("\n⚠️ Could not determine address (no public key/address file).")

def cmd_list():
    print(">>> list() called")
    cwd = Path(".").resolve()
    print(f"Scanning folder: {cwd}")

    # Collect candidate names by suffix
    names = set()
    for p in cwd.iterdir():
        if not p.is_file():
            continue
        if p.name.endswith("_public.pem"):
            names.add(p.name[:-11])  # strip "_public.pem"
        elif p.name.endswith("_address.txt"):
            names.add(p.name[:-12])  # strip "_address.txt"

    if not names:
        print("⚠️ No wallets detected in this folder.")
        print("Tip: Run `python wallet.py generate --name mywallet` to create one.")
        return

    print("\nWallets found:")
    for name in sorted(names, key=str.lower):
        addr = ensure_address_for_name(name)
        short_addr = (addr[:40] + "...") if addr else "(no address)"
        has_pub = "✓" if pubkey_path(name).exists() else "✗"
        has_priv = "✓" if privkey_path(name).exists() else "✗"
        # Detect if private key appears encrypted by looking for PROC TYPE header
        enc_status = "?"  # unknown by default
        try:
            if privkey_path(name).exists():
                txt = privkey_path(name).read_text(errors="ignore")
                enc_status = "enc" if "ENCRYPTED" in txt or "Proc-Type: 4,ENCRYPTED" in txt else "plain"
        except Exception:
            enc_status = "?"
        print(f"- {name:<16} | address: {short_addr} | pub:{has_pub} priv:{has_priv} ({enc_status})")

def cmd_delete(name: str, force: bool):
    print(f">>> delete() called with name={name}")
    files = [pubkey_path(name), privkey_path(name), address_path(name)]
    existing = [p for p in files if p.exists()]

    if not existing:
        print(f"Nothing to delete for '{name}'. (No matching files found.)")
        return

    if not force:
        print("This will PERMANENTLY delete the following files:")
        for p in existing:
            print(f" - {p.name}")
        print("\nType the wallet name to confirm:", name)
        confirm = input("> ").strip()
        if confirm != name:
            print("Deletion cancelled.")
            return

    deleted_any = False
    for p in existing:
        try:
            p.unlink()
            print(f"Deleted {p.name}")
            deleted_any = True
        except Exception as e:
            print(f"⚠️ Could not delete {p.name}: {e}")

    if deleted_any:
        print("Done.")

def cmd_export(name: str):
    print(f">>> export() called with name={name}")
    # Ensure address exists (derive if needed)
    ensure_address_for_name(name)

    files = [pubkey_path(name), privkey_path(name), address_path(name)]
    existing = [p for p in files if p.exists()]

    if not existing:
        print(f"❌ No wallet files found for '{name}'. Nothing to export.")
        return

    zip_name = Path(f"{name}_wallet.zip")
    with zipfile.ZipFile(zip_name, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for p in existing:
            zf.write(p, arcname=p.name)
    print(f"Exported {len(existing)} file(s) to {zip_name.name}")
    print("Keep this ZIP SAFE (it may contain your PRIVATE KEY).")


# ---------- CLI ----------

def main():
    parser = argparse.ArgumentParser(description="Simple wallet utility")
    subparsers = parser.add_subparsers(dest="command", required=True)

    g = subparsers.add_parser("generate", help="Generate a new wallet")
    g.add_argument("--name", required=True, help="Wallet name (file prefix)")
    g.add_argument("--encrypt", action="store_true",
                   help="Encrypt the private key (you will be prompted for a passphrase)")
    g.add_argument("--password", default=None,
                   help="Provide passphrase non-interactively (not recommended). Implies --encrypt.")

    s = subparsers.add_parser("show", help="Show keys/address for a wallet")
    s.add_argument("--name", required=True, help="Wallet name (file prefix)")

    subparsers.add_parser("list", help="List all wallets in this folder")

    d = subparsers.add_parser("delete", help="Delete wallet files for a name")
    d.add_argument("--name", required=True, help="Wallet name (file prefix)")
    d.add_argument("--force", action="store_true", help="Skip confirmation prompt")

    e = subparsers.add_parser("export", help="Zip wallet files into <name>_wallet.zip")
    e.add_argument("--name", required=True, help="Wallet name (file prefix)")

    args = parser.parse_args()

    if args.command == "generate":
        encrypt = args.encrypt or (args.password is not None)
        cmd_generate(args.name, encrypt=encrypt, password=args.password)
    elif args.command == "show":
        cmd_show(args.name)
    elif args.command == "list":
        cmd_list()
    elif args.command == "delete":
        cmd_delete(args.name, args.force)
    elif args.command == "export":
        cmd_export(args.name)


if __name__ == "__main__":
    print(">>> wallet.py loaded")
    print(">>> __main__ guard ok")
    print(">>> entering main()")
    main()
