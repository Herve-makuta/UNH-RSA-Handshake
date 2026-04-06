import os
import sys
import base64
import uuid
import time

import requests
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

SERVER_URL = os.environ.get("SERVER_URL", "http://rsa-server:5000")
CLIENT_ID = os.environ.get("CLIENT_ID", f"client-{uuid.uuid4().hex[:8]}")

# ---------------------------------------------------------------------------
# Crypto helpers
# ---------------------------------------------------------------------------

def fetch_public_key() -> object:
    url = f"{SERVER_URL}/public-key"
    print(f"[*] Récupération de la clé publique depuis {url}…")
    resp = requests.get(url, timeout=10)
    resp.raise_for_status()
    pub_key = serialization.load_pem_public_key(resp.content)
    print("[+] Clé publique RSA récupérée avec succès.")
    return pub_key


def generate_aes_key() -> bytes:
    key = AESGCM.generate_key(bit_length=256)
    print("[+] Clé AES-256 générée.")
    return key


def encrypt_aes_key(pub_key, aes_key: bytes) -> str:
    encrypted = pub_key.encrypt(
        aes_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
    return base64.b64encode(encrypted).decode()


def perform_handshake(encrypted_key_b64: str) -> str:
    url = f"{SERVER_URL}/handshake"
    print(f"[*] Handshake en cours ({url})…")
    resp = requests.post(
        url,
        json={"client_id": CLIENT_ID, "encrypted_session_key": encrypted_key_b64},
        timeout=10,
    )
    resp.raise_for_status()
    data = resp.json()
    session_id = data["session_id"]
    print(f"[+] Handshake réussi – session : {session_id}")
    return session_id


def encrypt_message(aes_key: bytes, plaintext: str) -> tuple[str, dict]:
    """Chiffre un message avec AES-256-GCM et retourne (Base64, détails_debug)."""
    aesgcm = AESGCM(aes_key)
    iv = os.urandom(12)
    ciphertext_and_tag = aesgcm.encrypt(iv, plaintext.encode("utf-8"), None)
    
    # Séparer ciphertext et tag pour le debug
    ciphertext = ciphertext_and_tag[:-16]  # Tout sauf les 16 derniers octets (tag)
    tag = ciphertext_and_tag[-16:]         # Les 16 derniers octets (tag)
    
    encrypted_b64 = base64.b64encode(iv + ciphertext_and_tag).decode()
    
    debug_info = {
        "iv_hex": iv.hex(),
        "ciphertext_hex": ciphertext.hex(),
        "tag_hex": tag.hex(),
        "total_b64": encrypted_b64
    }
    
    return encrypted_b64, debug_info


def send_message(session_id: str, aes_key: bytes, plaintext: str):
    print(f"\n🔓 Message en clair : '{plaintext}'")
    
    encrypted_body, debug_info = encrypt_message(aes_key, plaintext)
    
    print("🔒 Données chiffrées :")
    print(f"   • IV (12 octets)      : {debug_info['iv_hex']}")
    print(f"   • Ciphertext          : {debug_info['ciphertext_hex']}")
    print(f"   • Tag GCM (16 octets) : {debug_info['tag_hex']}")
    print(f"   • Total Base64        : {debug_info['total_b64'][:50]}{'...' if len(debug_info['total_b64']) > 50 else ''}")
    
    url = f"{SERVER_URL}/message"
    resp = requests.post(
        url,
        data=encrypted_body,
        headers={"X-Session-ID": session_id, "Content-Type": "application/octet-stream"},
        timeout=10,
    )
    if resp.status_code == 200:
        data = resp.json()
        print(f"[+] Serveur → {data.get('status')} | Écho : {data.get('echo')}")
    else:
        print(f"[!] Erreur {resp.status_code} : {resp.text}")

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def wait_for_server(max_retries: int = 30, delay: float = 2.0):
    """Attend que le serveur soit prêt."""
    for i in range(max_retries):
        try:
            resp = requests.get(f"{SERVER_URL}/health", timeout=3)
            if resp.status_code == 200:
                return
        except requests.ConnectionError:
            pass
        print(f"[…] Attente du serveur ({i + 1}/{max_retries})…")
        time.sleep(delay)
    print("[✗] Le serveur n'est pas joignable. Abandon.")
    sys.exit(1)


def main():
    print("=" * 60)
    print("  RSA / AES-256 Hybrid Encryption Client")
    print(f"  Client ID : {CLIENT_ID}")
    print("=" * 60)

    wait_for_server()

    pub_key = fetch_public_key()
    aes_key = generate_aes_key()
    encrypted_key_b64 = encrypt_aes_key(pub_key, aes_key)
    session_id = perform_handshake(encrypted_key_b64)

    print()
    print("[*] Envoi d'un message de test…")
    send_message(session_id, aes_key, "Hello from encrypted client! 🔐")

    print()
    print("─" * 60)
    print("  Mode interactif – tapez vos messages (Ctrl+C pour quitter)")
    print("─" * 60)

    try:
        while True:
            try:
                msg = input("\n📨 Message > ")
            except EOFError:
                break
            if not msg.strip():
                continue
            send_message(session_id, aes_key, msg)
    except KeyboardInterrupt:
        pass

    print("\n[*] Déconnexion. À bientôt !")


if __name__ == "__main__":
    main()
