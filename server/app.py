import os
import time
import base64
import logging
from datetime import datetime

from flask import Flask, request, jsonify
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

app = Flask(__name__)

KEYS_DIR = os.environ.get("KEYS_DIR", "/keys")
PRIVATE_KEY_PATH = os.path.join(KEYS_DIR, "private.pem")
PUBLIC_KEY_PATH = os.path.join(KEYS_DIR, "public.pem")
SESSION_TTL = 3600  # 1 hour

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
logger = logging.getLogger("rsa-server")

sessions: dict[str, dict] = {}

# ---------------------------------------------------------------------------
# RSA key management
# ---------------------------------------------------------------------------

def load_or_generate_keys():
    if os.path.exists(PRIVATE_KEY_PATH) and os.path.exists(PUBLIC_KEY_PATH):
        logger.info("Chargement des clés RSA existantes depuis %s", KEYS_DIR)
        with open(PRIVATE_KEY_PATH, "rb") as f:
            private_key = serialization.load_pem_private_key(f.read(), password=None)
        with open(PUBLIC_KEY_PATH, "rb") as f:
            public_pem = f.read()
        return private_key, public_pem

    logger.info("Génération d'une nouvelle paire RSA-2048…")
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    os.makedirs(KEYS_DIR, exist_ok=True)
    with open(PRIVATE_KEY_PATH, "wb") as f:
        f.write(private_pem)
    with open(PUBLIC_KEY_PATH, "wb") as f:
        f.write(public_pem)

    logger.info("Clés RSA sauvegardées dans %s", KEYS_DIR)
    return private_key, public_pem


private_key, public_pem = load_or_generate_keys()

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def purge_expired_sessions():
    now = time.time()
    expired = [sid for sid, meta in sessions.items() if now - meta["created"] > SESSION_TTL]
    for sid in expired:
        del sessions[sid]
        logger.info("Session expirée supprimée : %s", sid)


def decrypt_aes_body(aes_key: bytes, raw: bytes) -> str:
    """Déchiffre un corps IV (12 octets) || ciphertext || tag (16 octets) avec AES-256-GCM."""
    iv = raw[:12]
    ciphertext_and_tag = raw[12:]
    aesgcm = AESGCM(aes_key)
    return aesgcm.decrypt(iv, ciphertext_and_tag, None).decode("utf-8")

# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------

@app.route("/public-key", methods=["GET"])
def get_public_key():
    logger.info("GET /public-key depuis %s", request.remote_addr)
    return public_pem.decode(), 200, {"Content-Type": "application/x-pem-file"}


@app.route("/handshake", methods=["POST"])
def handshake():
    data = request.get_json(silent=True)
    if not data or "client_id" not in data or "encrypted_session_key" not in data:
        logger.warning("Handshake invalide depuis %s – payload manquant", request.remote_addr)
        return jsonify({"error": "client_id et encrypted_session_key requis"}), 400

    client_id = data["client_id"]
    encrypted_b64 = data["encrypted_session_key"]

    try:
        encrypted_key = base64.b64decode(encrypted_b64)
        aes_key = private_key.decrypt(
            encrypted_key,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )
    except Exception as exc:
        logger.error("Échec déchiffrement clé session pour client %s : %s", client_id, exc)
        return jsonify({"error": "Impossible de déchiffrer la clé de session"}), 400

    session_id = f"{client_id}-{int(time.time() * 1000)}"
    sessions[session_id] = {"aes_key": aes_key, "client_id": client_id, "created": time.time()}
    logger.info("Handshake réussi – session %s créée pour client %s", session_id, client_id)

    return jsonify({"session_id": session_id, "status": "ok"}), 200


@app.route("/message", methods=["POST"])
def receive_message():
    purge_expired_sessions()

    session_id = request.headers.get("X-Session-ID")
    if not session_id or session_id not in sessions:
        logger.warning(
            "Accès non authentifié à /message depuis %s (X-Session-ID: %s)",
            request.remote_addr,
            session_id,
        )
        return jsonify({"error": "Session invalide ou expirée"}), 401

    session = sessions[session_id]
    try:
        raw = base64.b64decode(request.get_data())
        plaintext = decrypt_aes_body(session["aes_key"], raw)
    except Exception as exc:
        logger.error("Échec déchiffrement message (session %s) : %s", session_id, exc)
        return jsonify({"error": "Impossible de déchiffrer le message"}), 400

    logger.info(
        "Message reçu de %s (session %s) : %s",
        session["client_id"],
        session_id,
        plaintext,
    )
    return jsonify({"status": "Message reçu et déchiffré", "echo": plaintext}), 200


@app.route("/health", methods=["GET"])
def health():
    return jsonify({"status": "ok", "time": datetime.utcnow().isoformat()}), 200


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
