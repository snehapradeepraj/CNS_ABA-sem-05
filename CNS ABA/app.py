"""CryptoLab: Hybrid Cryptography-Based Secure Messaging Playground.

Educational Flask backend using the Python `cryptography` library to perform
real RSA-2048 (OAEP + PSS), AES-256-GCM, and SHA-256 operations.
"""

from __future__ import annotations

import base64
import os
import threading
import time
from typing import Any

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa, utils
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from flask import Flask, jsonify, render_template, request

app = Flask(__name__)

# In-memory key store for local educational demo mode (no database required).
_STATE_LOCK = threading.Lock()
_KEY_SIZE_BITS = 2048
_AES_KEY_BITS = 256
_GCM_NONCE_BYTES = 12
_GCM_TAG_BYTES = 16


def _generate_rsa_keypair() -> tuple[rsa.RSAPrivateKey, rsa.RSAPublicKey]:
    """Generate a fresh 2048-bit RSA keypair."""
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=_KEY_SIZE_BITS,
    )
    return private_key, private_key.public_key()


def _serialize_keys(
    private_key: rsa.RSAPrivateKey, public_key: rsa.RSAPublicKey
) -> dict[str, str]:
    """Return PEM-encoded public and private keys for demo inspection."""
    public_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")

    # Educational demo mode only: private keys are exposed to the UI for inspection.
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("utf-8")

    return {
        "public_pem": public_pem,
        "private_pem": private_pem,
    }


def _init_demo_keys() -> dict[str, Any]:
    """Create fresh Alice and Bob RSA-2048 keypairs."""
    alice_priv, alice_pub = _generate_rsa_keypair()
    bob_priv, bob_pub = _generate_rsa_keypair()
    return {
        "alice_private": alice_priv,
        "alice_public": alice_pub,
        "bob_private": bob_priv,
        "bob_public": bob_pub,
        "alice_pem": _serialize_keys(alice_priv, alice_pub),
        "bob_pem": _serialize_keys(bob_priv, bob_pub),
    }


_DEMO_KEYS = _init_demo_keys()


def _sha256_digest(data: bytes) -> bytes:
    """Compute raw SHA-256 digest bytes."""
    digest = hashes.Hash(hashes.SHA256())
    digest.update(data)
    return digest.finalize()


def _b64(data: bytes) -> str:
    """Encode bytes as standard UTF-8 base64 string."""
    return base64.b64encode(data).decode("ascii")


def _parse_hex_field(payload: dict[str, Any], field: str) -> bytes:
    """Parse a required hex string field from JSON payload."""
    raw = payload.get(field)
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError(f"Missing or empty '{field}'.")
    cleaned = "".join(raw.split())
    try:
        return bytes.fromhex(cleaned)
    except ValueError as exc:
        raise ValueError(f"Invalid hexadecimal format in '{field}'.") from exc


def _flip_first_bit_hex(hex_str: str) -> tuple[str, str]:
    """Flip the least-significant bit of the first byte in a hex string."""
    raw = bytearray(bytes.fromhex("".join(hex_str.split())))
    if not raw:
        raise ValueError("Cannot flip a bit in an empty byte sequence.")
    before = raw[0]
    raw[0] ^= 0x01
    after = raw[0]
    diff = f"Byte 0 modified: 0x{before:02x} -> 0x{after:02x} (LSB bit flipped)"
    return bytes(raw).hex(), diff


@app.get("/")
def index():
    """Serve the CryptoLab single-page dashboard."""
    return render_template("index.html")


@app.get("/api/keys")
def get_keys():
    """Return Alice and Bob's current RSA-2048 PEM keys for demo inspection."""
    with _STATE_LOCK:
        return jsonify(
            {
                "alice": _DEMO_KEYS["alice_pem"],
                "bob": _DEMO_KEYS["bob_pem"],
                "key_size_bits": _KEY_SIZE_BITS,
                "demo_mode": True,
            }
        )


@app.post("/api/reset")
def reset_demo():
    """Regenerate fresh RSA-2048 keypairs for Alice and Bob and reset state."""
    global _DEMO_KEYS
    with _STATE_LOCK:
        _DEMO_KEYS = _init_demo_keys()
        return jsonify(
            {
                "status": "reset",
                "alice": _DEMO_KEYS["alice_pem"],
                "bob": _DEMO_KEYS["bob_pem"],
                "key_size_bits": _KEY_SIZE_BITS,
            }
        )


@app.post("/api/encrypt")
def encrypt_message():
    """Perform real hybrid encryption: SHA-256 + RSA-PSS + AES-256-GCM + RSA-OAEP."""
    data = request.get_json(silent=True) or {}
    message = data.get("message")
    if not isinstance(message, str) or not message.strip():
        return jsonify({"error": "Please enter a non-empty message to encrypt."}), 400

    t0 = time.perf_counter()
    plaintext_bytes = message.encode("utf-8")

    with _STATE_LOCK:
        alice_private: rsa.RSAPrivateKey = _DEMO_KEYS["alice_private"]
        bob_public: rsa.RSAPublicKey = _DEMO_KEYS["bob_public"]

    # Step 2: SHA-256 hash of plaintext
    msg_hash_bytes = _sha256_digest(plaintext_bytes)

    # Step 3: Digital signature using Alice's RSA private key (RSA-PSS + SHA-256)
    signature_bytes = alice_private.sign(
        msg_hash_bytes,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH,
        ),
        utils.Prehashed(hashes.SHA256()),
    )

    # Step 4: AES-256-GCM authenticated encryption
    aes_key = AESGCM.generate_key(bit_length=_AES_KEY_BITS)
    nonce = os.urandom(_GCM_NONCE_BYTES)
    aesgcm = AESGCM(aes_key)
    ciphertext_with_tag = aesgcm.encrypt(nonce, plaintext_bytes, None)
    ciphertext_only = ciphertext_with_tag[:-_GCM_TAG_BYTES]
    gcm_tag = ciphertext_with_tag[-_GCM_TAG_BYTES:]

    # Step 5: RSA-OAEP encryption of the AES session key with Bob's RSA public key
    encrypted_aes_key = bob_public.encrypt(
        aes_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )

    elapsed_ms = round((time.perf_counter() - t0) * 1000, 2)

    return jsonify(
        {
            "plaintext": message,
            "plaintext_bytes": len(plaintext_bytes),
            "sha256_hex": msg_hash_bytes.hex(),
            "signature_hex": signature_bytes.hex(),
            "signature_b64": _b64(signature_bytes),
            "aes_key_hex": aes_key.hex(),
            "nonce_hex": nonce.hex(),
            "ciphertext_hex": ciphertext_with_tag.hex(),
            "ciphertext_b64": _b64(ciphertext_with_tag),
            "ciphertext_only_hex": ciphertext_only.hex(),
            "gcm_tag_hex": gcm_tag.hex(),
            "encrypted_aes_key_hex": encrypted_aes_key.hex(),
            "encrypted_aes_key_b64": _b64(encrypted_aes_key),
            "algorithms": {
                "hash": "SHA-256",
                "signature": "RSA-2048-PSS (MGF1-SHA256)",
                "symmetric": "AES-256-GCM (96-bit nonce, 128-bit tag)",
                "key_exchange": "RSA-2048-OAEP (MGF1-SHA256)",
            },
            "elapsed_ms": elapsed_ms,
        }
    )


@app.post("/api/tamper")
def simulate_tamper():
    """Apply real byte/cryptographic tampering to an intercepted packet."""
    data = request.get_json(silent=True) or {}
    mode = data.get("mode", "flip_bit")

    try:
        ciphertext_hex = _parse_hex_field(data, "ciphertext_hex").hex()
        nonce_hex = _parse_hex_field(data, "nonce_hex").hex()
        encrypted_aes_key_hex = _parse_hex_field(data, "encrypted_aes_key_hex").hex()
        signature_hex = _parse_hex_field(data, "signature_hex").hex()
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400

    tamper_summary = ""

    if mode == "flip_bit":
        ciphertext_hex, tamper_summary = _flip_first_bit_hex(ciphertext_hex)
    elif mode == "modify_signature":
        signature_hex, tamper_summary = _flip_first_bit_hex(signature_hex)
    elif mode == "forge_message":
        forged_text = data.get("forged_message") or "URGENT: Transfer $5,000 to Eve immediately."
        if not isinstance(forged_text, str) or not forged_text.strip():
            return jsonify({"error": "Forged message cannot be empty."}), 400
        with _STATE_LOCK:
            bob_public: rsa.RSAPublicKey = _DEMO_KEYS["bob_public"]
        forged_aes_key = AESGCM.generate_key(bit_length=_AES_KEY_BITS)
        forged_nonce = os.urandom(_GCM_NONCE_BYTES)
        forged_ct = AESGCM(forged_aes_key).encrypt(
            forged_nonce, forged_text.encode("utf-8"), None
        )
        forged_enc_key = bob_public.encrypt(
            forged_aes_key,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )
        ciphertext_hex = forged_ct.hex()
        nonce_hex = forged_nonce.hex()
        encrypted_aes_key_hex = forged_enc_key.hex()
        tamper_summary = (
            f'Attacker replaced ciphertext & AES key with forged payload ("{forged_text}") '
            "while keeping Alice's original signature."
        )
    elif mode == "custom":
        try:
            custom_ct = _parse_hex_field(data, "custom_ciphertext_hex").hex()
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        if custom_ct == ciphertext_hex:
            return jsonify(
                {"error": "Ciphertext is unchanged. Modify at least one hex byte to simulate tampering."}
            ), 400
        ciphertext_hex = custom_ct
        tamper_summary = "Ciphertext bytes manually altered in transit."
    else:
        return jsonify({"error": f"Unknown tampering mode: {mode}"}), 400

    return jsonify(
        {
            "ciphertext_hex": ciphertext_hex,
            "ciphertext_b64": _b64(bytes.fromhex(ciphertext_hex)),
            "nonce_hex": nonce_hex,
            "encrypted_aes_key_hex": encrypted_aes_key_hex,
            "encrypted_aes_key_b64": _b64(bytes.fromhex(encrypted_aes_key_hex)),
            "signature_hex": signature_hex,
            "signature_b64": _b64(bytes.fromhex(signature_hex)),
            "mode": mode,
            "tamper_summary": tamper_summary,
        }
    )


@app.post("/api/decrypt")
def decrypt_and_verify():
    """Perform real Bob-side decryption and signature verification step by step."""
    data = request.get_json(silent=True) or {}
    t0 = time.perf_counter()

    try:
        encrypted_aes_key = _parse_hex_field(data, "encrypted_aes_key_hex")
        nonce = _parse_hex_field(data, "nonce_hex")
        ciphertext_with_tag = _parse_hex_field(data, "ciphertext_hex")
        signature = _parse_hex_field(data, "signature_hex")
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400

    with _STATE_LOCK:
        bob_private: rsa.RSAPrivateKey = _DEMO_KEYS["bob_private"]
        alice_public: rsa.RSAPublicKey = _DEMO_KEYS["alice_public"]

    steps: dict[str, Any] = {
        "receive": {
            "ok": True,
            "detail": f"Received {len(ciphertext_with_tag)} B ciphertext, {len(encrypted_aes_key)} B wrapped key, {len(signature)} B signature.",
        },
        "rsa_decrypt": {"ok": False, "detail": "", "aes_key_hex": None},
        "aes_decrypt": {"ok": False, "detail": ""},
        "verify_signature": {"ok": False, "detail": "", "computed_hash_hex": None},
    }

    # Step 2: Decrypt AES session key using Bob's RSA private key
    try:
        aes_key = bob_private.decrypt(
            encrypted_aes_key,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )
        steps["rsa_decrypt"] = {
            "ok": True,
            "detail": "Bob decrypted the 256-bit AES session key using RSA-OAEP.",
            "aes_key_hex": aes_key.hex(),
        }
    except ValueError:
        elapsed_ms = round((time.perf_counter() - t0) * 1000, 2)
        steps["rsa_decrypt"] = {
            "ok": False,
            "detail": "RSA-OAEP key unwrapping failed: wrapped AES key was corrupted.",
            "aes_key_hex": None,
        }
        return jsonify(
            {
                "verified": False,
                "status_message": "Verification Failed — Message Tampered",
                "failure_stage": "rsa_decrypt",
                "failure_reason": "RSA-OAEP decryption failed (encrypted session key modified).",
                "plaintext": None,
                "steps": steps,
                "elapsed_ms": elapsed_ms,
            }
        )

    # Step 3: Decrypt ciphertext using AES-256-GCM (verifies GCM authentication tag)
    try:
        if len(nonce) != _GCM_NONCE_BYTES:
            raise InvalidTag("Invalid GCM nonce length.")
        plaintext_bytes = AESGCM(aes_key).decrypt(nonce, ciphertext_with_tag, None)
        plaintext = plaintext_bytes.decode("utf-8")
        steps["aes_decrypt"] = {
            "ok": True,
            "detail": "AES-256-GCM tag valid. Ciphertext decrypted in memory (awaiting signature check).",
        }
    except (InvalidTag, UnicodeDecodeError, ValueError):
        elapsed_ms = round((time.perf_counter() - t0) * 1000, 2)
        steps["aes_decrypt"] = {
            "ok": False,
            "detail": "AES-256-GCM authentication tag mismatch (InvalidTag). Ciphertext or nonce was altered!",
        }
        steps["verify_signature"] = {
            "ok": False,
            "detail": "Aborted — ciphertext failed AEAD integrity verification.",
            "computed_hash_hex": None,
        }
        return jsonify(
            {
                "verified": False,
                "status_message": "Verification Failed — Message Tampered",
                "failure_stage": "aes_decrypt",
                "failure_reason": "AES-256-GCM authentication tag mismatch (ciphertext tampered).",
                "plaintext": None,
                "steps": steps,
                "elapsed_ms": elapsed_ms,
            }
        )

    # Step 4: Hash decrypted message and verify Alice's RSA-PSS digital signature
    computed_hash = _sha256_digest(plaintext_bytes)
    try:
        alice_public.verify(
            signature,
            computed_hash,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH,
            ),
            utils.Prehashed(hashes.SHA256()),
        )
        steps["verify_signature"] = {
            "ok": True,
            "detail": "SHA-256 digest matches Alice's RSA-PSS signature.",
            "computed_hash_hex": computed_hash.hex(),
        }
    except InvalidSignature:
        elapsed_ms = round((time.perf_counter() - t0) * 1000, 2)
        steps["verify_signature"] = {
            "ok": False,
            "detail": "RSA-PSS signature verification failed! Message authenticity cannot be guaranteed.",
            "computed_hash_hex": computed_hash.hex(),
        }
        # Never expose the plaintext if signature verification fails.
        return jsonify(
            {
                "verified": False,
                "status_message": "Verification Failed — Message Tampered",
                "failure_stage": "verify_signature",
                "failure_reason": "RSA-PSS digital signature verification failed (message not authentic).",
                "plaintext": None,
                "steps": steps,
                "elapsed_ms": elapsed_ms,
            }
        )

    elapsed_ms = round((time.perf_counter() - t0) * 1000, 2)
    return jsonify(
        {
            "verified": True,
            "status_message": "Signature Verified — Message Authentic",
            "failure_stage": None,
            "failure_reason": None,
            "plaintext": plaintext,
            "steps": steps,
            "elapsed_ms": elapsed_ms,
        }
    )


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)
