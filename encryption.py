from cryptography.fernet import Fernet
import os
import base64
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# Key file for the symmetric Fernet key
KEY_FILE = "secret.key"

def generate_key() -> bytes:
    key = Fernet.generate_key()
    with open(KEY_FILE, "wb") as f:
        f.write(key)
    return key

def load_key() -> bytes:
    if os.path.exists(KEY_FILE):
        with open(KEY_FILE, "rb") as f:
            return f.read()
    return generate_key()

def get_fernet() -> Fernet:
    key = load_key()
    return Fernet(key)

def encrypt_message(message: str) -> str:
    f = get_fernet()
    token = f.encrypt(message.encode())
    return token.decode()

def decrypt_message(token: str) -> str:
    f = get_fernet()
    try:
        data = f.decrypt(token.encode())
        return data.decode()
    except Exception:
        return ""


# ---------------- ECC helper (hybrid ECIES-like using ECDH + HKDF + AES-GCM) ----------------
CURVE = ec.SECP256R1()
EPHEMERAL_POINT_SIZE = 65  # uncompressed point for P-256 (0x04 + 32+32)

def generate_ecc_keypair():
    priv = ec.generate_private_key(CURVE)
    pub = priv.public_key()
    priv_pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_pem = pub.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return priv_pem, pub_pem

def encrypt_ecc(plaintext: str, recipient_pub_pem: bytes) -> str:
    # load recipient public key
    recipient_pub = serialization.load_pem_public_key(recipient_pub_pem)
    # ephemeral key
    eph_priv = ec.generate_private_key(CURVE)
    eph_pub = eph_priv.public_key()
    # ECDH
    shared = eph_priv.exchange(ec.ECDH(), recipient_pub)
    # derive symmetric key
    key = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"ecies").derive(shared)
    aesgcm = AESGCM(key)
    nonce = os.urandom(12)
    ct = aesgcm.encrypt(nonce, plaintext.encode(), None)
    # serialize ephemeral public in uncompressed point form
    eph_bytes = eph_pub.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
    data = eph_bytes + nonce + ct
    return base64.b64encode(data).decode()

def decrypt_ecc(token_b64: str, recipient_priv_pem: bytes) -> str:
    try:
        data = base64.b64decode(token_b64)
        eph_bytes = data[:EPHEMERAL_POINT_SIZE]
        nonce = data[EPHEMERAL_POINT_SIZE:EPHEMERAL_POINT_SIZE+12]
        ct = data[EPHEMERAL_POINT_SIZE+12:]
        priv = serialization.load_pem_private_key(recipient_priv_pem, password=None)
        eph_pub = ec.EllipticCurvePublicKey.from_encoded_point(CURVE, eph_bytes)
        shared = priv.exchange(ec.ECDH(), eph_pub)
        key = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"ecies").derive(shared)
        aesgcm = AESGCM(key)
        pt = aesgcm.decrypt(nonce, ct, None)
        return pt.decode()
    except Exception:
        return ""

