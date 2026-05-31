import base64
import hashlib
import os

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def _b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("utf-8")


def _b64d(data_b64: str) -> bytes:
    return base64.b64decode(data_b64)


def _derive_key_scrypt(passphrase: str, salt: bytes) -> bytes:
    kdf = Scrypt(salt=salt, length=32, n=2**14, r=8, p=1)
    return kdf.derive(passphrase.encode("utf-8"))


def encrypt_aes_gcm(plaintext: str, passphrase: str) -> tuple[str, str, str]:
    salt = os.urandom(16)
    key = _derive_key_scrypt(passphrase, salt)
    aesgcm = AESGCM(key)
    nonce = os.urandom(12)
    ciphertext = aesgcm.encrypt(nonce, plaintext.encode("utf-8"), None)
    return _b64e(ciphertext), _b64e(nonce), _b64e(salt)


def decrypt_aes_gcm(ciphertext_b64: str, nonce_b64: str, salt_b64: str, passphrase: str) -> str:
    salt = _b64d(salt_b64)
    key = _derive_key_scrypt(passphrase, salt)
    aesgcm = AESGCM(key)
    ciphertext = _b64d(ciphertext_b64)
    nonce = _b64d(nonce_b64)
    plaintext = aesgcm.decrypt(nonce, ciphertext, None)
    return plaintext.decode("utf-8")


def generate_rsa_keypair_pem() -> tuple[str, str]:
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    public_key = private_key.public_key()

    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("utf-8")
    public_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")
    return private_pem, public_pem


def _load_private_key(private_key_pem: str):
    return serialization.load_pem_private_key(private_key_pem.encode("utf-8"), password=None)


def _load_public_key(public_key_pem: str):
    return serialization.load_pem_public_key(public_key_pem.encode("utf-8"))


def sign_message(message: str, private_key_pem: str) -> str:
    private_key = _load_private_key(private_key_pem)
    signature = private_key.sign(
        message.encode("utf-8"),
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
        hashes.SHA256(),
    )
    return _b64e(signature)


def verify_signature(message: str, signature_b64: str, public_key_pem: str) -> bool:
    public_key = _load_public_key(public_key_pem)
    signature = _b64d(signature_b64)
    try:
        public_key.verify(
            signature,
            message.encode("utf-8"),
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256(),
        )
        return True
    except Exception:
        return False


def encrypt_data_key_for_owner(data_key: bytes, owner_public_key_pem: str) -> str:
    public_key = _load_public_key(owner_public_key_pem)
    encrypted_key = public_key.encrypt(
        data_key,
        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
    )
    return _b64e(encrypted_key)


def decrypt_data_key_for_owner(encrypted_key_b64: str, owner_private_key_pem: str) -> bytes:
    private_key = _load_private_key(owner_private_key_pem)
    return private_key.decrypt(
        _b64d(encrypted_key_b64),
        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
    )


def encrypt_with_raw_aes_key(plaintext: str, aes_key: bytes) -> tuple[str, str]:
    aesgcm = AESGCM(aes_key)
    nonce = os.urandom(12)
    ciphertext = aesgcm.encrypt(nonce, plaintext.encode("utf-8"), None)
    return _b64e(ciphertext), _b64e(nonce)


def decrypt_with_raw_aes_key(ciphertext_b64: str, nonce_b64: str, aes_key: bytes) -> str:
    aesgcm = AESGCM(aes_key)
    plaintext = aesgcm.decrypt(_b64d(nonce_b64), _b64d(ciphertext_b64), None)
    return plaintext.decode("utf-8")


APP_PRIVATE_KEY_PEM, APP_PUBLIC_KEY_PEM = generate_rsa_keypair_pem()


def export_public_key_pem() -> str:
    return APP_PUBLIC_KEY_PEM


def sha256_hex(data: str) -> str:
    return hashlib.sha256(data.encode("utf-8")).hexdigest()
