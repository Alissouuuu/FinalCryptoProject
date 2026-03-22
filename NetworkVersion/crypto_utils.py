import os
from cryptography.hazmat.primitives.asymmetric import x25519, ed25519
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import serialization

# Diffie-Hellman
def generate_dh_keypair():
    private_key = x25519.X25519PrivateKey.generate()
    public_key = private_key.public_key()
    return private_key, public_key


def compute_shared_secret(private_key, peer_public_bytes):
    peer_public_key = x25519.X25519PublicKey.from_public_bytes(peer_public_bytes)
    return private_key.exchange(peer_public_key)

# Server signature (Ed25519)
def generate_signing_keypair():
    private_key = ed25519.Ed25519PrivateKey.generate()
    public_key = private_key.public_key()
    return private_key, public_key


def sign_message(private_key, message):
    return private_key.sign(message)


def verify_signature(public_key, signature, message):
    public_key.verify(signature, message)

# HKDF 
def derive_session_key(shared_secret, salt):
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        info=b"secure-remote-access",
    )
    return hkdf.derive(shared_secret)

# AEAD
def encrypt(key, plaintext, associated_data=b""):
    aesgcm = AESGCM(key)
    nonce = os.urandom(12)
    ciphertext = aesgcm.encrypt(nonce, plaintext, associated_data)
    return nonce, ciphertext


def decrypt(key, nonce, ciphertext, associated_data=b""):
    aesgcm = AESGCM(key)
    return aesgcm.decrypt(nonce, ciphertext, associated_data)

# Public keys steralization
def serialize_public_key(public_key):
    return public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw
    )


def load_ed25519_public_key(public_bytes):
    return ed25519.Ed25519PublicKey.from_public_bytes(public_bytes)

import struct

class SecureChannel:

    def __init__(self, session_key):
        self.key = session_key
        self.send_seq = 0
        self.recv_seq = 0
        self.aesgcm = AESGCM(session_key)

    def _build_nonce(self, seq):
        # nonce = 12 bytes
        return seq.to_bytes(12, 'big')

    def send(self, plaintext):

        nonce = self._build_nonce(self.send_seq)
        aad = struct.pack(">Q", self.send_seq)

        ciphertext = self.aesgcm.encrypt(
            nonce,
            plaintext,
            aad
        )

        self.send_seq += 1

        return nonce, ciphertext

    def receive(self, nonce, ciphertext):

        aad = struct.pack(">Q", self.recv_seq)

        plaintext = self.aesgcm.decrypt(
            nonce,
            ciphertext,
            aad
        )

        self.recv_seq += 1

        return plaintext