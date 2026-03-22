import socket
import os
import struct
from crypto_utils import *

HOST = "127.0.0.1"
PORT = 5000


def start_client(server_public_key):

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.connect((HOST, PORT))

        # ---- HANDSHAKE ----

        client_nonce = os.urandom(16)

        dh_private, dh_public = generate_dh_keypair()
        dh_public_bytes = serialize_public_key(dh_public)

        # Send ClientHello
        s.sendall(client_nonce)
        s.sendall(dh_public_bytes)

        # Receive ServerHello
        server_nonce = s.recv(16)
        server_dh_pub_bytes = s.recv(32)
        signature = s.recv(64)

        # Verify signature
        message = (
            client_nonce +
            server_nonce +
            dh_public_bytes +
            server_dh_pub_bytes
        )

        verify_signature(server_public_key, signature, message)

        print("Server signature validated")

        # Compute key session
        shared_secret = compute_shared_secret(
            dh_private,
            server_dh_pub_bytes
        )

        session_key = derive_session_key(
            shared_secret,
            client_nonce + server_nonce
        )

        print("Session key etablished")

        channel = SecureChannel(session_key)

        # ---- LOGIN ----

        while True:

            username = input("Username: ")
            password = input("Password: ")

            credentials = f"{username}:{password}".encode()

            nonce, ciphertext = channel.send(credentials)

            s.sendall(struct.pack(">I", len(ciphertext)))
            s.sendall(nonce)
            s.sendall(ciphertext)

            # Recieve réponse
            length = struct.unpack(">I", s.recv(4))[0]
            nonce2 = s.recv(12)
            ciphertext2 = s.recv(length)

            response = channel.receive(nonce2, ciphertext2)

            if response == b"AUTH_SUCCESS":
                print("Authentification succeded")
                break
            else:
                print("Authentification failed")

        # ---- DATA PHASE ----

        while True:
            msg = input("Message to send : ").encode()

            nonce, ciphertext = channel.send(msg)

            s.sendall(struct.pack(">I", len(ciphertext)))
            s.sendall(nonce)
            s.sendall(ciphertext)

            # Reception answer
            length = struct.unpack(">I", s.recv(4))[0]
            nonce2 = s.recv(12)
            ciphertext2 = s.recv(length)

            plaintext = channel.receive(nonce2, ciphertext2)

            print("Server:", plaintext.decode())

if __name__ == "__main__":

    server_pub_hex = input("Enter server public key : ")
    server_public_key = load_ed25519_public_key(
        bytes.fromhex(server_pub_hex)
    )

    start_client(server_public_key)