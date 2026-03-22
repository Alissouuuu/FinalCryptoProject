import socket
import struct
from crypto_utils import *
import os
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
import json

HOST = "127.0.0.1"
PORT = 5000

class SecureServer:

    def __init__(self):
        self.ph = PasswordHasher()
        self.users_file = "users.json"

        if not os.path.exists(self.users_file):
            self._create_default_user()

        if os.path.exists("server_private_key.pem"):
            with open("server_private_key.pem", "rb") as f:
                self.signing_private = serialization.load_pem_private_key(
                    f.read(),
                    password=None
                )
            self.signing_public = self.signing_private.public_key()

        else:
            self.signing_private, self.signing_public = generate_signing_keypair()

            with open("server_private_key.pem", "wb") as f:
                f.write(
                    self.signing_private.private_bytes(
                        encoding=serialization.Encoding.PEM,
                        format=serialization.PrivateFormat.PKCS8,
                        encryption_algorithm=serialization.NoEncryption()
                    )
                )

        print("Server public key:")
        print(serialize_public_key(self.signing_public).hex())

    def start(self):

        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind((HOST, PORT))
            s.listen()
            print("Server listening ...")

            conn, addr = s.accept()
            with conn:
                print("Connetion from", addr)

                # ---- HANDSHAKE ----

                # Recieve ClientHello
                client_nonce = conn.recv(16)
                client_dh_pub_bytes = conn.recv(32)

                # Generate ServerHello
                server_nonce = os.urandom(16)

                dh_private, dh_public = generate_dh_keypair()
                dh_public_bytes = serialize_public_key(dh_public)

                message_to_sign = (
                    client_nonce +
                    server_nonce +
                    client_dh_pub_bytes +
                    dh_public_bytes
                )

                signature = sign_message(self.signing_private, message_to_sign)

                # Send ServerHello
                conn.sendall(server_nonce)
                conn.sendall(dh_public_bytes)
                conn.sendall(signature)

                # Compute session key
                shared_secret = compute_shared_secret(
                    dh_private,
                    client_dh_pub_bytes
                )

                session_key = derive_session_key(
                    shared_secret,
                    client_nonce + server_nonce
                )

                print("Session key etablished")

                channel = SecureChannel(session_key)

                # ---- USER AUTHENTIFICATION ----

                max_attempts = 3
                attempts = 0
                authenticated = False

                while attempts < max_attempts:

                    # Recieve login
                    data = conn.recv(4)
                    length = struct.unpack(">I", data)[0]

                    nonce = conn.recv(12)
                    ciphertext = conn.recv(length)

                    plaintext = channel.receive(nonce, ciphertext)

                    credentials = plaintext.decode().split(":")
                    username = credentials[0]
                    password = credentials[1]

                    if self.verify_user(username, password):
                        response = b"AUTH_SUCCESS"
                        authenticated = True
                    else:
                        response = b"AUTH_FAILED"
                        attempts += 1

                    nonce2, ciphertext2 = channel.send(response)

                    conn.sendall(struct.pack(">I", len(ciphertext2)))
                    conn.sendall(nonce2)
                    conn.sendall(ciphertext2)

                    if authenticated:
                        break

                if not authenticated:
                    print("Authentification failed")
                    return

                print("User authenified")

                # ---- DATA PHASE ----

                while True:

                    # Receive message lenght
                    data = conn.recv(4)
                    if not data:
                        break

                    length = struct.unpack(">I", data)[0]

                    nonce = conn.recv(12)
                    ciphertext = conn.recv(length)

                    plaintext = channel.receive(nonce, ciphertext)

                    print("Client:", plaintext.decode())

                    # Answer
                    response = f"Recieved: {plaintext.decode()}".encode()

                    nonce2, ciphertext2 = channel.send(response)

                    conn.sendall(struct.pack(">I", len(ciphertext2)))
                    conn.sendall(nonce2)
                    conn.sendall(ciphertext2)

    def _create_default_user(self):
        print("Creation default user ...")

        username = "admin"
        password = "password123"

        hashed = self.ph.hash(password)

        users = {
            username: hashed
        }

        with open(self.users_file, "w") as f:
            json.dump(users, f)

        print("Default user created :")
        print("username: admin")
        print("password: password123")

    def verify_user(self, username, password):

        with open(self.users_file, "r") as f:
            users = json.load(f)

        if username not in users:
            return False

        try:
            self.ph.verify(users[username], password)
            return True
        except VerifyMismatchError:
            return False       


if __name__ == "__main__":
    server = SecureServer()
    server.start()

