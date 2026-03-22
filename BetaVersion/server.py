from crypto_utils import *
import os

class Server:

    def __init__(self):
        self.signing_private, self.signing_public = generate_signing_keypair()

    def handle_client_hello(self, client_nonce, client_dh_pub_bytes):

        self.server_nonce = os.urandom(16)

        self.dh_private, dh_public = generate_dh_keypair()
        dh_public_bytes = serialize_public_key(dh_public)

        message_to_sign = (
            client_nonce +
            self.server_nonce +
            client_dh_pub_bytes +
            dh_public_bytes
        )

        signature = sign_message(self.signing_private, message_to_sign)

        return (
            self.server_nonce,
            dh_public_bytes,
            signature
        )