from crypto_utils import *
from server import Server
import os

# Server simulation
server = Server()

# ClientHello
client_nonce = os.urandom(16)
client_dh_private, client_dh_public = generate_dh_keypair()
client_dh_pub_bytes = serialize_public_key(client_dh_public)

# Send to server 
server_nonce, server_dh_pub_bytes, signature = server.handle_client_hello(
    client_nonce,
    client_dh_pub_bytes
)

# Verify server signature
server_public_key = server.signing_public

message = (
    client_nonce +
    server_nonce +
    client_dh_pub_bytes +
    server_dh_pub_bytes
)

verify_signature(server_public_key, signature, message)

print("Server signature valitated")

# Compute shared secret
shared_secret = compute_shared_secret(
    client_dh_private,
    server_dh_pub_bytes
)

session_key = derive_session_key(
    shared_secret,
    client_nonce + server_nonce
)

print("Session key etablished")

from crypto_utils import SecureChannel

# Creatre secured channel for client
client_channel = SecureChannel(session_key)

# Server compute the same key
server_shared_secret = compute_shared_secret(
    server.dh_private,
    client_dh_pub_bytes
)

server_session_key = derive_session_key(
    server_shared_secret,
    client_nonce + server_nonce
)

server_channel = SecureChannel(server_session_key)

# Send test Client -> Server
nonce, ciphertext = client_channel.send(b"Hello secure world!")

plaintext = server_channel.receive(nonce, ciphertext)

print("Server recieved :", plaintext)

# Return test Server -> Client
nonce2, ciphertext2 = server_channel.send(b"Message received")

plaintext2 = client_channel.receive(nonce2, ciphertext2)

print("Client received :", plaintext2)