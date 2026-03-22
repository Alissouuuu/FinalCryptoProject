from crypto_utils import *

# DH test
priv1, pub1 = generate_dh_keypair()
priv2, pub2 = generate_dh_keypair()

secret1 = compute_shared_secret(priv1, serialize_public_key(pub2))
secret2 = compute_shared_secret(priv2, serialize_public_key(pub1))

print(secret1 == secret2)  # True