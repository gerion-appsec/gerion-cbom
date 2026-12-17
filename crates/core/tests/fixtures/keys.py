from cryptography.hazmat.primitives.asymmetric import ec, rsa

ec.generate_private_key(ec.SECP384R1())
rsa.generate_private_key(65537, 2048)
