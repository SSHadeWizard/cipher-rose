from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import hashes
ec.ECDSA(hashes.SHA256())
