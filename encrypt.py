import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
import hashlib

hashPepper = "_BorsMentaf1ng"
hashPepper2 = "0H4Ch1cKnV0Ln3k."

def pkgToHash(pkg: str) -> str:
    l = len(pkg)
    manyHash: bytes = f'{l}_{pkg}{pkg}{hashPepper2}-{l * l}'.encode('utf-8')

    for _ in range(64_000):
        manyHash = hashlib.sha256(manyHash).digest()

    hex = manyHash.hex()

    return hashlib.sha256((pkg + hashPepper + hex).encode('utf-8')).hexdigest()

def derive_key(password: str, salt: bytes) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=500_000
    )
    return kdf.derive(password.encode('utf-8'))

def encrypt(plaintext: bytes, key: bytes) -> tuple[bytes, bytes]:
    nonce = os.urandom(12)
    aesgcm = AESGCM(key)
    
    ciphertext = aesgcm.encrypt(nonce, plaintext, None)
    return nonce, ciphertext

def decrypt(ciphertext: bytes, key: bytes, nonce: bytes) -> bytes:
    aesgcm = AESGCM(key)
    return aesgcm.decrypt(nonce, ciphertext, None)

path = input('Filepath: ')
nameHash = pkgToHash(input('Name: '))
passkey = input('Passkey: ')

salt = os.urandom(16)

plain: bytes

with open(path, 'rb') as f:
    plain = f.read()

key = derive_key(passkey, salt)
nonce, encrypted_data = encrypt(plain, key)

fpath = 'src/' + nameHash + '.sec'
with open(fpath, 'wb') as f:
    f.write(salt)
    f.write(nonce)
    f.write(encrypted_data)

print("Filepath: " + fpath)
print(f"Done")

#decrypted_message = decrypt(encrypted_data, key, nonce)
#print(f"Decrypted: {decrypted_message.decode('utf-8')}")