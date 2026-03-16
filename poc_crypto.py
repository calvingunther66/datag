"""
Log-Based Entropy (LBE) & N-Dimensional Vector Cryptography
Proof-of-Concept
"""

import os
import hashlib
import numpy as np

# =====================================================================
# MODULE 1: The Entropy Harvester
# =====================================================================
class EntropyHarvester:
    """
    Accesses local, dynamic system data to generate a cryptographic seed.
    """
    def __init__(self, log_path="/var/log/syslog"):
        self.log_path = log_path

    def harvest(self, max_bytes=4096):
        """
        Ingests log data, sanitizes it, and produces a SHA-256 determined integer seed.
        """
        raw_data = b""
        try:
            # Try grabbing the latest logs for real chaotic system data
            with open(self.log_path, 'rb') as f:
                f.seek(0, os.SEEK_END)
                file_size = f.tell()
                start_pos = max(0, file_size - max_bytes)
                f.seek(start_pos)
                raw_data = f.read(max_bytes)
        except Exception as e:
            # Fallback to simulated chaotic system entropy 
            print(f"[!] Could not read {self.log_path} ({e}). Using simulated chaotic data.")
            raw_data = os.urandom(max_bytes)
        
        # Sanitize: strip out null bytes and whitespace to consolidate pure entropy bits 
        sanitized = raw_data.replace(b'\x00', b'').strip()
        
        # Hash to create a cryptographically secure, dynamic seed
        digest = hashlib.sha256(sanitized).digest()
        seed_int = int.from_bytes(digest[:8], byteorder='little')
        
        return seed_int

# =====================================================================
# MODULE 2: N-Dimensional Vector Space Encoder
# =====================================================================
class VectorSpaceEncoder:
    """
    Encodes and decodes standard plaintext strings into N-dimensional vectors.
    """
    def __init__(self, n=100):
        self.n = n
        
    def encode(self, plaintext: str) -> np.ndarray:
        """
        Converts text into ASCII values and reshapes it into an array of N-dimensional vectors.
        Pads the end of the text with null bytes (0) to fit into the exact dimensional blocks.
        """
        ascii_values = [ord(char) for char in plaintext]
        
        # Calculate needed padding to form complete N-dimensional vectors
        remainder = len(ascii_values) % self.n
        if remainder != 0:
            padding_length = self.n - remainder
            ascii_values.extend([0] * padding_length)
            
        # Reshape the flat list into an (M, N) matrix where each row is an N-dimensional vector
        vectors = np.array(ascii_values, dtype=np.float64).reshape(-1, self.n)
        return vectors
        
    def decode(self, vectors: np.ndarray) -> str:
        """
        Takes raw vectors, flattens them, and constructs the string from ASCII values.
        Filters out the null padding to retrieve exact original plaintext.
        """
        flat_values = vectors.flatten()
        
        # Convert rounded float values back to characters, ignoring null (0) padding
        chars = [chr(int(round(val))) for val in flat_values if int(round(val)) > 0]
        return ''.join(chars)

# =====================================================================
# MODULE 3: Encryption & Decryption Engine
# =====================================================================
class NDimensionalCryptoEngine:
    """
    Inspired by Lattice-Based Cryptography. 
    Applies transformation matrices and bounded noise to scatter data.
    """
    def __init__(self, seed: int, n: int = 100):
        self.n = n
        
        # Initialize the PRNG driven entirely by the generated LBE seed
        self.prng = np.random.default_rng(seed)
        
        # -----------------------------------------------------
        # KEY GENERATION (Mathematical Transformations)
        # -----------------------------------------------------
        # Create a random Gaussian matrix
        random_matrix = self.prng.standard_normal((self.n, self.n))
        
        # We perform QR decomposition to extract an orthogonal matrix (Q).
        # In multi-dimensional space, orthogonal matrices act as perfect 
        # isometries (they preserve distances).
        # This keeps our introduced noise mathematically scale-bounded!
        Q, R = np.linalg.qr(random_matrix)
        
        # PUBLIC KEY: The orthogonal transformation matrix
        self.public_key_matrix = Q 
        
        # PRIVATE KEY (TRAPDOOR): The inverse of the transformation matrix.
        # Mathematical property: For an orthogonal matrix Q, its transpose Q.T 
        # is exactly equal to its mathematical inverse.
        self.private_key_trapdoor = Q.T

    def encrypt(self, data_vectors: np.ndarray) -> np.ndarray:
        """
        Scatters the encoded vectors across the N-dimensional space.
        """
        ciphertext_vectors = []
        for vector in data_vectors:
            # Generate cryptographic noise vector (Error/Noise generation step)
            # We use a normal distribution with a small standard deviation.
            # This conceptually mimics the "Learning With Errors" (LWE) hardness.
            noise = self.prng.normal(loc=0.0, scale=0.1, size=self.n)
            
            # Transformation: C = (Public_Key * Vector) + Noise
            # We organically rotate/reflect the data vector into a new 
            # basis space and inject the error offset.
            scattered_vector = np.dot(self.public_key_matrix, vector) + noise
            ciphertext_vectors.append(scattered_vector)
            
        return np.array(ciphertext_vectors)

    def decrypt(self, ciphertext_vectors: np.ndarray) -> np.ndarray:
        """
        Uses the private trapdoor to reverse the scattered space and zeroes out the noise.
        """
        decrypted_vectors = []
        for c_vector in ciphertext_vectors:
            # Reverse Transformation: V' = Private_Key * C
            # Under the hood: V' = Q^T * (Q*V + e) = (Q^T * Q)*V + Q^T*e = V + Q^T*e
            # Because Q is orthogonal, the noise Q^T * e remains extremely small and bounded.
            reversed_vector = np.dot(self.private_key_trapdoor, c_vector)
            
            # Filter out the noise by snapping/rounding back to the nearest discrete integer.
            # The remaining integers cleanly represent our ASCII representation.
            clean_vector = np.round(reversed_vector)
            decrypted_vectors.append(clean_vector)
            
        return np.array(decrypted_vectors)

# =====================================================================
# MAIN EXECUTION BLOCK (End-to-End Test)
# =====================================================================
def main():
    print("=== N-Dimensional LBE Cryptography POC ===\n")
    
    # Configuration parameters
    N_DIMENSIONS = 100
    
    # 1. Entropy Harvesting
    print("[1] Harvesting entropy from system logs...")
    harvester = EntropyHarvester(log_path="/var/log/syslog")
    lbe_seed = harvester.harvest()
    
    # 2. Key Generation & Engine Initialization
    print("[2] Initializing Cryptographic Engine from harvested seed...")
    crypto_engine = NDimensionalCryptoEngine(seed=lbe_seed, n=N_DIMENSIONS)
    print("    -> Public Transformation Matrix and Private Trapdoor generated.")
    
    # 3. Vector Space Encoding
    plaintext = (
        "This is a highly secure test message. "
        "It will be encoded into mathematical coordinates inside a 100-dimensional vector space, "
        "rotated, and scattered with cryptographic noise."
    )
    print(f"\n[3] Original Plaintext (len={len(plaintext)}):\n    '{plaintext}'")
    
    encoder = VectorSpaceEncoder(n=N_DIMENSIONS)
    encoded_vectors = encoder.encode(plaintext)
    print(f"    -> Encoded into matrix of shape {encoded_vectors.shape} "
          f"({encoded_vectors.shape[0]} vectors of {N_DIMENSIONS} dimensions)")

    # 4. Encryption
    print("\n[4] Encrypting (Applying Transformation Matrix + Noise)...")
    ciphertext_vectors = crypto_engine.encrypt(encoded_vectors)
    sample_cipher = ciphertext_vectors[0][:5]
    print(f"    -> Sample encrypted coordinates (first 5 dims):\n       {np.round(sample_cipher, 3)}")

    # 5. Decryption
    print("\n[5] Decrypting (Applying Trapdoor + Filtering Noise)...")
    decrypted_raw = crypto_engine.decrypt(ciphertext_vectors)
    
    # 6. Decoding
    decrypted_text = encoder.decode(decrypted_raw)
    print(f"\n[6] Recovered Plaintext:\n    '{decrypted_text}'")
    
    # Final Validation
    if plaintext == decrypted_text:
        print("\n[+] SUCCESS: Decrypted message perfectly matches the original plaintext!")
    else:
        print("\n[-] FAILURE: Decryption mismatch.")

if __name__ == "__main__":
    main()
