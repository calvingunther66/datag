"""
Proof of Humanity — Hybrid Post-Quantum File Encryption
Fuses our high-dimensional Ring-LWE Lattice with high-speed symmetric ciphers.

MODULE 1: The Symmetric DEM (ChaCha20-Poly1305)
MODULE 2: The Post-Quantum KEM (Ring-LWE n=2048)
MODULE 3: The Cryptographic Envelope Wrapper (.poh_enc format)

ARCHITECTURE:
  Public-Key (Asymmetric) cryptography is mathematically too slow to encrypt 
  entire video or PDF files directly. We use a standard Hybrid approach:
  1. The KEM generates a completely random, secure 256-bit symmetric key.
  2. The KEM uses the 2048D Ring-LWE public key to encapsulate this 256-bit key 
     into a lattice matrix (u, v).
  3. The DEM uses the raw 256-bit symmetric key to encrypt the bulk file bytes
     using ChaCha20-Poly1305 at extreme speed (GBs/sec).
  4. The Envelope Packer binds the KEM header and the DEM ciphertext into one file.
"""

import os
import json
import base64
import time
import numpy as np
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305


# ─────────────────────────────────────────────────────────────────────────────
# CONFIGURATION: 2048-Dimensional Lattice Math parameters
# ─────────────────────────────────────────────────────────────────────────────

N_DIM  = 2048
Q_MOD  = 8380417
HALF_Q = Q_MOD // 2
ETA    = 3      # Small Gaussian error bounds [-3, 3]


class RqPolynomialOps:
    """High-Speed Polynomial Math utilizing FFT convolution."""
    @staticmethod
    def add(a, b): return (a + b) % Q_MOD
    
    @staticmethod
    def sub(a, b): return (a - b) % Q_MOD

    @staticmethod
    def mul(a: np.ndarray, b: np.ndarray) -> np.ndarray:
        # Utilize FFT for O(N log N) polynomial multiplication
        pa = np.pad(a, (0, N_DIM))
        pb = np.pad(b, (0, N_DIM))
        conv_fft = np.round(np.real(np.fft.ifft(np.fft.fft(pa) * np.fft.fft(pb)))).astype(np.int64)
        
        res = np.zeros(N_DIM, dtype=np.int64)
        for i in range(2 * N_DIM):
            if i < N_DIM:
                res[i] = (res[i] + conv_fft[i]) % Q_MOD
            else:
                res[i - N_DIM] = (res[i - N_DIM] - conv_fft[i]) % Q_MOD
        return res.astype(int)

    @staticmethod
    def sample_error(size=N_DIM) -> np.ndarray:
        """Samples small error coordinates from [-ETA, ETA]."""
        return np.random.randint(-ETA, ETA + 1, size)


# ─────────────────────────────────────────────────────────────────────────────
# MODULE 1: The Symmetric DEM (Data Encapsulation Mechanism)
# ─────────────────────────────────────────────────────────────────────────────

class SymmetricDEM:
    """
    Handles bulk payload encryption using ChaCha20-Poly1305.
    Provides authenticated encryption with associated data (AEAD).
    """
    @staticmethod
    def encrypt_bulk_data(raw_bytes: bytes, sym_key_256: bytes) -> tuple[bytes, bytes]:
        """
        Encrypts an arbitrary file using the 256-bit key.
        Returns (nonce, combined_ciphertext_and_tag).
        """
        if len(sym_key_256) != 32:
            raise ValueError("KEM provided invalid symmetric key size. Expected 256-bit.")
            
        chacha = ChaCha20Poly1305(sym_key_256)
        nonce = os.urandom(12)  # ChaCha20 requires a 96-bit unique nonce
        
        # The encrypt function natively appends the 16-byte Poly1305 auth tag
        ciphertext = chacha.encrypt(nonce, raw_bytes, None)
        return nonce, ciphertext

    @staticmethod
    def decrypt_bulk_data(nonce: bytes, ciphertext: bytes, sym_key_256: bytes) -> bytes:
        """
        Decrypts the file and mathematically verifies the Poly1305 Authentication tag.
        """
        chacha = ChaCha20Poly1305(sym_key_256)
        try:
            return chacha.decrypt(nonce, ciphertext, None)
        except Exception as e:
            raise ValueError(f"Payload Decryption or Authentication failed: {str(e)}")


# ─────────────────────────────────────────────────────────────────────────────
# MODULE 2: The Post-Quantum KEM (Key Encapsulation Mechanism)
# ─────────────────────────────────────────────────────────────────────────────

class PostQuantumKEM:
    """
    Ring-LWE Key Encapsulation Mechanism. 
    Secures the 256-bit symmetric key across hostile networks.
    """
    def __init__(self):
        # 1. Generate Asymmetric Keypair
        self.sk_s = RqPolynomialOps.sample_error()
        self.pk_A = np.random.randint(0, Q_MOD, N_DIM)
        e = RqPolynomialOps.sample_error()
        self.pk_t = RqPolynomialOps.add(RqPolynomialOps.mul(self.pk_A, self.sk_s), e)

    def export_public_key(self) -> dict:
        return {"A": self.pk_A.tolist(), "t": self.pk_t.tolist()}

    def encapsulate_key(self, public_key: dict) -> tuple[bytes, dict]:
        """
        Executes on the Sender's side.
        1. Generates the 32-byte 256-bit symmetric key.
        2. Encodes it into the highly secure n=2048 Ring-LWE Matrix.
        Returns: (raw_sym_key, ciphertext_dict_uv)
        """
        A = np.array(public_key["A"], dtype=int)
        t = np.array(public_key["t"], dtype=int)

        # Generate a genuinely random 256-bit (32 bytes) symmetric key
        sym_key_256 = os.urandom(32)
        
        # Unpack bits: 32 bytes * 8 = 256 bits
        bits = np.unpackbits(np.frombuffer(sym_key_256, dtype=np.uint8))
        
        # Encode into the polynomial space {0, Q/2}
        m_poly = np.zeros(N_DIM, dtype=int)
        m_poly[:len(bits)] = bits.astype(int) * HALF_Q

        # Ring-LWE Encryption math:
        # u = A*r + e1
        # v = t*r + e2 + m_poly
        r  = RqPolynomialOps.sample_error()
        e1 = RqPolynomialOps.sample_error()
        e2 = RqPolynomialOps.sample_error()

        u = RqPolynomialOps.add(RqPolynomialOps.mul(A, r), e1)
        v = RqPolynomialOps.add(RqPolynomialOps.mul(t, r), RqPolynomialOps.add(e2, m_poly))

        kem_header = {
            "u": u.tolist(),
            "v": v.tolist()
        }
        
        # The sender passes the raw symmetric key directly to the DEM, 
        # and sends the kem_header to the receiver over the wire.
        print("  [KEM] Generated random 256-bit symmetric key.")
        print("  [KEM] Encapsulated key into n=2048 Lattice Matrix.")
        return sym_key_256, kem_header

    def decapsulate_key(self, kem_header: dict) -> bytes:
        """
        Executes on the Receiver's side.
        Uses the internal Secret Key (s) to rip the symmetric key out of the lattice.
        """
        u = np.array(kem_header["u"], dtype=int)
        v = np.array(kem_header["v"], dtype=int)

        # Trapdoor math: m_noisy = v - u*s (mod q)
        us = RqPolynomialOps.mul(u, self.sk_s)
        m_noisy = RqPolynomialOps.sub(v, us)

        # Decode coefficients back to bits (closer to 0 or Q/2)
        shifted = (m_noisy + (Q_MOD // 4)) % Q_MOD
        decoded_bits = (shifted >= HALF_Q).astype(int)

        # Pack the first 256 bits back into 32 bytes
        sym_key_bits = decoded_bits[:256]
        sym_key_256 = np.packbits(sym_key_bits).tobytes()
        
        print("  [KEM] Applied trapdoor: Successfully decapsulated 256-bit symmetric key.")
        return sym_key_256


# ─────────────────────────────────────────────────────────────────────────────
# MODULE 3: The Cryptographic Envelope Wrapper
# ─────────────────────────────────────────────────────────────────────────────

class EnvelopePacker:
    """
    Fuses the Post-Quantum keys and Symmetric bulk-data into a .poh_enc file.
    Structure:
      [JSON string containing KEM (u,v), and DEM nonce]
      \n\n
      [RAW BINARY CIPHERTEXT BYTES]
    """
    MAGIC_SPLITTER = b"\n\n---POH_HYBRID_PAYLOAD---\n\n"

    @classmethod
    def pack(cls, kem_header: dict, dem_nonce: bytes, dem_ciphertext: bytes) -> bytes:
        header = {
            "kem_u": kem_header["u"],
            "kem_v": kem_header["v"],
            "dem_nonce_b64": base64.b64encode(dem_nonce).decode('utf-8')
        }
        header_bytes = json.dumps(header).encode('utf-8')
        return header_bytes + cls.MAGIC_SPLITTER + dem_ciphertext

    @classmethod
    def unpack(cls, unified_file_bytes: bytes) -> tuple[dict, bytes, bytes]:
        parts = unified_file_bytes.split(cls.MAGIC_SPLITTER, 1)
        if len(parts) != 2:
            raise ValueError("Invalid .poh_enc file structure.")
            
        header_bytes, dem_ciphertext = parts
        header = json.loads(header_bytes.decode('utf-8'))
        
        kem_header = {
            "u": header["kem_u"],
            "v": header["kem_v"]
        }
        dem_nonce = base64.b64decode(header["dem_nonce_b64"])
        
        return kem_header, dem_nonce, dem_ciphertext


# ─────────────────────────────────────────────────────────────────────────────
# DEMONSTRATION HARNESS
# ─────────────────────────────────────────────────────────────────────────────

def main():
    print("╔═════════════════════════════════════════════════════════════════╗")
    print("║   Proof of Humanity — Hybrid Post-Quantum File Encryption       ║")
    print("╚═════════════════════════════════════════════════════════════════╝\n")

    # 1. Receiver sets up their secure daemon and publishes the PK
    print("═" * 65)
    print("  PHASE 1: Initializing Receiver Asymmetric Keypair (n=2048)")
    t0 = time.perf_counter()
    receiver_daemon = PostQuantumKEM()
    public_key = receiver_daemon.export_public_key()
    print(f"  [KeyGen] Generated in {(time.perf_counter() - t0)*1000:.1f}ms")

    # 2. Sender wants to encrypt a file
    print("\n═" * 65)
    print("  PHASE 2: Hand-off: KEM Protocol & DEM Bulk Encryption")
    
    # Generate mock 1MB File
    mock_file_data = b"CLASSIFIED_HUMANITY_PROVENANCE_LOG:" + os.urandom(1024 * 50)
    print(f"  [Sender] Target file loaded. Size: {len(mock_file_data)} bytes")

    # Sender uses KEM to encapsulate a fresh 256-bit symmetric key into public key
    t1 = time.perf_counter()
    raw_sym_key, kem_header = receiver_daemon.encapsulate_key(public_key)
    
    # Sender hands off the raw 256-bit key to the ChaCha20 DEM to encrypt the file bytes
    dem_nonce, bulk_ciphertext = SymmetricDEM.encrypt_bulk_data(mock_file_data, raw_sym_key)
    print(f"  [DEM]    Bulk data encrypted via ChaCha20 in {(time.perf_counter() - t1)*1000:.1f}ms")

    # File Packaging
    print("\n═" * 65)
    print("  PHASE 3: Envelope Generation -> .poh_enc unified structure")
    unified_poh_file = EnvelopePacker.pack(kem_header, dem_nonce, bulk_ciphertext)
    print(f"  [Packer] Fused KEM headers and DEM payload into single envelope.")
    print(f"  [Packer] Unified Transmission size: {len(unified_poh_file) / 1024:.2f} KB")

    # 3. Receiver decrypts the file
    print("\n═" * 65)
    print("  PHASE 4: Receiver Extraction & Hybrid Decryption")
    t2 = time.perf_counter()
    
    # 4a. Unpack Envelope
    rx_kem_header, rx_nonce, rx_bulk_ciphertext = EnvelopePacker.unpack(unified_poh_file)
    
    # 4b. Post-Quantum KEM Decapsulation (Extracts 256-bit key using isolated Secret Key)
    recovered_sym_key = receiver_daemon.decapsulate_key(rx_kem_header)
    
    # 4c. Symmetric DEM Decryption (Authenticates Poly1305 and extracts plaintext)
    decrypted_file_bytes = SymmetricDEM.decrypt_bulk_data(rx_nonce, rx_bulk_ciphertext, recovered_sym_key)
    print(f"  [DEM]    Bulk data decrypted and authenticated in {(time.perf_counter() - t2)*1000:.1f}ms")

    # Verify mathematics perfectly aligned
    if decrypted_file_bytes == mock_file_data:
        print("\n  [Audit]  SUCCESS ✓ Output bytes perfectly match original input.")
        print("           Symmetric and Asymmetric layers integrated cleanly.")
    else:
        print("\n  [Audit]  FATAL ERROR ✗ Content mismatch.")


if __name__ == "__main__":
    main()
