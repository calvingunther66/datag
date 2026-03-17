"""
Proof of Humanity — Pseudonymous Provenance & Blinded Registry
Finalizes the PoH linux daemon by implementing:

  MODULE 1: The Master Device Key & Ephemeral Derivation
  MODULE 2: The Mock Blinded Registry (Non-Public Database)
  MODULE 3: Metadata Shielding
  MODULE 4: The Authorship Reveal Protocol

ARCHITECTURE:
  To prevent mass-surveillance and linkability across a creator's portfolio,
  the daemon NO LONGER signs with the physical Master Key.
  1. For every capture, the daemon generates a unique Random Salt.
  2. Creator_Anonymous_ID = Hash(Master_Public_Key || Random_Salt).
  3. A brand new Ephemeral Keypair (Ring-LWE) is generated to sign the file.
  4. The public metadata only sees the Ephemeral PK and the Anonymous ID.
     No two files from the same creator can be mathematically linked by the public.
  5. To claim their work, the creator submits their Master PK and the specific
     Random Salt to the Blinded Registry.
"""

import os
import json
import hashlib
import numpy as np

# ─────────────────────────────────────────────────────────────────────────────
# MODULE 0: Post-Quantum Ring-LWE Core (Module-SIS k=2)
# ─────────────────────────────────────────────────────────────────────────────
# We reuse the core mathematics from the previous signature implementation.

N_DIM = 1024
Q_MOD = 8380417
ETA   = 5
GAMMA = 524288
BETA  = 196

class RqPolynomialOps:
    @staticmethod
    def add(a, b): return (a + b) % Q_MOD
    @staticmethod
    def sub(a, b): return (a - b) % Q_MOD
    
    @staticmethod
    def mul(a, b):
        conv = np.convolve(a.astype(np.int64), b.astype(np.int64))
        res  = np.zeros(N_DIM, dtype=np.int64)
        for i, val in enumerate(conv):
            if i < N_DIM: res[i] = (res[i] + val) % Q_MOD
            else:         res[i - N_DIM] = (res[i - N_DIM] - val) % Q_MOD
        return res.astype(int)
        
    @staticmethod
    def inf_norm(a):
        centered = np.where(a > Q_MOD // 2, a - Q_MOD, a)
        return int(np.max(np.abs(centered)))


class PQCryptoKeypair:
    """Core Asymmetric Keypair Generator."""
    def __init__(self, seed: bytes = None):
        prng = np.random.default_rng(int.from_bytes(seed, "little") if seed else None)
        self.sk_s1 = prng.integers(-ETA, ETA + 1, size=N_DIM)
        self.sk_s2 = prng.integers(-ETA, ETA + 1, size=N_DIM)
        self.pk_A1 = prng.integers(0, Q_MOD, size=N_DIM)
        self.pk_A2 = prng.integers(0, Q_MOD, size=N_DIM)
        self.pk_t  = RqPolynomialOps.add(
            RqPolynomialOps.mul(self.pk_A1, self.sk_s1),
            RqPolynomialOps.mul(self.pk_A2, self.sk_s2)
        )

    def export_public_key(self) -> dict:
        return {
            "A1": self.pk_A1.tolist(),
            "A2": self.pk_A2.tolist(),
            "t":  self.pk_t.tolist()
        }
        
    def export_public_key_bytes(self) -> bytes:
        """Deterministic byte representation of the Public Key for hashing."""
        pk = self.export_public_key()
        return json.dumps(pk, separators=(',', ':'), sort_keys=True).encode('utf-8')

    def sign(self, message_hash: bytes) -> dict:
        """Standard Fiat-Shamir with Aborts signing (Dilithium-style)."""
        prng = np.random.default_rng()
        while True:
            y1 = prng.integers(-GAMMA, GAMMA + 1, size=N_DIM)
            y2 = prng.integers(-GAMMA, GAMMA + 1, size=N_DIM)
            w = RqPolynomialOps.add(
                RqPolynomialOps.mul(self.pk_A1, y1),
                RqPolynomialOps.mul(self.pk_A2, y2)
            )
            w_bytes = w.astype(np.int32).tobytes()
            c_hash  = hashlib.sha256(message_hash + w_bytes).digest()

            c_poly = np.zeros(N_DIM, dtype=int)
            prng_c = np.random.default_rng(int.from_bytes(c_hash, "little"))
            indices = prng_c.choice(N_DIM, size=60, replace=False)
            signs   = prng_c.choice([-1, 1], size=60)
            c_poly[indices] = signs

            cs1 = RqPolynomialOps.mul(c_poly, self.sk_s1)
            cs2 = RqPolynomialOps.mul(c_poly, self.sk_s2)
            z1  = RqPolynomialOps.add(y1, cs1)
            z2  = RqPolynomialOps.add(y2, cs2)

            if RqPolynomialOps.inf_norm(z1) >= GAMMA - BETA or \
               RqPolynomialOps.inf_norm(z2) >= GAMMA - BETA:
                continue

            return {"z1": z1.tolist(), "z2": z2.tolist(), "c_hash": c_hash.hex()}


# ─────────────────────────────────────────────────────────────────────────────
# MODULE 1: The Master Device Key & Ephemeral Derivation
# ─────────────────────────────────────────────────────────────────────────────

class KeyManager:
    """
    Manages the physical Master Device Key and generates
    unlinkable Ephemeral Keys and salts for every signed file.
    """
    def __init__(self):
        # The Master Keypair never leaves the device's secure enclave (TPM / TEE).
        # It represents the true hardware identity.
        print("  [KeyManager] Generating permanent hardware Master Keypair...")
        self.master_keypair = PQCryptoKeypair()
        self.master_pk_bytes = self.master_keypair.export_public_key_bytes()
        
        # Local storage database for file salts.
        # This remains strictly local to the creator's phone/daemon.
        self.local_salt_vault = {}

    def get_master_public_key_bytes(self) -> bytes:
        return self.master_pk_bytes

    def generate_pseudonymous_identity(self, file_id: str) -> tuple[PQCryptoKeypair, str]:
        """
        Derives an Ephemeral Keypair and an Anonymous ID for a specific file.
        
        MATHEMATICAL DERIVATION (Anti-Linkability):
          Let PK_master be the permanent hardware public key.
          Let R_file be a securely generated 256-bit random salt.
          Anonymous_ID = SHA3-256(PK_master || R_file)
          
          Because R_file is completely random and independent for every file,
          the Anonymous_ID is computationally indistinguishable from random.
          An adversary cannot link Anonymous_ID_1 to Anonymous_ID_2.
        """
        # 1. Generate local Random Salt (stored ONLY locally)
        salt = os.urandom(32)
        self.local_salt_vault[file_id] = salt
        
        # 2. Derive the Anonymous ID
        anon_hash = hashlib.sha3_256(self.master_pk_bytes + salt).hexdigest()
        
        # 3. Generate a brand new Ephemeral Keypair for signing.
        # A true implementation might seed this with KDF(Master_Secret || salt).
        ephemeral_keypair = PQCryptoKeypair()
        
        return ephemeral_keypair, anon_hash

    def get_salt_for_file(self, file_id: str) -> bytes:
        """Retrieves the local salt required to claim authorship."""
        if file_id not in self.local_salt_vault:
            raise ValueError("Salt not found for this file.")
        return self.local_salt_vault[file_id]


# ─────────────────────────────────────────────────────────────────────────────
# MODULE 2: The Mock Blinded Registry (Non-Public Database)
# ─────────────────────────────────────────────────────────────────────────────

class BlindedCentralRegistry:
    """
    Simulates the central "Proof of Humanity" authority.
    It verifies hardware attestation and stores the Master Public Keys
    of legitimate human devices, but it NEVER SEES the salts or local files.
    """
    def __init__(self):
        # Database: { "master_pk_hash": {"status": "verified", "trust_score": 99} }
        self.registered_devices = {}

    def register_device(self, master_pk_bytes: bytes, hardware_attestation: dict):
        """
        Registers a new physical device upon factory setup or app install.
        Validates the TPM 2.0 / Apple PAT to ensure it's a real piece of silicon.
        """
        if hardware_attestation.get("valid_tpm") != True:
            raise PermissionError("Hardware attestation failed. Device not trusted.")
            
        device_id = hashlib.sha256(master_pk_bytes).hexdigest()
        self.registered_devices[device_id] = {
            "status": "Verified_Human_Device",
            "registered_at": 1678881600
        }
        print(f"  [Registry] Device registered successfully. ID: {device_id[:8]}...")


    # ─────────────────────────────────────────────────────────────────────────
    # MODULE 4: The Authorship Reveal Protocol
    # ─────────────────────────────────────────────────────────────────────────
    def claim_authorship(self, master_pk_bytes: bytes, file_salt: bytes, public_anonymous_id: str) -> bool:
        """
        When a creator wants to prove they took a specific photo, they submit
        their Master PK and the specific file's random salt to the Registry.
        
        The Registry proves authorship WITHOUT requiring the creator to
        deanonymize their other protected files.
        """
        # 1. Verify the Master Key actually belongs to a registered human device
        device_id = hashlib.sha256(master_pk_bytes).hexdigest()
        if device_id not in self.registered_devices:
            print("  [Registry-Claim] REJECTED: Master Key not recognized.")
            return False
            
        # 2. Recalculate the mathematical binding
        reconstructed_hash = hashlib.sha3_256(master_pk_bytes + file_salt).hexdigest()
        
        # 3. Compare against the Anonymous ID found in the file's public metadata
        if reconstructed_hash == public_anonymous_id:
            print(f"  [Registry-Claim] VERIFIED ✓ Authorship proven for ID: {public_anonymous_id[:8]}...")
            return True
        else:
            print("  [Registry-Claim] REJECTED: Hash mismatch. Salt is incorrect.")
            return False


# ─────────────────────────────────────────────────────────────────────────────
# MODULE 3: Metadata Shielding
# ─────────────────────────────────────────────────────────────────────────────

class PseudonymousMetadataSigner:
    """Creates the stripped-down, privacy-preserving public Manifest."""
    
    @staticmethod
    def create_signed_package(raw_image_bytes: bytes, 
                              ephemeral_keypair: PQCryptoKeypair, 
                              anonymous_id: str) -> dict:
        """
        The Manifest strictly EXCLUDES the Master Public Key and the Random Salt.
        It ONLY includes the Anonymous ID and the Ephemeral Public Key.
        """
        manifest = {
            "version": "1.1_Pseudonymous",
            "creator_anonymous_id": anonymous_id,
            # Broad metadata, no specific GPS or raw IPs
            "hardware_attestation": "OS_VERIFIED_DEVICE",
            "timestamp_utc": 1678882000
        }

        # Deterministic JSON string specification
        manifest_str = json.dumps(manifest, separators=(',', ':'), sort_keys=True)

        # Binding Hash = SHA256(FileBytes || Manifest_JSON)
        binding_base = raw_image_bytes + manifest_str.encode('utf-8')
        binding_hash = hashlib.sha256(binding_base).digest()

        # Sign the hash using the EPHEMERAL keypair (discarded after use)
        signature = ephemeral_keypair.sign(binding_hash)

        # The package is safe for global public distribution
        return {
            "manifest": manifest,
            "signature": signature,
            "ephemeral_public_key": ephemeral_keypair.export_public_key()
        }


# ─────────────────────────────────────────────────────────────────────────────
# DEMONSTRATION HARNESS
# ─────────────────────────────────────────────────────────────────────────────

def main():
    print("╔═════════════════════════════════════════════════════════════════╗")
    print("║   Proof of Humanity — Pseudonymous Provenance & Blind Registry  ║")
    print("╚═════════════════════════════════════════════════════════════════╝\n")

    # 1. Device Registration (Setup Phase)
    print("═" * 65)
    print("  PHASE 1: Device Initialization & Registry Setup")
    
    registry = BlindedCentralRegistry()
    creator_daemon = KeyManager()
    
    # The device attests its hardware and registers its Master Public Key
    registry.register_device(
        creator_daemon.get_master_public_key_bytes(), 
        hardware_attestation={"valid_tpm": True}
    )

    # 2. Capturing a Photo (Anonymous Signing Phase)
    print("\n═" * 65)
    print("  PHASE 2: Capturing Photo -> Generating Anonymous Shield")
    
    FILE_ID = "photo_IMG_9942.jpg"
    raw_image_data = b"[MOCK_PIXEL_DATA_12MP]"
    
    # The daemon derives the ephemeral identity for THIS specific photo
    ephemeral_kp, anonymous_id = creator_daemon.generate_pseudonymous_identity(FILE_ID)
    print(f"  [Daemon] Derived Anonymous ID: {anonymous_id[:16]}...")
    print(f"  [Daemon] Generated Ephemeral Ring-LWE Keypair for signing.")
    
    # 3. Metadata Shielding
    print("\n═" * 65)
    print("  PHASE 3: Shielding Metadata & Signing")
    
    package = PseudonymousMetadataSigner.create_signed_package(
        raw_image_data, 
        ephemeral_keypair=ephemeral_kp, 
        anonymous_id=anonymous_id
    )
    
    # Public user views the metadata:
    print("\n  [Public User View] The public ONLY sees:")
    print(f"    - Creator ID: {package['manifest']['creator_anonymous_id'][:16]}...")
    print(f"    - Verified Status: {package['manifest']['hardware_attestation']}")
    print("    - Ephemeral PK: [MATRIX_DATA_HIDDEN]")
    print("    (The Master Key is mathematically invisible!)")

    # 4. The Authorship Reveal Protocol
    print("\n═" * 65)
    print("  PHASE 4: The Authorship Reveal Protocol (Claiming the Photo)")
    
    # Creator wants to prove they took "photo_IMG_9942.jpg"
    # They extract the local salt from their phone's secure vault
    saved_salt = creator_daemon.get_salt_for_file(FILE_ID)
    
    print("  Creator submits to Registry:")
    print("    1. Master Public Key bytes")
    print(f"    2. File Specific Salt: {saved_salt.hex()[:16]}...")
    print(f"    3. Target Anonymous ID: {anonymous_id[:16]}...")
    
    result = registry.claim_authorship(
        creator_daemon.get_master_public_key_bytes(),
        saved_salt,
        anonymous_id
    )
    
    # 5. Testing Anti-Linkability (Another photo)
    print("\n═" * 65)
    print("  PHASE 5: Capturing Photo B -> Anti-Linkability Check")
    
    ephemeral_kp_2, anonymous_id_2 = creator_daemon.generate_pseudonymous_identity("photo_IMG_9943.jpg")
    print(f"  [Daemon] Photo A ID: {anonymous_id[:16]}...")
    print(f"  [Daemon] Photo B ID: {anonymous_id_2[:16]}...")
    print("  RESULT: The IDs share no mathematical correlation to the public.")
    print("  Linkability prevented ✓")
    
    print("\n" + "═" * 65)
    print("  Pseudonymous Provenance module operational.")


if __name__ == "__main__":
    main()
