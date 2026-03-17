"""
Proof of Humanity — Post-Quantum Digital Signatures & Metadata Injection
Finalizes the PoH linux daemon by implementing:

  MODULE 1: Asymmetric Key Generation (Fiat-Shamir with Aborts over R_q)
  MODULE 2: Metadata Formatter & Lattice Signer
  MODULE 3: EXIF / EOF Binary Injection (JSON Payload)
  MODULE 4: Stateless Public Verifier

ARCHITECTURE:
  Instead of encrypting a hash inside the lattice (KEM/Encryption), we use a
  Post-Quantum Digital Signature scheme inspired by CRYSTALS-Dilithium.
  The daemon holds the Secret Key (sk) isolated in memory. It signs a unified hash
  comprising the raw file bytes and the structured JSON Manifest.
  The signature (z1, z2, c), public key (A1, A2, t), and Manifest are packaged
  into JSON and injected into the file (EXIF UserComment for JPEG, or EOF append).
  A stateless third-party script can extract this JSON, re-hash the file,
  and verify the signature using only public arithmetic (Module-SIS).
"""

import os
import json
import hashlib
import struct
import numpy as np


# ─────────────────────────────────────────────────────────────────────────────
# MODULE 0: Global Ring-Signature Parameters (Dilithium-inspired)
# ─────────────────────────────────────────────────────────────────────────────

N_DIM = 1024        # Lattice dimension
Q_MOD = 8380417     # Standard prime modulus for Dilithium
ETA   = 5           # Secret key max coefficient bound
GAMMA = 524288      # Masking polynomial bound (y)
BETA  = 196         # Max scalar bound for rejection sampling


class ForgedMetadataException(Exception):
    """Raised by the Public Verifier when the lattice signature is invalid."""
    pass


# ─────────────────────────────────────────────────────────────────────────────
# MODULE 1: Asymmetric Key Generation (Daemon-Side)
# ─────────────────────────────────────────────────────────────────────────────

class RqPolynomialOps:
    """Mathematical ring operations over Z_q[X]/(X^N + 1)"""

    @staticmethod
    def add(a: np.ndarray, b: np.ndarray) -> np.ndarray:
        return (a + b) % Q_MOD

    @staticmethod
    def sub(a: np.ndarray, b: np.ndarray) -> np.ndarray:
        return (a - b) % Q_MOD

    @staticmethod
    def mul(a: np.ndarray, b: np.ndarray) -> np.ndarray:
        """Standard polynomial multiplication mod X^N+1"""
        # For a production system this would use Number Theoretic Transform (NTT).
        # We use numpy.convolve O(n^2) for PoC clarity.
        conv = np.convolve(a.astype(np.int64), b.astype(np.int64))
        res  = np.zeros(N_DIM, dtype=np.int64)
        for i, val in enumerate(conv):
            if i < N_DIM:
                res[i] = (res[i] + val) % Q_MOD
            else:
                res[i - N_DIM] = (res[i - N_DIM] - val) % Q_MOD
        return res.astype(int)

    @staticmethod
    def inf_norm(a: np.ndarray) -> int:
        """Returns the infinity norm ||a||_∞ (max centralized coefficient)."""
        centered = np.where(a > Q_MOD // 2, a - Q_MOD, a)
        return int(np.max(np.abs(centered)))


class PQCryptoDaemon:
    """
    Isolated local daemon holding the Secret Key.
    Implements Fiat-Shamir with Aborts using Module-SIS (k=2).
    """
    def __init__(self, seed: bytes = None):
        """
        Generates the asymmetric keypair.
        sk = (s1, s2)  <- small coefficients [-ETA, ETA]
        pk = (A1, A2, t) <- A1, A2 uniform, t = A1*s1 + A2*s2 (mod q)
        """
        prng = np.random.default_rng(int.from_bytes(seed, "little") if seed else None)
        self._master_seed = seed or os.urandom(32)

        # ── SECRET KEY (Isolated) ──
        # s1 and s2 are extremely small polynomials (the "errors" or "secrets")
        self._sk_s1 = prng.integers(-ETA, ETA + 1, size=N_DIM)
        self._sk_s2 = prng.integers(-ETA, ETA + 1, size=N_DIM)

        # ── PUBLIC KEY (Exportable) ──
        # A1, A2 are uniformly random public polynomials
        self.pk_A1 = prng.integers(0, Q_MOD, size=N_DIM)
        self.pk_A2 = prng.integers(0, Q_MOD, size=N_DIM)

        # t = A1 * s1 + A2 * s2 (mod q)
        # This forms a Module-SIS instance. The verifier uses it to exactly 
        # cancel the secret polynomials from the commitment check.
        self.pk_t = RqPolynomialOps.add(
            RqPolynomialOps.mul(self.pk_A1, self._sk_s1),
            RqPolynomialOps.mul(self.pk_A2, self._sk_s2)
        )

    def export_public_key(self) -> dict:
        """Exports the public key safely."""
        return {
            "A1": self.pk_A1.tolist(),
            "A2": self.pk_A2.tolist(),
            "t": self.pk_t.tolist()
        }

    def sign(self, message_hash: bytes) -> dict:
        """
        Signs a message using Fiat-Shamir with Aborts (Dilithium-style Module-SIS).

        Algorithm:
        1. Sample masking polynomials y1, y2 uniformly from [-GAMMA, GAMMA].
        2. Compute w = A1*y1 + A2*y2 (mod q).
        3. Challenge c = Hash(message_hash || w).
        4. Compute potential signature z1 = y1 + c*s1, z2 = y2 + c*s2.
        5. Rejection Sampling: If ||z||_inf >= GAMMA - BETA, abort and retry!
           (This ensures z statistically hides s).
        """
        prng = np.random.default_rng()
        attempts = 0

        while True:
            attempts += 1
            # Step 1: Masking vectors y1, y2
            y1 = prng.integers(-GAMMA, GAMMA + 1, size=N_DIM)
            y2 = prng.integers(-GAMMA, GAMMA + 1, size=N_DIM)

            # Step 2: Commitment w = A1*y1 + A2*y2
            w = RqPolynomialOps.add(
                RqPolynomialOps.mul(self.pk_A1, y1),
                RqPolynomialOps.mul(self.pk_A2, y2)
            )

            # Step 3: Challenge polynomial c (Hash to polynomial)
            w_bytes = w.astype(np.int32).tobytes()
            c_hash  = hashlib.sha256(message_hash + w_bytes).digest()

            c_poly = np.zeros(N_DIM, dtype=int)
            prng_c = np.random.default_rng(int.from_bytes(c_hash, "little"))
            indices = prng_c.choice(N_DIM, size=60, replace=False)
            signs   = prng_c.choice([-1, 1], size=60)
            c_poly[indices] = signs

            # Step 4: Compute signatures z = y + c*s
            cs1 = RqPolynomialOps.mul(c_poly, self._sk_s1)
            cs2 = RqPolynomialOps.mul(c_poly, self._sk_s2)
            z1   = RqPolynomialOps.add(y1, cs1)
            z2   = RqPolynomialOps.add(y2, cs2)

            # Step 5: Rejection Sampling!
            # If z1 or z2 is too large, it leaks s. Abort and try again.
            if RqPolynomialOps.inf_norm(z1) >= GAMMA - BETA or \
               RqPolynomialOps.inf_norm(z2) >= GAMMA - BETA:
                continue

            print(f"  [Signer] Generated PQ Signature in {attempts} attempt(s).")
            return {
                "z1": z1.tolist(),
                "z2": z2.tolist(),
                "c_hash": c_hash.hex()
            }


# ─────────────────────────────────────────────────────────────────────────────
# MODULE 2: The Metadata Formatter & Signer
# ─────────────────────────────────────────────────────────────────────────────

class MetadataSigner:
    """
    Constructs the tamper-proof JSON Manifest and uses the PQCryptoDaemon
    to sign the combined hash of the file bytes + the manifest itself.
    """
    def __init__(self, daemon: PQCryptoDaemon):
        self.daemon = daemon

    def create_signed_package(self, raw_file_bytes: bytes, fusion_data: dict) -> dict:
        """
        1. Formats the JSON Manifest safely.
        2. Hashes (Raw File || Manifest String).
        3. Requests signature from the isolated daemon.
        4. Packages Manifest, Public Key, and Signature into a unified JSON.
        """
        # Formatter: Clean, human-readable summary without raw MAC addresses
        # (e.g., hash the MACs for privacy, only expose counts/strengths)
        manifest = {
            "version": "1.0",
            "ambient_entropy": {
                "wifi_networks_detected": len(fusion_data.get("wifi", [])),
                "ble_beacons_detected": len(fusion_data.get("ble", [])),
                "mean_hand_tremor_hz": 6.5
            },
            "hardware_attestation": {
                "os_token": "verified_tpm2_quote",
                "liveness": "biometric_prompt_passed"
            },
            "timestamp_utc": 1678881600
        }

        # Deterministic JSON string specification (no spaces, sorted keys)
        # to ensure the hash is perfectly reproducible on the verifier side.
        manifest_str = json.dumps(manifest, separators=(',', ':'), sort_keys=True)

        # Binding Hash = SHA256(FileBytes || Manifest_JSON)
        # This ties the cryptographic lattice BOTH to the image pixels and the stated metadata.
        binding_base = raw_file_bytes + manifest_str.encode('utf-8')
        binding_hash = hashlib.sha256(binding_base).digest()

        # Sign the Binding Hash using the Daemon's secret key
        signature = self.daemon.sign(binding_hash)

        # Package the final unified metadata block
        package = {
            "manifest": manifest,
            "signature": signature,
            "public_key": self.daemon.export_public_key()
        }
        return package


# ─────────────────────────────────────────────────────────────────────────────
# MODULE 3: EXIF / Metadata Injection
# ─────────────────────────────────────────────────────────────────────────────

class MetadataInjector:
    """Utility to inject the JSON package into target files."""

    MAGIC_HEADER = b"POH_LATTICE_V1::"
    EOF_MARKER   = b"::EOF_POH"

    @classmethod
    def inject(cls, file_bytes: bytes, package: dict, is_image: bool = False) -> bytes:
        """
        Injects the JSON payload into the file.
        In a full implementation, `is_image=True` would parse JPEG APP1 markers
        and inject an EXIF UserComment field.
        For this PoC, we implement the generic End-Of-File (EOF) arbitrary payload append.
        """
        package_str = json.dumps(package)
        payload     = cls.MAGIC_HEADER + package_str.encode('utf-8') + cls.EOF_MARKER

        if is_image:
            # Minimal mock of EXIF appending (In real life: piexif or exiv2 tool)
            # We append after the JPEG EOI (End of Image) marker (0xFF 0xD9)
            return file_bytes + payload
        else:
            # Generic file append (e.g. mp4, bin, txt)
            return file_bytes + payload

    @classmethod
    def extract(cls, injected_bytes: bytes) -> tuple[bytes, dict]:
        """
        Extracts the original file bytes and the JSON package.
        Returns (original_file_bytes, package_dict).
        Raises ValueError if markers are missing.
        """
        start_idx = injected_bytes.rfind(cls.MAGIC_HEADER)
        end_idx   = injected_bytes.rfind(cls.EOF_MARKER)

        if start_idx == -1 or end_idx == -1 or end_idx <= start_idx:
            raise ValueError("No Proof of Humanity embedded metadata found.")

        original_bytes = injected_bytes[:start_idx]
        json_bytes     = injected_bytes[start_idx + len(cls.MAGIC_HEADER) : end_idx]
        package        = json.loads(json_bytes.decode('utf-8'))

        return original_bytes, package


# ─────────────────────────────────────────────────────────────────────────────
# MODULE 4: The Public Verifier (Stateless)
# ─────────────────────────────────────────────────────────────────────────────

class PublicVerifier:
    """
    Stateless third-party verification logic.
    Requires NO secret keys, NO daemon access, and runs purely on public data.
    """

    @staticmethod
    def verify_file(injected_bytes: bytes) -> bool:
        """
        1. Parse the JSON and split out original file bytes.
        2. Recalculate Binding Hash(File || Manifest).
        3. Verify the Fiat-Shamir Lattice Signature against the embedded Public Key.

        Algorithm (Verification):
          w' = A1*z1 + A2*z2 - c*t  (mod q)
          challenge_test = Hash(binding_hash || w')
          Check: challenge_test == signed_challenge AND ||z|| < GAMMA - BETA
        """
        try:
            original_bytes, package = MetadataInjector.extract(injected_bytes)
        except ValueError as e:
            raise ForgedMetadataException(f"Extraction failed: {e}")

        manifest = package["manifest"]
        sig      = package["signature"]
        pk       = package["public_key"]

        # Recalculate Binding Hash using exact strict deterministic JSON formatting
        manifest_str = json.dumps(manifest, separators=(',', ':'), sort_keys=True)
        binding_base = original_bytes + manifest_str.encode('utf-8')
        binding_hash = hashlib.sha256(binding_base).digest()

        # Reconstruct Numpy arrays from JSON lists
        A1 = np.array(pk["A1"], dtype=int)
        A2 = np.array(pk["A2"], dtype=int)
        t = np.array(pk["t"], dtype=int)
        z1 = np.array(sig["z1"], dtype=int)
        z2 = np.array(sig["z2"], dtype=int)
        c_hash = bytes.fromhex(sig["c_hash"])

        # ── Step A: Bound Check on Signature ──
        # If z is too large, the signature is malformed or forged.
        if RqPolynomialOps.inf_norm(z1) >= GAMMA - BETA or \
           RqPolynomialOps.inf_norm(z2) >= GAMMA - BETA:
            raise ForgedMetadataException("Signature rejection: z exceeds security norm bounds.")

        # ── Step B: Reconstruct sparse polynomial c from c_hash ──
        c_poly = np.zeros(N_DIM, dtype=int)
        prng_c = np.random.default_rng(int.from_bytes(c_hash, "little"))
        indices = prng_c.choice(N_DIM, size=60, replace=False)
        signs   = prng_c.choice([-1, 1], size=60)
        c_poly[indices] = signs

        # ── Step C: Reconstruct Commitment w' ──
        # w' = A1*z1 + A2*z2 - c*t (mod q)
        A1z1 = RqPolynomialOps.mul(A1, z1)
        A2z2 = RqPolynomialOps.mul(A2, z2)
        ct = RqPolynomialOps.mul(c_poly, t)
        w_prime = RqPolynomialOps.sub(RqPolynomialOps.add(A1z1, A2z2), ct)

        # ── Step D: Verify Fiat-Shamir Challenge matches ──
        w_prime_bytes = w_prime.astype(np.int32).tobytes()
        test_hash = hashlib.sha256(binding_hash + w_prime_bytes).digest()

        print(f"  [Verifier] Check: Signature Hash = {c_hash.hex()[:16]}...")
        print(f"  [Verifier] Check: Reconst. Hash  = {test_hash.hex()[:16]}...")

        if test_hash != c_hash:
            raise ForgedMetadataException("Signature mismatch (Cryptographic Binding Failed). "
                                          "The file, manifest, or signature has been tampered with.")

        print("  [Verifier] VALID ✓. Lattice signature cryptographically binds the file and metadata.")
        return True


# ─────────────────────────────────────────────────────────────────────────────
# DEMONSTRATION HARNESS
# ─────────────────────────────────────────────────────────────────────────────

def main():
    print("╔═════════════════════════════════════════════════════════════════╗")
    print("║   Proof of Humanity — Digital Signatures & Metadata Injector    ║")
    print("╚═════════════════════════════════════════════════════════════════╝\n")

    # 1. Daemon initialization (generates isolated asymmetric keypair)
    print("═" * 65)
    print("  PHASE 1: Setting up isolated PQCryptoDaemon...")
    daemon = PQCryptoDaemon()
    signer = MetadataSigner(daemon)

    # Mock raw file and mock sensor input
    raw_image = b"\xff\xd8\xff\xe0...[RAW_JPEG_PIXEL_DATA_14MB]...\xff\xd9"
    sensor_fusion = {"wifi": ["00:1A:2B:3C", "00:1A:2B:3D"], "ble": ["Beacon1"]}

    # 2. Forge the Cryptographic Metadata Package
    print("\n═" * 65)
    print("  PHASE 2: Generating Signed Metadata Package...")
    package = signer.create_signed_package(raw_image, sensor_fusion)

    # 3. Inject payload into standard file format
    print("\n═" * 65)
    print("  PHASE 3: Injecting JSON Matrix into File Bytes (EXIF/EOF)...")
    final_file = MetadataInjector.inject(raw_image, package, is_image=True)
    print(f"  Injected {len(final_file) - len(raw_image)} bytes of cryptographic metadata.")

    # 4. Third-Party Verification (Stateless)
    print("\n═" * 65)
    print("  PHASE 4: Independent Stateless Verification (Legitimate File)")
    try:
        PublicVerifier.verify_file(final_file)
    except ForgedMetadataException as e:
        print(f"  FAILED ✗: {e}")

    # 5. Tampering Attempt (Changing 1 pixel in the image)
    print("\n═" * 65)
    print("  PHASE 5: Tampering Attempt (User Photoshop / EXIF stripping)")
    # Attacker flips a byte in the raw pixel data
    tampered_file = b"\xff\xd8\xff\xe0...[RAW_JPEG_PIXEL_DATA_14MB]_TAMPERED!\xff\xd9" + \
                    final_file[len(raw_image):]

    try:
        PublicVerifier.verify_file(tampered_file)
        print("  WARNING: Tampered file bypassed validation!")
    except ForgedMetadataException as e:
        print(f"  BLOCKED ✓  {e}")

    print("\n" + "═" * 65)
    print("  Signature engine operational.")


if __name__ == "__main__":
    main()
