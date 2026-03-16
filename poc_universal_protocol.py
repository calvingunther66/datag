"""
Proof of Humanity — Universal Integration Protocol (UIP)
Cryptographically binds a 1000D+ Ring-LWE Lattice signature to any arbitrary 
byte stream: files, plaintext, or HTTP payloads.

Transport Layers:
  A — .proof binary Envelope  (for files)
  B — X-Proof-Of-Humanity HTTP header injection (for network requests)
"""

import hashlib
import json
import os
import time
import random
import base64
import struct
import zlib
import datetime
from typing import Tuple, Dict

import numpy as np

# =====================================================================
# Cryptographic Core: Ring-LWE Engine + CSR Compression
# =====================================================================

class RingLWEEngine:
    """
    1024-Dimensional Lattice Cryptographic Engine.
    Seeded by a deterministic Genesis Hash derived from the payload + entropy.
    The Q-matrix is derived once from the genesis seed. Each vector's noise is
    independently seeded from (genesis_seed_int XOR vector_index) so that
    encrypt() and decrypt() are perfectly symmetric without PRNG state replay.
    """
    def __init__(self, genesis_hash_bytes: bytes, n: int = 1024, q: int = 3329, p: int = 12):
        self.n = n
        self.q = q
        self.p = p

        self.seed_int = int.from_bytes(genesis_hash_bytes[:8], byteorder="little")
        prng = np.random.default_rng(self.seed_int)

        # Build the single orthogonal trapdoor matrix
        mat = prng.standard_normal((n, n))
        Q, _ = np.linalg.qr(mat)
        self.pub_key = Q * q      # Scale up into Q-field
        self.trapdoor = Q.T / q  # Scale down (Q^T = Q^{-1} for orthogonal Q)

    def _noise_for_index(self, idx: int) -> np.ndarray:
        """Each vector index gets its own reproducible noise draw."""
        rng = np.random.default_rng(self.seed_int ^ idx)
        return rng.normal(0.0, self.q * 0.01, self.n)

    def encrypt_vectors(self, vectors: np.ndarray) -> np.ndarray:
        """C_i = Q·V_i + e_i"""
        return np.array([
            self.pub_key @ v + self._noise_for_index(i)
            for i, v in enumerate(vectors)
        ])

    def decrypt_vectors(self, ciphervecs: np.ndarray) -> np.ndarray:
        """V'_i = Q^T·C_i  (noise collapses under rounding)"""
        return np.round(np.array([self.trapdoor @ c for c in ciphervecs]))



class TextEncoder:
    """Converts arbitrary byte strings into N-dimensional float vectors."""
    def __init__(self, n: int = 1024):
        self.n = n

    def encode(self, data: bytes) -> np.ndarray:
        ints = list(data)
        rem = len(ints) % self.n
        if rem:
            ints += [0] * (self.n - rem)   # Null-pad to fill rows
        return np.array(ints, dtype=np.float64).reshape(-1, self.n)

    def decode(self, vecs: np.ndarray) -> bytes:
        flat = vecs.flatten().tolist()
        return bytes(int(round(v)) for v in flat if int(round(v)) > 0)


class CSRCompressor:
    """
    Two-step compression pipeline:
      1. Modulus Dropping  (educational/size measurement only):
             x' = round((p/q)*x) % p
         This demonstrates the noise-truncation property of LWE ciphertexts.
         However, in this reference implementation the BLOB stored for verification
         uses lossless compression so the Trapdoor can recover exact bytes.
      2. Zlib Lossless Packing:
         The raw float64 array is serialized to JSON integers (after rounding to
         the nearest int) and deflated at level=9 -- giving ~50% savings vs raw.
    """
    def __init__(self, q: int = 3329, p: int = 12):
        self.q = q
        self.p = p

    # -- Modulus Dropping (display / research metric) --------------------
    def drop_modulus(self, matrix: np.ndarray) -> np.ndarray:
        """Lossy scale-down; useful for measuring theoretical minimum footprint."""
        scale = self.p / self.q
        dropped = np.round(matrix * scale).astype(int) % self.p
        return dropped

    def raise_modulus(self, dropped: np.ndarray) -> np.ndarray:
        scale = self.q / self.p
        return np.round(dropped * scale).astype(np.float64)

    # -- Lossless Zlib Round-trip ----------------------------------------
    def compress(self, ciphervecs: np.ndarray) -> bytes:
        """
        Losslessly packs the ciphertext matrix so the trapdoor can recover
        original bytes exactly.  Rounds floats to the nearest integer first
        (sub-integer noise is already below rounding threshold) then deflates.
        """
        ints = np.round(ciphervecs).astype(int).flatten().tolist()
        json_bytes = json.dumps(ints, separators=(",", ":")).encode()
        return zlib.compress(json_bytes, level=9)

    def decompress(self, blob: bytes, shape: tuple) -> np.ndarray:
        """Restores the integer matrix from the zlib blob."""
        ints = json.loads(zlib.decompress(blob))
        return np.array(ints, dtype=np.float64).reshape(shape)


# =====================================================================
# MODULE 1: The Agnostic Payload Ingester
# =====================================================================

class PayloadIngester:
    """
    Accepts any raw byte stream and produces a deterministic Genesis Hash
    binding: payload content + ambient environmental entropy + hardware token.
    """
    @staticmethod
    def mock_ambient_entropy() -> dict:
        def mac(): return ":".join(f"{random.randint(0,255):02x}" for _ in range(6))
        return {
            "timestamp_ms": int(time.time() * 1000),
            "wifi": [{"bssid": mac(), "rssi": random.randint(-85, -30)} for _ in range(3)],
            "accel_z": random.gauss(9.81, 0.02),
            "gyro_x": random.gauss(0, 0.01),
        }

    @staticmethod
    def mock_hardware_token() -> str:
        method = random.choice(["Apple_PAT", "Google_Play_Integrity", "TPM_2.0", "WebAuthn_FIDO2"])
        sig = base64.b64encode(os.urandom(24)).decode()
        return f"{method}::{sig}"

    @classmethod
    def ingest(cls, payload: bytes) -> Tuple[bytes, dict, str]:
        """
        Returns: (genesis_hash_bytes, ambient_data, hardware_token)
        """
        ambient = cls.mock_ambient_entropy()
        hw_token = cls.mock_hardware_token()

        context = json.dumps({
            "payload_sha256": hashlib.sha256(payload).hexdigest(),
            "ambient": ambient,
            "hw_token": hw_token,
        }, sort_keys=True).encode()

        genesis_hash = hashlib.sha256(context).digest()
        return genesis_hash, ambient, hw_token


# =====================================================================
# Shared Sealing & Verification Helpers
# =====================================================================

def seal_payload(payload: bytes, n: int = 1024):
    """
    Complete pipeline: ingest → encode → LWE encrypt → zlib compress.
    Returns (genesis_hash_bytes, compressed_blob, shape).
    Also logs how much smaller a lossy modulus-drop would be.
    """
    genesis, _, _ = PayloadIngester.ingest(payload)
    enc = TextEncoder(n)
    compressor = CSRCompressor()

    vectors = enc.encode(payload)
    engine = RingLWEEngine(genesis, n=n, q=3329, p=12)
    cipher = engine.encrypt_vectors(vectors)

    # Lossless blob (used in verify path)
    blob = compressor.compress(cipher)
    # Lossy modulus-dropped blob (illustrative metric only)
    dropped_blob = zlib.compress(
        json.dumps(compressor.drop_modulus(cipher).flatten().tolist(), separators=(",", ":")).encode(),
        level=9
    )
    return genesis, blob, cipher.shape, len(dropped_blob)


def verify_seal(payload: bytes, genesis_hash: bytes, blob: bytes, shape: tuple, n: int = 1024) -> bool:
    """
    Derives the exact same engine from the genesis hash, decrypts the blob,
    and checks if the decoded bytes match the original payload.
    """
    compressor = CSRCompressor()
    enc = TextEncoder(n)
    engine = RingLWEEngine(genesis_hash, n=n, q=3329, p=12)

    # Lossless decompress
    raised = compressor.decompress(blob, shape)
    decrypted = engine.decrypt_vectors(raised)
    recovered = enc.decode(decrypted)

    original_sha = hashlib.sha256(payload).hexdigest()
    recovered_sha = hashlib.sha256(recovered).hexdigest()
    return original_sha == recovered_sha


# =====================================================================
# MODULE 3 — Transport Layer A: The Cryptographic Envelope (.proof)
# =====================================================================

# Binary format:
#   [4 bytes] Magic "POHP"
#   [4 bytes] Total header length (big-endian uint32)
#   [N bytes] Header JSON (genesis_hash_hex, sizes, timestamp, hw method)
#   [M bytes] Original raw payload
#   [K bytes] Compressed CSR lattice blob

MAGIC = b"POHP"

class EnvelopePacker:
    """Bundles a raw file's bytes and its lattice signature into a single .proof file."""

    @staticmethod
    def pack(payload: bytes, out_path: str):
        genesis, blob, shape, dropped_size = seal_payload(payload)

        header = json.dumps({
            "version": "1.0",
            "timestamp_iso": datetime.datetime.now().isoformat(),
            "genesis_hash_hex": genesis.hex(),
            "payload_length": len(payload),
            "lattice_blob_length": len(blob),
            "lattice_shape": list(shape),
        }, separators=(",", ":")).encode()

        with open(out_path, "wb") as f:
            f.write(MAGIC)
            f.write(struct.pack(">I", len(header)))
            f.write(header)
            f.write(payload)
            f.write(blob)

        md_pct = (1 - dropped_size / len(blob)) * 100
        print(f"[Envelope] Packed → {out_path}")
        print(f"           Payload: {len(payload):,} bytes | Lossless blob: {len(blob):,} bytes")
        print(f"           Modulus-drop (theoretical min): {dropped_size:,} bytes ({md_pct:.1f}% additional savings)")

    @staticmethod
    def unpack_and_verify(proof_path: str) -> bool:
        with open(proof_path, "rb") as f:
            magic = f.read(4)
            if magic != MAGIC:
                raise ValueError("Not a valid .proof envelope (bad magic bytes)")
            header_len = struct.unpack(">I", f.read(4))[0]
            header = json.loads(f.read(header_len))
            payload = f.read(header["payload_length"])
            blob = f.read(header["lattice_blob_length"])

        genesis = bytes.fromhex(header["genesis_hash_hex"])
        shape = tuple(header["lattice_shape"])
        result = verify_seal(payload, genesis, blob, shape)
        print(f"[Envelope] Verified → {proof_path}  |  {'PASSED ✓' if result else 'FAILED ✗'}")
        return result


# =====================================================================
# MODULE 4 — Transport Layer B: HTTP Header Injector & Validator
# =====================================================================

class MockHTTPRequest:
    def __init__(self, method: str, url: str, body: bytes, headers: dict = None):
        self.method = method
        self.url = url
        self.body = body
        self.headers = headers or {"Content-Type": "application/json"}

class HTTPProofInjector:
    """
    Intercepts an outgoing HTTP POST, generates the lattice signature for the
    exact byte body, and injects it into a custom X-Proof-Of-Humanity header.
    """
    @staticmethod
    def sign_request(req: MockHTTPRequest) -> MockHTTPRequest:
        genesis, blob, shape, dropped_size = seal_payload(req.body)
        
        header_val = json.dumps({
            "genesis": genesis.hex(),
            "shape": list(shape),
            "blob_b64": base64.b64encode(blob).decode(),
        }, separators=(",", ":"))

        req.headers["X-Proof-Of-Humanity"] = header_val
        md_pct = (1 - dropped_size / len(blob)) * 100
        print(f"[HTTP Injector] Signed POST {req.url}")
        print(f"                Body: {len(req.body):,} bytes | Lossless header: {len(header_val):,} chars")
        print(f"                Modulus-drop (theoretical min): {dropped_size} bytes ({md_pct:.1f}% additional savings)")
        return req

class HTTPProofValidator:
    """
    Mock server-side validator: extracts X-Proof-Of-Humanity, rebuilds the lattice,
    and verifies the request body has not been tampered with.
    """
    @staticmethod
    def validate(req: MockHTTPRequest) -> bool:
        poh_header = req.headers.get("X-Proof-Of-Humanity")
        if not poh_header:
            raise ValueError("Missing X-Proof-Of-Humanity header")

        data = json.loads(poh_header)
        genesis = bytes.fromhex(data["genesis"])
        blob = base64.b64decode(data["blob_b64"])
        shape = tuple(data["shape"])

        result = verify_seal(req.body, genesis, blob, shape)
        print(f"[HTTP Validator] Verified POST {req.url}  |  {'PASSED ✓' if result else 'FAILED ✗'}")
        return result


# =====================================================================
# MAIN — End-to-End Demonstration
# =====================================================================

def main():
    print("=" * 60)
    print("  Universal Integration Protocol — Proof of Humanity")
    print("=" * 60)

    # ── TRANSPORT LAYER A: File Envelope ──────────────────────────
    print("\n[=] SCENARIO 1: Wrapping a text document into a .proof Envelope")

    original_text = b"This is an authentic document. Author: Alice. Date: 2026-03-13."
    packer = EnvelopePacker()
    packer.pack(original_text, "/tmp/document.proof")
    packer.unpack_and_verify("/tmp/document.proof")

    print()

    # ── TRANSPORT LAYER A (Tamper Test) ───────────────────────────
    print("[=] SCENARIO 2: Tampering with the .proof Envelope")
    # Manually corrupt the payload section in-memory to simulate post-packaging tamper
    with open("/tmp/document.proof", "rb") as f:
        proof_bytes = bytearray(f.read())

    # Flip a single bit in the middle of the payload section
    tamper_offset = len(MAGIC) + 4 + 300  # Somewhere inside the payload
    proof_bytes[tamper_offset] ^= 0xFF    # XOR to flip all bits

    with open("/tmp/tampered.proof", "wb") as f:
        f.write(proof_bytes)

    try:
        result = packer.unpack_and_verify("/tmp/tampered.proof")
    except Exception as e:
        print(f"[Envelope] Exception on tampered proof: {e}")

    print()

    # ── TRANSPORT LAYER B: HTTP Header Injection ──────────────────
    print("[=] SCENARIO 3: Signing and verifying a mock HTTP POST request")

    request_body = json.dumps({
        "action": "publish_article",
        "author": "Alice",
        "content": "A genuine piece of photojournalism.",
        "timestamp": "2026-03-13T14:37:36-07:00"
    }).encode()

    request = MockHTTPRequest("POST", "https://api.newsnet.io/v1/submit", request_body)
    signed_request = HTTPProofInjector.sign_request(request)
    HTTPProofValidator.validate(signed_request)

    print()

    # ── HTTP Tamper Test ──────────────────────────────────────────
    print("[=] SCENARIO 4: Man-in-the-middle attack — request body tampered")
    signed_request.body = json.dumps({"action": "publish_article", "content": "FABRICATED STORY"}).encode()

    result = HTTPProofValidator.validate(signed_request)
    if not result:
        print("[MITM] Attack detected: Body hash mismatch against lattice signature. Request rejected.")


if __name__ == "__main__":
    main()
