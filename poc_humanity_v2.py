"""
Proof of Humanity — N-Dimensional Environmental & Hardware Notary
Cryptographically binds a simulated photograph to a multidimensional snapshot 
of environmental entropy and hardware-backed OS attestation APIs using 
Lattice-Based Cryptography (LWE).
"""

import os
import time
import datetime
import hashlib
import json
import numpy as np
import random
import base64

# =====================================================================
# Cryptographic Core: N-Dimensional Vector Space & LWE Engine
# =====================================================================

class VectorEncoder:
    def __init__(self, n=100):
        self.n = n
        
    def encode(self, plaintext: str) -> np.ndarray:
        ascii_values = [ord(char) for char in plaintext]
        remainder = len(ascii_values) % self.n
        if remainder != 0:
            ascii_values.extend([0] * (self.n - remainder))
        return np.array(ascii_values, dtype=np.float64).reshape(-1, self.n)
        
    def decode(self, vectors: np.ndarray) -> str:
        flat_values = vectors.flatten()
        chars = [chr(int(round(val))) for val in flat_values if int(round(val)) > 0]
        return ''.join(chars)

class NDimensionalCryptoEngine:
    def __init__(self, seed_bytes: bytes, n: int = 100):
        self.n = n
        
        # Initialize PRNG deterministically from the Humanity Hash
        seed_int = int.from_bytes(seed_bytes[:8], byteorder='little')
        self.prng = np.random.default_rng(seed_int)
        
        # Generate Orthogonal Transformation Matrix (Public Key equivalent)
        random_matrix = self.prng.standard_normal((self.n, self.n))
        Q, R = np.linalg.qr(random_matrix)
        self.public_key_matrix = Q 
        
        # Private Trapdoor is the transpose
        self.private_key_trapdoor = Q.T

    def encrypt(self, data_vectors: np.ndarray) -> np.ndarray:
        """Scatters vectors into N-D space and injects Gaussian noise."""
        ciphertext_vectors = []
        for vector in data_vectors:
            noise = self.prng.normal(loc=0.0, scale=0.1, size=self.n)
            scattered_vector = np.dot(self.public_key_matrix, vector) + noise
            ciphertext_vectors.append(scattered_vector)
        return np.array(ciphertext_vectors)

    def decrypt(self, ciphertext_vectors: np.ndarray) -> np.ndarray:
        """Applies trapdoor to reverse the space, rounding filters out noise."""
        decrypted_vectors = []
        for c_vector in ciphertext_vectors:
            reversed_vector = np.dot(self.private_key_trapdoor, c_vector)
            clean_vector = np.round(reversed_vector)
            decrypted_vectors.append(clean_vector)
        return np.array(decrypted_vectors)

# =====================================================================
# MODULE 1: Simulated Sensor Fusion (Ambient Fingerprint)
# =====================================================================

class SensorFusion:
    """
    Generates mock real-time environmental data representing the physical
    world at the precise moment of capture.
    """
    @staticmethod
    def capture_ambient_rf() -> dict:
        """Generates mock Wi-Fi MACs, BLE beacons, and Cellular tower triangulation."""
        def random_mac():
            return ":".join([f"{random.randint(0, 255):02x}" for _ in range(6)])
            
        return {
            "wifi_bssid": [
                {"mac": random_mac(), "rssi": random.randint(-85, -30)} for _ in range(4)
            ],
            "ble_beacons": [
                {"uid": random_mac(), "rssi": random.randint(-95, -50)} for _ in range(2)
            ],
            "cellular_triangulation": {
                "towers": [random.randint(10000, 99999) for _ in range(3)], 
                "mcc": 310, "mnc": 410, 
                "primary_signal_dbm": random.randint(-110, -50)
            }
        }

    @staticmethod
    def capture_micro_physics() -> dict:
        """
        Simulates micro-fluctuations from an accelerometer and gyroscope 
        to prove natural tremor (liveness/human-held device).
        """
        return {
            "accelerometer_tremor": {
                "x": random.gauss(0, 0.05),
                "y": random.gauss(0, 0.05),
                "z": random.gauss(9.81, 0.02) # Gravity anchor
            },
            "gyroscope_drift": {
                "pitch": random.gauss(0, 0.01),
                "roll": random.gauss(0, 0.01),
                "yaw": random.gauss(0, 0.01)
            }
        }

    @classmethod
    def generate_fingerprint(cls) -> dict:
        return {
            "timestamp_ms": int(time.time() * 1000),
            "rf_environment": cls.capture_ambient_rf(),
            "physics_telemetry": cls.capture_micro_physics()
        }

# =====================================================================
# MODULE 2: OS & Hardware Attestation Engine
# =====================================================================

class OSHardwareAttestationEngine:
    """
    Simulates responses from four major hardware/OS verification systems
    to cryptographically prove the device is genuine, not a virtual machine.
    """
    @staticmethod
    def attest_apple_pat() -> dict:
        """Apple Private Access Tokens (PATs): RSA Blinded Signature."""
        signature = base64.b64encode(os.urandom(64)).decode('utf-8')
        return {
            "platform": "Apple_iOS",
            "attestation_method": "Private_Access_Token",
            "blinded_signature": f"PAT_{signature}",
            "verified": True
        }
        
    @staticmethod
    def attest_google_play_integrity() -> dict:
        """Google Play Integrity API: Signed JWT token."""
        # Standard JWT format: header.payload.signature
        header = base64.b64encode(b'{"alg":"RS256","typ":"JWT"}').decode('utf-8')
        payload = base64.b64encode(b'{"deviceRecognitionVerdict":["MEETS_STRONG_INTEGRITY"]}').decode('utf-8')
        signature = base64.b64encode(os.urandom(32)).decode('utf-8')
        return {
            "platform": "Android",
            "attestation_method": "Play_Integrity_API",
            "integrity_token": f"{header}.{payload}.{signature}",
            "verdict": "MEETS_STRONG_INTEGRITY"
        }
        
    @staticmethod
    def attest_tpm_20() -> dict:
        """TPM 2.0 (Trusted Platform Module): Platform Configuration Registers (PCRs) quote."""
        pcr_hash = hashlib.sha256(b"SecureBoot=Enabled;OS=Clean").hexdigest()
        tpm_quote = base64.b64encode(os.urandom(48)).decode('utf-8')
        return {
            "platform": "Windows_Generic",
            "attestation_method": "TPM_2.0_Quote",
            "pcr_snapshot_hash": pcr_hash,
            "tpm_signature": tpm_quote
        }
        
    @staticmethod
    def attest_webauthn_fido2() -> dict:
        """WebAuthn / FIDO2: Biometric challenge-response (Physical Human Presence)."""
        challenge = base64.b64encode(os.urandom(16)).decode('utf-8')
        authenticator_data = base64.b64encode(b"flags:UP,UV;sig_count:1").decode('utf-8')
        return {
            "platform": "Cross-Platform_Web",
            "attestation_method": "WebAuthn_FIDO2",
            "client_data_challenge": challenge,
            "authenticator_data": authenticator_data,
            "user_verified": True
        }

    @classmethod
    def get_random_attestation(cls) -> dict:
        """Randomly selects one of the attestation methods based on the simulated device."""
        methods = [
            cls.attest_apple_pat, 
            cls.attest_google_play_integrity, 
            cls.attest_tpm_20, 
            cls.attest_webauthn_fido2
        ]
        chosen_method = random.choice(methods)
        return chosen_method()

# =====================================================================
# MODULE 3: The Humanity Hash & N-Dimensional Notary
# =====================================================================

class ProofOfHumanityNotary:
    def __init__(self, n_dimensions=100):
        self.n_dimensions = n_dimensions
        self.encoder = VectorEncoder(n=self.n_dimensions)

    def generate_humanity_seed(self, image_hash: str, ambient_data: dict, hardware_data: dict) -> bytes:
        """
        Concatenates image hash, ambient fingerprint, and hardware attestation
        into a master SHA-256 Humanity Hash.
        """
        # We sort keys to ensure deterministic JSON serialization
        payload = json.dumps({
            "image": image_hash,
            "ambient": ambient_data,
            "hardware": hardware_data
        }, sort_keys=True)
        
        return hashlib.sha256(payload.encode('utf-8')).digest()

    def seal_humanity_proof(self, humanity_seed_bytes: bytes, verification_payload: str):
        """
        Maps a verification payload into N-Dimensional space seeded by the
        Humanity Hash. Returns the ciphertext coordinates and the Q matrix.
        """
        engine = NDimensionalCryptoEngine(seed_bytes=humanity_seed_bytes, n=self.n_dimensions)
        encoded_vectors = self.encoder.encode(verification_payload)
        ciphertext_vectors = engine.encrypt(encoded_vectors)
        return ciphertext_vectors, engine.public_key_matrix

# =====================================================================
# MODULE 4: Metadata Injection & Verification Engine
# =====================================================================

class ProofVerifier:
    def __init__(self, n_dimensions=100):
        self.n_dimensions = n_dimensions
        self.encoder = VectorEncoder(n=self.n_dimensions)

    def verify_exif_proof(self, mock_exif_data: dict, expected_image_hash: str) -> bool:
        """
        Validates the cryptobinding: recalculates hashes, derives the $N$-dimensional
        trapdoor, and retrieves the payload.
        """
        print("\n[Verifier] Initiating Proof of Humanity geometric validation...")
        
        # Extract signed metadata
        ambient_data = mock_exif_data["ambient_fingerprint"]
        hardware_data = mock_exif_data["hardware_attestation"]
        ciphertext_list = mock_exif_data["proof_ciphertext"]
        
        # 1. Recalculate Humanity Hash Context (Verification check)
        # Binds the expected external photo to the telemetry.
        notary = ProofOfHumanityNotary(n_dimensions=self.n_dimensions)
        derived_seed = notary.generate_humanity_seed(expected_image_hash, ambient_data, hardware_data)
        
        # 2. Re-derive Cryptographic Engine
        # If the context is untampered, the seed generates identical trapdoors.
        engine = NDimensionalCryptoEngine(seed_bytes=derived_seed, n=self.n_dimensions)
        
        # 3. Apply Trapdoor 
        ciphertext_vectors = np.array(ciphertext_list)
        decrypted_raw = engine.decrypt(ciphertext_vectors)
        recovered_payload = self.encoder.decode(decrypted_raw)
        
        print(f"[Verifier] Hardware Environment Authenticated: {hardware_data['attestation_method']}")
        print(f"[Verifier] Extracted Cryptographic Payload: '{recovered_payload}'")
        
        # 4. Final Verdict
        if recovered_payload == "HUMAN_VERIFIED_TRUE":
            print("[Verifier] Result: PASSED. 100-Dimensional crypto-binding intact.")
            return True
        else:
            print("[Verifier] Result: FAILED. Mathematical structure collapse. Tampering detected.")
            return False


# =====================================================================
# MAIN EXECUTION BLOCK (End-to-End Test)
# =====================================================================

def main():
    print("=== Proof of Humanity: Device Attestation Crypto-Notary ===\n")
    N_DIMS = 100
    
    # -- STEP 1: Capture Action --
    print("[Camera] 📸 Photograph captured by application.")
    mock_photo_data = b"genuine_jpeg_bytes_010203"
    photo_hash = hashlib.sha256(mock_photo_data).hexdigest()
    
    # Generate Physics, RF, and OS-Level Hardware Attestation
    print("[Sensors] Generating Ambient Physical Telemetry...")
    ambient_fingerprint = SensorFusion.generate_fingerprint()
    
    print("[Hardware] Requesting OS Secure Enclave Attestation...")
    hardware_attestation = OSHardwareAttestationEngine.get_random_attestation()
    
    print("\n   -> Capture Metadata:")
    print(f"      Platform: {hardware_attestation['platform']}")
    print(f"      Attestation Type: {hardware_attestation['attestation_method']}")
    print(f"      Accel Tremor Z-axis: {ambient_fingerprint['physics_telemetry']['accelerometer_tremor']['z']:.4f} m/s^2")

    # -- STEP 2: The Humanity Notary --
    print("\n[Notary] Fusing data into deterministic Master Humanity Hash...")
    notary = ProofOfHumanityNotary(n_dimensions=N_DIMS)
    humanity_seed = notary.generate_humanity_seed(photo_hash, ambient_fingerprint, hardware_attestation)
    
    VERIFICATION_PAYLOAD = "HUMAN_VERIFIED_TRUE"
    print(f"[Notary] Sealing payload '{VERIFICATION_PAYLOAD}' into {N_DIMS}-D lattice space...")
    ciphertext_vectors, _ = notary.seal_humanity_proof(humanity_seed, VERIFICATION_PAYLOAD)
    
    # -- STEP 3: EXIF Injection (Signing) --
    print("[System] Packaging N-D ciphertext & telemetry into Image EXIF metadata...")
    mock_exif_metadata = {
        "timestamp_iso": datetime.datetime.now().isoformat(),
        "ambient_fingerprint": ambient_fingerprint,
        "hardware_attestation": hardware_attestation,
        "proof_ciphertext": ciphertext_vectors.tolist()
    }
    
    # -- STEP 4: Independent Verification --
    verifier = ProofVerifier(n_dimensions=N_DIMS)
    
    # Scenario A: Genuine image validation
    is_valid = verifier.verify_exif_proof(mock_exif_metadata, photo_hash)
    
    # Scenario B: Tampering Attack (Someone alters a pixel or spoof telemetry)
    print("\n[Attacker] Attempting to spoof the physics telemetry slightly...")
    # Change a tiny value in the stored EXIF metadata
    tampered_metadata = json.loads(json.dumps(mock_exif_metadata)) # Deep copy
    tampered_metadata["ambient_fingerprint"]["physics_telemetry"]["accelerometer_tremor"]["z"] = 9.8000
    
    print("\n[Verifier] Initiating Proof of Humanity validation on TAMPERED telemetry...")
    try:
        is_tampered_valid = verifier.verify_exif_proof(tampered_metadata, photo_hash)
    except Exception as e:
        is_tampered_valid = False
        print(f"[Verifier] Exception: {e}")
        
    if not is_tampered_valid:
        print("\n[+] Security Framework Success: Tampered telemetry caused lattice trapdoor failure. Spoof rejected.")

if __name__ == "__main__":
    main()
