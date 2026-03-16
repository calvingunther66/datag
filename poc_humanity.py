"""
Proof of Humanity — N-Dimensional Environmental Notary
Cryptographically binds a simulated photograph to a multidimensional
snapshot of environmental, physical, and hardware-level entropy using
Lattice-Based Cryptography (LWE).
"""

import os
import time
import hashlib
import json
import numpy as np
import random

# =====================================================================
# Cryptographic Core: N-Dimensional Vector Space & LWE Engine
# (Re-used from previous PoC)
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
    Simulates real-time environmental data capture at the exact millisecond 
    a photo is taken to create a unique ambient fingerprint.
    """
    @staticmethod
    def capture_ambient_rf():
        """Generates mock Wi-Fi MACs, BLE beacons, and Cellular towers."""
        def random_mac():
            return ":".join([f"{random.randint(0, 255):02x}" for _ in range(6)])
            
        return {
            "wifi_networks": [
                {"bssid": random_mac(), "rssi": random.randint(-90, -30)} for _ in range(5)
            ],
            "ble_beacons": [
                {"mac": random_mac(), "rssi": random.randint(-100, -40)} for _ in range(3)
            ],
            "cellular_tower": {
                "cell_id": random.randint(10000, 99999), 
                "mcc": 310, "mnc": 410, 
                "signal_strength": random.randint(-110, -50)
            }
        }

    @staticmethod
    def capture_micro_physics():
        """
        Simulates micro-fluctuations from an accelerometer and gyroscope 
        representing the natural tremor and heartbeat of a human holding the device.
        """
        return {
            "accelerometer_tremor": {
                "x": random.gauss(0, 0.05), # Subtle shaking
                "y": random.gauss(0, 0.05),
                "z": random.gauss(9.81, 0.02) # Gravity + hand jitter
            },
            "gyroscope_drift": {
                "x": random.gauss(0, 0.01),
                "y": random.gauss(0, 0.01),
                "z": random.gauss(0, 0.01)
            }
        }

    @classmethod
    def generate_fingerprint(cls):
        return {
            "timestamp_ms": int(time.time() * 1000),
            "rf_environment": cls.capture_ambient_rf(),
            "physics_telemetry": cls.capture_micro_physics()
        }

# =====================================================================
# MODULE 2: Liveness & Hardware Attestation
# =====================================================================

class HardwareAttestation:
    """
    Simulates secure enclave hardware tokens and 3D spatial awareness
    to prove physical presence rather than a injected 2D image.
    """
    @staticmethod
    def capture_lidar_hash():
        """Simulates a depth-map geometry hash of the physical scene."""
        # A real implementation would hash the raw ToF/LiDAR depth array
        mock_depth_data = os.urandom(1024) 
        return hashlib.sha256(mock_depth_data).hexdigest()

    @staticmethod
    def get_secure_enclave_token():
        """Simulates a cryptographic signature from a device's TEE/Secure Enclave."""
        # Represents an un-forgeable hardware-backed token confirming the camera 
        # API was invoked by physical hardware, not a virtual machine.
        return "TEE_ATTESTATION_TOKEN_" + hashlib.sha256(os.urandom(32)).hexdigest()[:16]

    @classmethod
    def generate_liveness_data(cls):
        return {
            "lidar_depth_hash": cls.capture_lidar_hash(),
            "secure_enclave_token": cls.get_secure_enclave_token()
        }

# =====================================================================
# MODULE 3: The Humanity Hash & N-Dimensional Notary
# =====================================================================

class ProofOfHumanityNotary:
    def __init__(self, n_dimensions=100):
        self.n_dimensions = n_dimensions
        self.encoder = VectorEncoder(n=self.n_dimensions)

    def generate_humanity_seed(self, image_hash: str, ambient_data: dict, liveness_data: dict) -> bytes:
        """
        Concatenates the target photo hash, the ambient RF/Physics fingerprint,
        and hardware liveness tokens into a master SHA-256 Humanity Hash.
        """
        payload = json.dumps({
            "image": image_hash,
            "ambient": ambient_data,
            "liveness": liveness_data
        }, sort_keys=True)
        
        return hashlib.sha256(payload.encode('utf-8')).digest()

    def seal_humanity_proof(self, humanity_seed_bytes: bytes, verification_payload: str):
        """
        Encrypts the verification payload (e.g. 'HUMAN_VERIFIED_TRUE') into an 
        N-Dimensional lattice using the Humanity Hash as the deterministic engine seed.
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

    def verify_exif_proof(self, mock_exif_data: dict, target_image_hash: str) -> bool:
        """
        Reads the mock EXIF data containing the scattered points and ambient snapshot,
        re-derives the Humanity Hash, rebuilds the trapdoor, and checks for the payload.
        """
        print("\n[Verifier] Initiating Proof of Humanity validation...")
        
        ambient_data = mock_exif_data["ambient_fingerprint"]
        liveness_data = mock_exif_data["liveness_data"]
        ciphertext_list = mock_exif_data["proof_ciphertext"]
        
        # 1. Re-derive the Humanity Seed exactly as the notary did
        # This securely binds the photo + the environment together. 
        # If the photo was altered, or the environmental data tampered with, 
        # the seed changes completely.
        notary = ProofOfHumanityNotary(n_dimensions=self.n_dimensions)
        derived_seed = notary.generate_humanity_seed(target_image_hash, ambient_data, liveness_data)
        
        # 2. Re-initialize the cryptographic engine with the derived seed
        # If the seed is precisely correct, the engine will generate the EXACT 
        # orthogonal transformation matrix and trapdoor used during sealing.
        engine = NDimensionalCryptoEngine(seed_bytes=derived_seed, n=self.n_dimensions)
        
        # 3. Decrypt the spatial coordinates
        ciphertext_vectors = np.array(ciphertext_list)
        decrypted_raw = engine.decrypt(ciphertext_vectors)
        recovered_payload = self.encoder.decode(decrypted_raw)
        
        print(f"[Verifier] Extracted Payload: '{recovered_payload}'")
        
        # 4. Final Validation
        if recovered_payload == "HUMAN_VERIFIED_TRUE":
            print("[Verifier] Result: PASSED. Cryptographic cryptobinding verified.")
            return True
        else:
            print("[Verifier] Result: FAILED. Hash mismatch or invalid trapdoor derivation.")
            return False

# =====================================================================
# MAIN EXECUTION BLOCK (End-to-End Test)
# =====================================================================

def main():
    print("=== Proof of Humanity: N-Dimensional Entropy Binding ===\n")
    N_DIMS = 100
    
    # -- STEP 1: Capture Phase --
    print("[Camera Action] 📸 Snap! Photograph taken.")
    mock_photo_data = b"fake_jpeg_bytes_0101010"
    photo_hash = hashlib.sha256(mock_photo_data).hexdigest()
    
    # Harvest the ambient and liveness snapshots at the exact millisecond
    print("[Sensors] Capturing RF envelope, Physics telemetry, and Hardware tokens...")
    ambient_fingerprint = SensorFusion.generate_fingerprint()
    liveness_data = HardwareAttestation.generate_liveness_data()
    
    print("\n   -> Sample Sensor Telemetry:")
    print(f"      Wifi BSSIDs seen: {len(ambient_fingerprint['rf_environment']['wifi_networks'])}")
    print(f"      Accel Tremor Z-axis: {ambient_fingerprint['physics_telemetry']['accelerometer_tremor']['z']:.4f} m/s^2")
    print(f"      LiDAR depth hash: {liveness_data['lidar_depth_hash'][:16]}...")
    print(f"      Hardware Token: {liveness_data['secure_enclave_token']}")

    # -- STEP 2: Notarization Phase --
    print("\n[Notary] Fusing data into Master Humanity Hash...")
    notary = ProofOfHumanityNotary(n_dimensions=N_DIMS)
    humanity_seed = notary.generate_humanity_seed(photo_hash, ambient_fingerprint, liveness_data)
    
    VERIFICATION_PAYLOAD = "HUMAN_VERIFIED_TRUE"
    print(f"[Notary] Sealing payload '{VERIFICATION_PAYLOAD}' into {N_DIMS}-D lattice space...")
    ciphertext_vectors, public_key = notary.seal_humanity_proof(humanity_seed, VERIFICATION_PAYLOAD)
    
    # -- STEP 3: EXIF Injection --
    print("[System] Injecting ciphertext and environmental data into Image EXIF metadata...")
    import datetime
    mock_exif_metadata = {
        "timestamp_iso": datetime.datetime.now().isoformat(),
        "ambient_fingerprint": ambient_fingerprint,
        "liveness_data": liveness_data,
        "proof_ciphertext": ciphertext_vectors.tolist()  # Save scattered points to metadata
    }
    
    # -- STEP 4: Verification Phase --
    # Imagine this happens on a server later: It receives the photo and its EXIF data.
    verifier = ProofVerifier(n_dimensions=N_DIMS)
    
    # Verification SUCCESS test
    is_valid = verifier.verify_exif_proof(mock_exif_metadata, photo_hash)
    
    # Verification FAILURE test (Tampering with the photo)
    print("\n[Attacker] Modifying the photo pixels slightly...")
    tampered_photo_hash = hashlib.sha256(b"fake_jpeg_bytes_0101011").hexdigest()
    
    print("\n[Verifier] Initiating Proof of Humanity validation on TAMPERED photo...")
    try:
        is_tampered_valid = verifier.verify_exif_proof(mock_exif_metadata, tampered_photo_hash)
    except Exception as e:
        is_tampered_valid = False
        print(f"[Verifier] Result: FAILED. Mathematical structure collapsed: {e}")
        
    if not is_tampered_valid:
        print("\n[+] Success: Tampered photo was correctly rejected by the N-Dimensional constraint.")

if __name__ == "__main__":
    main()
