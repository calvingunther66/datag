/**
 * ndCrypto.js — N-Dimensional Lattice Cryptography Engine (LBE / LWE)
 *
 * Implements Log-Based Entropy (LBE) and Learning With Errors (LWE) concepts
 * inspired by Lattice-Based Cryptography. Data is mapped to high-dimensional
 * vectors, scrambled using orthogonal transformation matrices (Public Key), 
 * and injected with bounds-controlled Gaussian noise.
 */
import * as math from 'mathjs';

// =====================================================================
//  SEEDED PRNG — xoshiro256** (deterministic from seed)
// =====================================================================

class SeededRNG {
  constructor(seed) {
    this.s = new BigUint64Array(4);
    let s = BigInt(seed) | 0n;
    for (let i = 0; i < 4; i++) {
      s += 0x9e3779b97f4a7c15n;
      s = BigInt.asUintN(64, s);
      let z = s;
      z = BigInt.asUintN(64, (z ^ (z >> 30n)) * 0xbf58476d1ce4e5b9n);
      z = BigInt.asUintN(64, (z ^ (z >> 27n)) * 0x94d049bb133111ebn);
      z = z ^ (z >> 31n);
      this.s[i] = BigInt.asUintN(64, z);
    }
  }

  _rotl(x, k) {
    return BigInt.asUintN(64, (x << k) | (x >> (64n - k)));
  }

  nextU64() {
    const s = this.s;
    const result = BigInt.asUintN(64, this._rotl(BigInt.asUintN(64, s[1] * 5n), 7n) * 9n);
    const t = BigInt.asUintN(64, s[1] << 17n);
    s[2] ^= s[0];
    s[3] ^= s[1];
    s[1] ^= s[2];
    s[0] ^= s[3];
    s[2] ^= t;
    s[3] = this._rotl(s[3], 45n);
    for (let i = 0; i < 4; i++) s[i] = BigInt.asUintN(64, s[i]);
    return result;
  }

  nextFloat() {
    return Number(this.nextU64() >> 11n) / (2 ** 53);
  }

  /**
   * Generates a standard normal random variable ~ N(0, 1) via Box-Muller transform
   */
  nextGaussian(mean = 0, std = 1) {
    const u1 = Math.max(0.0000001, this.nextFloat());
    const u2 = this.nextFloat();
    const z0 = Math.sqrt(-2.0 * Math.log(u1)) * Math.cos(2.0 * Math.PI * u2);
    return z0 * std + mean;
  }
}

// =====================================================================
//  MODULE 1: The Entropy Harvester
// =====================================================================

/**
 * Simulates harvesting system entropy.
 * Collects a chunk of pseudo-random bytes and derives a SHA-256 determined integer seed.
 */
export async function harvestEntropy(maxBytes = 4096) {
  const rawData = new Uint8Array(maxBytes);
  crypto.getRandomValues(rawData);
  
  // Hash to create a cryptographically secure, dynamic seed
  const buffer = await crypto.subtle.digest('SHA-256', rawData);
  const hashArray = new Uint8Array(buffer);
  
  // Convert first 8 bytes of hash into a BigInt/numeric seed
  let seedValue = 0n;
  for (let i = 0; i < 8; i++) {
    seedValue |= BigInt(hashArray[i]) << BigInt(8 * i);
  }
  
  const hexFingerprint = Array.from(hashArray.slice(0, 8))
    .map(b => b.toString(16).padStart(2, '0'))
    .join('').toUpperCase();
    
  return { 
    seed: seedValue.toString(), 
    fingerprint: hexFingerprint.substring(0, 8),
    hexValue: hexFingerprint
  };
}

/** Convert string seed to numeric for PRNG */
function seedToNumber(seedStr) {
  // If numeric string, convert to int, otherwise parse hex/hash
  if (/^\d+$/.test(seedStr)) {
    return Number(BigInt(seedStr) & 0xFFFFFFFFFFFFFFFFn);
  }
  return parseInt(seedStr.substring(0, 16), 16);
}

// =====================================================================
//  MODULE 2: N-Dimensional Vector Space Encoder
// =====================================================================

/**
 * Converts text into ASCII values and reshapes it into an array of N-dimensional vectors.
 */
export function encodeVectorSpace(plaintext, dimensions) {
  const asciiValues = [];
  for (let i = 0; i < plaintext.length; i++) {
    asciiValues.push(plaintext.charCodeAt(i));
  }
  
  // Pad with null bytes (0) to fit into exact dimensional blocks
  const remainder = asciiValues.length % dimensions;
  if (remainder !== 0) {
    const paddingLength = dimensions - remainder;
    for (let i = 0; i < paddingLength; i++) {
      asciiValues.push(0);
    }
  }
  
  const vectors = [];
  for (let i = 0; i < asciiValues.length; i += dimensions) {
    vectors.push(asciiValues.slice(i, i + dimensions));
  }
  return vectors;
}

/**
 * Takes flat vectors and constructs the string from ASCII values, filtering out null padding.
 */
export function decodeVectorSpace(vectors) {
  const chars = [];
  for (const vector of vectors) {
    for (const val of vector) {
      const rounded = Math.round(val);
      if (rounded > 0) {
        chars.push(String.fromCharCode(rounded));
      }
    }
  }
  return chars.join('');
}


// =====================================================================
//  MODULE 3: Encryption & Decryption Engine
// =====================================================================

/**
 * Generates the Public/Private Key pair matrices via QR Decomposition
 */
export function generateLatticeKeys(dimensions, seedString, fingerprint) {
  const rng = new SeededRNG(seedToNumber(seedString));
  
  // 1. Create a random Gaussian matrix
  const randomMatrix = [];
  for (let i = 0; i < dimensions; i++) {
    const row = [];
    for (let j = 0; j < dimensions; j++) {
      row.push(rng.nextGaussian(0, 1));
    }
    randomMatrix.push(row);
  }
  
  // 2. Perform QR Decomposition to extract an orthogonal matrix (Q).
  // Orthogonal matrices act as perfect isometries (preserving distance),
  // keeping introduced noise mathematically scale-bounded.
  const qrResult = math.qr(randomMatrix);
  const Q = qrResult.Q.valueOf(); // Public Key (Transformation Matrix)
  
  return {
    dimensions,
    seed: seedString,
    fingerprint,
    publicKeyQ: Q,
    version: "Lattice-LWE-v1"
  };
}

/**
 * Scatters the encoded vectors across N-dimensional space.
 * C = (Q * V) + Noise
 */
export function encryptLBE(dataVectors, keySet) {
  const { dimensions, seed, publicKeyQ } = keySet;
  const rng = new SeededRNG(seedToNumber(seed));
  
  const ciphertextVectors = [];
  for (const vector of dataVectors) {
    // Generate cryptographic noise vector (LWE hardness mimic)
    const noise = [];
    for (let i = 0; i < dimensions; i++) {
      noise.push(rng.nextGaussian(0, 0.1));
    }
    
    // Matrix-vector multiplication: Q * V
    const transformed = new Array(dimensions).fill(0);
    for (let i = 0; i < dimensions; i++) {
      for (let j = 0; j < dimensions; j++) {
        transformed[i] += publicKeyQ[i][j] * vector[j];
      }
    }
    
    // Add noise layer
    const scattered = new Array(dimensions);
    for (let i = 0; i < dimensions; i++) {
      scattered[i] = transformed[i] + noise[i];
    }
    
    ciphertextVectors.push(scattered);
  }
  
  return {
    type: "CiphertextLayer",
    points: ciphertextVectors,
    metadata: {
      dimensions,
      fingerprint: keySet.fingerprint,
      chunks: ciphertextVectors.length
    }
  };
}

/**
 * Uses the private trapdoor (Q^T) to reverse the scattered space and zeroes out the noise.
 */
export function decryptLBE(encryptedData, keySet) {
  const { publicKeyQ, dimensions } = keySet;
  const { points } = encryptedData;
  
  // Private Key Trapdoor: The transpose of the Orthogonal Matrix Q is its exact inverse.
  const privateKeyTrapdoor = math.transpose(publicKeyQ);
  
  const decryptedVectors = [];
  for (const cVector of points) {
    // Reverse Transformation: V' = Q^T * C
    const reversed = new Array(dimensions).fill(0);
    for (let i = 0; i < dimensions; i++) {
      for (let j = 0; j < dimensions; j++) {
        reversed[i] += privateKeyTrapdoor[i][j] * cVector[j];
      }
    }
    
    // Filter noise by snapping/rounding to nearest integer (ASCII value)
    const cleanVector = reversed.map(Math.round);
    decryptedVectors.push(cleanVector);
  }
  
  return decodeVectorSpace(decryptedVectors);
}

// =====================================================================
//  3D PROJECTION FOR VISUALIZATION
// =====================================================================

/**
 * Projects high-dimensional scrambled vectors into 3D for visualization.
 * Uses consistent Johnson-Lindenstrauss random matrix projection.
 */
export function projectTo3D(points, dimensions, seedStr) {
  const rng = new SeededRNG(seedToNumber(seedStr) ^ 0xDEADBEEF);

  // Random projection matrix: 3 × N
  const projMatrix = [];
  const sqrtN = Math.sqrt(dimensions);
  for (let row = 0; row < 3; row++) {
    const r = new Float64Array(dimensions);
    for (let d = 0; d < dimensions; d++) {
      r[d] = -1.0 + rng.nextFloat() * 2.0; // Uniform [-1, 1]
    }
    projMatrix.push(r);
  }

  const positions = new Float32Array(points.length * 3);
  const pointIndices = new Float32Array(points.length);

  for (let p = 0; p < points.length; p++) {
    const pt = points[p];
    for (let axis = 0; axis < 3; axis++) {
      let sum = 0;
      const row = projMatrix[axis];
      for (let d = 0; d < dimensions; d++) {
        sum += (row[d] * pt[d]) / sqrtN;
      }
      positions[p * 3 + axis] = sum;
    }
    pointIndices[p] = p / (points.length - 1 || 1);
  }

  return { positions, pointIndices };
}

// =====================================================================
//  IMPORT / EXPORT
// =====================================================================

export function exportKeySet(keySet) {
  return JSON.stringify({
    version: keySet.version,
    dimensions: keySet.dimensions,
    seed: keySet.seed,
    fingerprint: keySet.fingerprint,
    // Warning: Public Key Q matrix can be massive in JSON. 
    // Usually, you only need to store the seed and recreate Q.
  });
}

export function importKeySet(json) {
  const obj = JSON.parse(json);
  // Regenerate Q matrix immediately from seed upon import
  return generateLatticeKeys(obj.dimensions, obj.seed, obj.fingerprint);
}

export function exportEncrypted(encData) {
  return JSON.stringify(encData);
}

export function importEncrypted(json) {
  return JSON.parse(json);
}
