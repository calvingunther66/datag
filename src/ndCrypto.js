/**
 * ndCrypto.js — N-Dimensional Encryption Engine
 *
 * Encodes data as coordinates in multi-thousand-dimensional space
 * using complex randomly generated key sets. The high dimensionality
 * makes brute-force reconstruction computationally infeasible.
 */

// ═══════════════════════════════════════════════════════════
//  SEEDED PRNG — xoshiro256** (deterministic from seed)
// ═══════════════════════════════════════════════════════════

class SeededRNG {
  constructor(seed) {
    // Initialize state from a numeric seed using splitmix64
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

  /** Returns a random uint64 */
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
    // Keep all state as uint64
    for (let i = 0; i < 4; i++) s[i] = BigInt.asUintN(64, s[i]);
    return result;
  }

  /** Returns a float in [0, 1) */
  nextFloat() {
    return Number(this.nextU64() >> 11n) / (2 ** 53);
  }

  /** Returns a float in [-1, 1) */
  nextSignedFloat() {
    return this.nextFloat() * 2 - 1;
  }

  /** Returns an integer in [0, max) */
  nextInt(max) {
    return Math.floor(this.nextFloat() * max);
  }
}

// ═══════════════════════════════════════════════════════════
//  KEY SET GENERATION
// ═══════════════════════════════════════════════════════════

/**
 * Generate a cryptographic seed (256-bit) from random bytes.
 * Returns a hex string.
 */
export function generateSeed() {
  const arr = new Uint8Array(32);
  crypto.getRandomValues(arr);
  return Array.from(arr, (b) => b.toString(16).padStart(2, '0')).join('');
}

/**
 * Convert a hex seed string to a BigInt-compatible number for the PRNG.
 */
function seedToNumber(hexSeed) {
  // Use first 16 hex chars (64 bits) as the numeric seed
  return parseInt(hexSeed.substring(0, 16), 16);
}

/**
 * Generate a complete key set for N-dimensional encryption.
 *
 * @param {object} options
 * @param {number} options.dimensions - Number of dimensions (100–10000+)
 * @param {number} options.chunkSize - Bytes per data chunk (default 4)
 * @param {string} [options.seed] - Hex seed string (auto-generated if omitted)
 * @returns {object} keySet
 */
export function generateKeySet({ dimensions = 1000, chunkSize = 4, seed = null } = {}) {
  if (!seed) seed = generateSeed();
  const rng = new SeededRNG(seedToNumber(seed));
  const n = dimensions;

  // 1. Scale vector: random scaling per dimension
  const scaleVector = new Float64Array(n);
  for (let i = 0; i < n; i++) {
    scaleVector[i] = 0.5 + rng.nextFloat() * 4.5; // scale in [0.5, 5.0]
  }

  // 2. Translation vector: random offsets
  const translationVector = new Float64Array(n);
  for (let i = 0; i < n; i++) {
    translationVector[i] = rng.nextSignedFloat() * 100;
  }

  // 3. Dimension permutation: random shuffle of [0..n-1]
  const permutation = new Uint32Array(n);
  for (let i = 0; i < n; i++) permutation[i] = i;
  // Fisher-Yates shuffle
  for (let i = n - 1; i > 0; i--) {
    const j = rng.nextInt(i + 1);
    [permutation[i], permutation[j]] = [permutation[j], permutation[i]];
  }

  // 4. Rotation seeds: for each pair of adjacent dimensions, a rotation angle
  const numRotations = Math.min(n - 1, n * 2); // plenty of rotations
  const rotationAngles = new Float64Array(numRotations);
  for (let i = 0; i < numRotations; i++) {
    rotationAngles[i] = rng.nextFloat() * Math.PI * 2;
  }

  // 5. XOR mask: random bytes for additional obfuscation
  const xorMask = new Uint8Array(256);
  for (let i = 0; i < 256; i++) {
    xorMask[i] = rng.nextInt(256);
  }

  // 6. Fingerprint: first 8 chars of the seed
  const fingerprint = seed.substring(0, 8).toUpperCase();

  return {
    version: 1,
    dimensions: n,
    chunkSize,
    seed,
    fingerprint,
    scaleVector,
    translationVector,
    permutation,
    rotationAngles,
    xorMask,
  };
}

// ═══════════════════════════════════════════════════════════
//  ENCRYPTION
// ═══════════════════════════════════════════════════════════

/**
 * Encrypt a string into N-dimensional coordinates.
 *
 * @param {string} data - Input text to encrypt
 * @param {object} keySet - Generated key set
 * @returns {{ points: number[][], metadata: object }}
 */
export function encrypt(data, keySet) {
  const { dimensions, chunkSize, scaleVector, translationVector, permutation, rotationAngles, xorMask } = keySet;
  const encoder = new TextEncoder();
  const bytes = encoder.encode(data);

  // XOR obfuscation pass
  const obfuscated = new Uint8Array(bytes.length);
  for (let i = 0; i < bytes.length; i++) {
    obfuscated[i] = bytes[i] ^ xorMask[i % xorMask.length];
  }

  // Pad to chunk size
  const padLen = chunkSize - (obfuscated.length % chunkSize);
  const padded = new Uint8Array(obfuscated.length + padLen);
  padded.set(obfuscated);
  // PKCS-like padding
  for (let i = obfuscated.length; i < padded.length; i++) {
    padded[i] = padLen;
  }

  const numChunks = padded.length / chunkSize;
  const points = [];

  for (let c = 0; c < numChunks; c++) {
    // Extract chunk bytes
    const chunk = padded.slice(c * chunkSize, (c + 1) * chunkSize);

    // Step 1: Map chunk bytes to initial N-dimensional coordinates
    // Each byte influences multiple dimensions via a spread function
    const coords = new Float64Array(dimensions);

    for (let b = 0; b < chunkSize; b++) {
      const byteVal = chunk[b] / 255.0; // Normalize to [0, 1]
      const chunkIdx = c; // chunk position adds variation

      // Each byte seeds coordinates across many dimensions
      const perByteDims = Math.floor(dimensions / chunkSize);
      const startDim = b * perByteDims;

      for (let d = 0; d < perByteDims; d++) {
        const dimIdx = (startDim + d) % dimensions;
        // Combine byte value, chunk index, and dimension index for unique mapping
        coords[dimIdx] += byteVal * Math.sin(d * 0.7 + chunkIdx * 1.3 + b * 2.1)
                        + byteVal * Math.cos(d * 1.1 + b * 0.3)
                        + (chunkIdx * 0.01);
      }

      // Also sprinkle across other dimensions
      for (let d = 0; d < 10; d++) {
        const dimIdx = (b * 37 + d * 73 + c * 11) % dimensions;
        coords[dimIdx] += byteVal * (d + 1) * 0.1;
      }
    }

    // Step 2: Apply rotations (pair-wise Givens rotations)
    for (let r = 0; r < rotationAngles.length; r++) {
      const angle = rotationAngles[r];
      const i = r % dimensions;
      const j = (r * 7 + 13) % dimensions;
      if (i === j) continue;

      const cosA = Math.cos(angle);
      const sinA = Math.sin(angle);
      const ci = coords[i];
      const cj = coords[j];
      coords[i] = ci * cosA - cj * sinA;
      coords[j] = ci * sinA + cj * cosA;
    }

    // Step 3: Apply permutation
    const permuted = new Float64Array(dimensions);
    for (let d = 0; d < dimensions; d++) {
      permuted[permutation[d]] = coords[d];
    }

    // Step 4: Scale and translate
    for (let d = 0; d < dimensions; d++) {
      permuted[d] = permuted[d] * scaleVector[d] + translationVector[d];
    }

    points.push(Array.from(permuted));
  }

  return {
    points,
    metadata: {
      version: 1,
      dimensions,
      chunkSize,
      numChunks,
      originalLength: bytes.length,
      fingerprint: keySet.fingerprint,
      timestamp: Date.now(),
    },
  };
}

// ═══════════════════════════════════════════════════════════
//  DECRYPTION
// ═══════════════════════════════════════════════════════════

/**
 * Decrypt N-dimensional coordinates back to the original string.
 *
 * @param {{ points: number[][], metadata: object }} encryptedData
 * @param {object} keySet
 * @returns {string} Decrypted text
 */
export function decrypt(encryptedData, keySet) {
  const { dimensions, chunkSize, scaleVector, translationVector, permutation, rotationAngles, xorMask } = keySet;
  const { points, metadata } = encryptedData;

  // Build inverse permutation
  const invPermutation = new Uint32Array(dimensions);
  for (let d = 0; d < dimensions; d++) {
    invPermutation[permutation[d]] = d;
  }

  const allBytes = [];

  for (let c = 0; c < points.length; c++) {
    const permuted = new Float64Array(points[c]);

    // Step 4 inverse: un-translate and un-scale
    for (let d = 0; d < dimensions; d++) {
      permuted[d] = (permuted[d] - translationVector[d]) / scaleVector[d];
    }

    // Step 3 inverse: un-permute
    const coords = new Float64Array(dimensions);
    for (let d = 0; d < dimensions; d++) {
      coords[d] = permuted[permutation[d]];
    }

    // Step 2 inverse: un-rotate (reverse order, negative angles)
    for (let r = rotationAngles.length - 1; r >= 0; r--) {
      const angle = -rotationAngles[r];
      const i = r % dimensions;
      const j = (r * 7 + 13) % dimensions;
      if (i === j) continue;

      const cosA = Math.cos(angle);
      const sinA = Math.sin(angle);
      const ci = coords[i];
      const cj = coords[j];
      coords[i] = ci * cosA - cj * sinA;
      coords[j] = ci * sinA + cj * cosA;
    }

    // Step 1 inverse: solve for byte values from coordinates
    // We use a least-squares approach: the forward mapping is linear in byteVal,
    // so we can reconstruct by building the mapping matrix and solving
    const chunkBytes = new Uint8Array(chunkSize);

    for (let b = 0; b < chunkSize; b++) {
      // Reconstruct byteVal by averaging the contributions
      let sumVal = 0;
      let sumWeight = 0;

      const perByteDims = Math.floor(dimensions / chunkSize);
      const startDim = b * perByteDims;

      for (let d = 0; d < perByteDims; d++) {
        const dimIdx = (startDim + d) % dimensions;
        const chunkIdx = c;

        const basis = Math.sin(d * 0.7 + chunkIdx * 1.3 + b * 2.1)
                    + Math.cos(d * 1.1 + b * 0.3);

        if (Math.abs(basis) > 0.01) {
          // Subtract the chunk offset contribution
          const adjusted = coords[dimIdx] - (chunkIdx * 0.01);
          const recovering = adjusted / basis;
          const weight = Math.abs(basis);
          sumVal += recovering * weight;
          sumWeight += weight;
        }
      }

      const recoveredNorm = sumWeight > 0 ? sumVal / sumWeight : 0;
      const byteVal = Math.round(recoveredNorm * 255);
      chunkBytes[b] = Math.max(0, Math.min(255, byteVal));
    }

    allBytes.push(...chunkBytes);
  }

  // Remove PKCS-like padding
  const originalLength = metadata.originalLength;
  const obfuscated = new Uint8Array(allBytes.slice(0, originalLength));

  // Un-XOR
  const decoded = new Uint8Array(originalLength);
  for (let i = 0; i < originalLength; i++) {
    decoded[i] = obfuscated[i] ^ xorMask[i % xorMask.length];
  }

  const decoder = new TextDecoder();
  return decoder.decode(decoded);
}

// ═══════════════════════════════════════════════════════════
//  3D PROJECTION FOR VISUALIZATION
// ═══════════════════════════════════════════════════════════

/**
 * Project N-dimensional encrypted points to 3D for visualization.
 * Uses random projection (Johnson-Lindenstrauss lemma).
 *
 * @param {number[][]} points - Array of N-D points
 * @param {number} dimensions - N
 * @param {string} seed - Key seed for deterministic projection
 * @returns {{ positions: Float32Array, pointIndices: Float32Array }}
 */
export function projectTo3D(points, dimensions, seed) {
  const rng = new SeededRNG(seedToNumber(seed) ^ 0xDEADBEEF);

  // Random projection matrix: 3 × N
  const projMatrix = [];
  const sqrtN = Math.sqrt(dimensions);
  for (let row = 0; row < 3; row++) {
    const r = new Float64Array(dimensions);
    for (let d = 0; d < dimensions; d++) {
      r[d] = rng.nextSignedFloat() / sqrtN;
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
        sum += row[d] * pt[d];
      }
      positions[p * 3 + axis] = sum;
    }
    pointIndices[p] = p / (points.length - 1 || 1);
  }

  return { positions, pointIndices };
}

// ═══════════════════════════════════════════════════════════
//  IMPORT / EXPORT
// ═══════════════════════════════════════════════════════════

/**
 * Export a key set to a JSON string (serializable).
 */
export function exportKeySet(keySet) {
  return JSON.stringify({
    version: keySet.version,
    dimensions: keySet.dimensions,
    chunkSize: keySet.chunkSize,
    seed: keySet.seed,
    fingerprint: keySet.fingerprint,
  });
}

/**
 * Import a key set from JSON and regenerate derived fields.
 */
export function importKeySet(json) {
  const obj = JSON.parse(json);
  return generateKeySet({
    dimensions: obj.dimensions,
    chunkSize: obj.chunkSize,
    seed: obj.seed,
  });
}

/**
 * Export encrypted data to JSON.
 */
export function exportEncrypted(encData) {
  return JSON.stringify(encData);
}

/**
 * Import encrypted data from JSON.
 */
export function importEncrypted(json) {
  return JSON.parse(json);
}
