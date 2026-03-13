/**
 * mathEngine.js — Expression compilation and mesh data generation using mathjs
 * Supports 3D surfaces, parametric curves/surfaces, and N-dimensional visualization
 */
import { compile, evaluate } from 'mathjs';

/**
 * Compile a mathematical expression string.
 * Returns a compiled mathjs expression or null on error.
 */
export function compileExpression(expr) {
  try {
    return compile(expr);
  } catch (e) {
    return null;
  }
}

/**
 * Safely evaluate a compiled expression with a given scope.
 */
export function safeEval(compiled, scope) {
  try {
    const result = compiled.evaluate(scope);
    return typeof result === 'number' && isFinite(result) ? result : NaN;
  } catch {
    return NaN;
  }
}

/**
 * Generate surface mesh data for z = f(x, y).
 * Returns { positions: Float32Array, indices: Uint32Array, zMin, zMax, cols, rows }
 */
export function generateExplicitSurface(exprStr, xMin, xMax, yMin, yMax, resolution, tValue = 0) {
  const compiled = compileExpression(exprStr);
  if (!compiled) throw new Error(`Cannot parse: ${exprStr}`);

  const cols = resolution;
  const rows = resolution;
  const dx = (xMax - xMin) / (cols - 1);
  const dy = (yMax - yMin) / (rows - 1);
  const positions = new Float32Array(cols * rows * 3);
  let zMin = Infinity, zMax = -Infinity;

  for (let j = 0; j < rows; j++) {
    for (let i = 0; i < cols; i++) {
      const x = xMin + i * dx;
      const y = yMin + j * dy;
      const z = safeEval(compiled, { x, y, t: tValue });
      const idx = (j * cols + i) * 3;
      positions[idx] = x;
      positions[idx + 1] = y;
      positions[idx + 2] = isNaN(z) ? 0 : z;
      if (!isNaN(z)) {
        if (z < zMin) zMin = z;
        if (z > zMax) zMax = z;
      }
    }
  }

  // Build triangle indices
  const indices = new Uint32Array((cols - 1) * (rows - 1) * 6);
  let ptr = 0;
  for (let j = 0; j < rows - 1; j++) {
    for (let i = 0; i < cols - 1; i++) {
      const a = j * cols + i;
      const b = a + 1;
      const c = a + cols;
      const d = c + 1;
      indices[ptr++] = a; indices[ptr++] = c; indices[ptr++] = b;
      indices[ptr++] = b; indices[ptr++] = c; indices[ptr++] = d;
    }
  }

  return { positions, indices, zMin, zMax, cols, rows };
}

/**
 * Generate parametric surface r(u, v) = (fx(u,v), fy(u,v), fz(u,v)).
 */
export function generateParametricSurface(exprX, exprY, exprZ, uMin, uMax, vMin, vMax, resolution, tValue = 0) {
  const cx = compileExpression(exprX);
  const cy = compileExpression(exprY);
  const cz = compileExpression(exprZ);
  if (!cx || !cy || !cz) throw new Error('Cannot parse parametric expressions');

  const cols = resolution;
  const rows = resolution;
  const du = (uMax - uMin) / (cols - 1);
  const dv = (vMax - vMin) / (rows - 1);
  const positions = new Float32Array(cols * rows * 3);
  let zMin = Infinity, zMax = -Infinity;

  for (let j = 0; j < rows; j++) {
    for (let i = 0; i < cols; i++) {
      const u = uMin + i * du;
      const v = vMin + j * dv;
      const scope = { u, v, t: tValue };
      const x = safeEval(cx, scope);
      const y = safeEval(cy, scope);
      const z = safeEval(cz, scope);
      const idx = (j * cols + i) * 3;
      positions[idx] = isNaN(x) ? 0 : x;
      positions[idx + 1] = isNaN(y) ? 0 : y;
      positions[idx + 2] = isNaN(z) ? 0 : z;
      if (!isNaN(z)) {
        if (z < zMin) zMin = z;
        if (z > zMax) zMax = z;
      }
    }
  }

  const indices = new Uint32Array((cols - 1) * (rows - 1) * 6);
  let ptr = 0;
  for (let j = 0; j < rows - 1; j++) {
    for (let i = 0; i < cols - 1; i++) {
      const a = j * cols + i;
      const b = a + 1;
      const c = a + cols;
      const d = c + 1;
      indices[ptr++] = a; indices[ptr++] = c; indices[ptr++] = b;
      indices[ptr++] = b; indices[ptr++] = c; indices[ptr++] = d;
    }
  }

  return { positions, indices, zMin, zMax, cols, rows };
}

/**
 * Generate parametric curve r(t) = (fx(t), fy(t), fz(t)).
 * Returns { positions: Float32Array }
 */
export function generateParametricCurve(exprX, exprY, exprZ, tMin, tMax, numPoints = 1000) {
  const cx = compileExpression(exprX);
  const cy = compileExpression(exprY);
  const cz = compileExpression(exprZ);
  if (!cx || !cy || !cz) throw new Error('Cannot parse parametric curve expressions');

  const dt = (tMax - tMin) / (numPoints - 1);
  const positions = new Float32Array(numPoints * 3);

  for (let i = 0; i < numPoints; i++) {
    const t = tMin + i * dt;
    const scope = { t };
    const x = safeEval(cx, scope);
    const y = safeEval(cy, scope);
    const z = safeEval(cz, scope);
    const idx = i * 3;
    positions[idx] = isNaN(x) ? 0 : x;
    positions[idx + 1] = isNaN(y) ? 0 : y;
    positions[idx + 2] = isNaN(z) ? 0 : z;
  }

  return { positions };
}


// ═══════════════════════════════════════════════════════════
//  N-DIMENSIONAL VISUALIZATION
// ═══════════════════════════════════════════════════════════

/**
 * Generate an N-dimensional surface using the SLICING technique.
 *
 * Two chosen variables sweep over a 2D grid (→ X,Y axes),
 * the expression computes the Z value,
 * and all other variables are fixed at slider values.
 *
 * @param {string} exprStr - The expression, e.g. "sin(sqrt(x1^2 + x2^2 + x3^2))"
 * @param {{ name: string, min: number, max: number }} axis1 - Variable for X axis
 * @param {{ name: string, min: number, max: number }} axis2 - Variable for Y axis
 * @param {{ name: string, value: number }[]} extraDims - Fixed slider values for all other dims
 * @param {number} resolution - Grid resolution
 * @returns {{ positions, indices, zMin, zMax, cols, rows, extraValues }}
 */
export function generateNDSliceSurface(exprStr, axis1, axis2, extraDims, resolution) {
  const compiled = compileExpression(exprStr);
  if (!compiled) throw new Error(`Cannot parse: ${exprStr}`);

  const cols = resolution;
  const rows = resolution;
  const dx = (axis1.max - axis1.min) / (cols - 1);
  const dy = (axis2.max - axis2.min) / (rows - 1);
  const positions = new Float32Array(cols * rows * 3);
  let zMin = Infinity, zMax = -Infinity;

  // Build fixed scope from extra dims
  const fixedScope = {};
  for (const dim of extraDims) {
    fixedScope[dim.name] = dim.value;
  }

  for (let j = 0; j < rows; j++) {
    for (let i = 0; i < cols; i++) {
      const v1 = axis1.min + i * dx;
      const v2 = axis2.min + j * dy;
      const scope = { ...fixedScope, [axis1.name]: v1, [axis2.name]: v2 };
      const z = safeEval(compiled, scope);
      const idx = (j * cols + i) * 3;
      positions[idx] = v1;
      positions[idx + 1] = v2;
      positions[idx + 2] = isNaN(z) ? 0 : z;
      if (!isNaN(z)) {
        if (z < zMin) zMin = z;
        if (z > zMax) zMax = z;
      }
    }
  }

  const indices = new Uint32Array((cols - 1) * (rows - 1) * 6);
  let ptr = 0;
  for (let j = 0; j < rows - 1; j++) {
    for (let i = 0; i < cols - 1; i++) {
      const a = j * cols + i;
      const b = a + 1;
      const c = a + cols;
      const d = c + 1;
      indices[ptr++] = a; indices[ptr++] = c; indices[ptr++] = b;
      indices[ptr++] = b; indices[ptr++] = c; indices[ptr++] = d;
    }
  }

  return { positions, indices, zMin, zMax, cols, rows };
}

/**
 * Generate an N-dimensional point cloud with visual encoding channels.
 *
 * For each point on a 2D grid of (axis1, axis2):
 *   - Position: (axis1, axis2, exprZ evaluated)
 *   - Extra channels: additional expressions evaluated → color, size, opacity
 *
 * @param {string} exprZ - Expression for Z position
 * @param {string[]} encodingExprs - Expressions for extra visual channels (color, size, opacity, ...)
 * @param {{ name: string, min: number, max: number }} axis1
 * @param {{ name: string, min: number, max: number }} axis2
 * @param {{ name: string, value: number }[]} extraDims
 * @param {number} resolution
 * @returns {{ positions, zMin, zMax, channels: Float32Array[], channelRanges: {min,max}[] }}
 */
export function generateNDPointCloud(exprZ, encodingExprs, axis1, axis2, extraDims, resolution) {
  const compiledZ = compileExpression(exprZ);
  if (!compiledZ) throw new Error(`Cannot parse Z expression: ${exprZ}`);

  const compiledChannels = encodingExprs.map((e, i) => {
    const c = compileExpression(e);
    if (!c) throw new Error(`Cannot parse encoding expression ${i}: ${e}`);
    return c;
  });

  const cols = resolution;
  const rows = resolution;
  const total = cols * rows;
  const dx = (axis1.max - axis1.min) / (cols - 1);
  const dy = (axis2.max - axis2.min) / (rows - 1);
  const positions = new Float32Array(total * 3);
  const channels = compiledChannels.map(() => new Float32Array(total));
  const channelRanges = compiledChannels.map(() => ({ min: Infinity, max: -Infinity }));
  let zMin = Infinity, zMax = -Infinity;

  const fixedScope = {};
  for (const dim of extraDims) {
    fixedScope[dim.name] = dim.value;
  }

  for (let j = 0; j < rows; j++) {
    for (let i = 0; i < cols; i++) {
      const v1 = axis1.min + i * dx;
      const v2 = axis2.min + j * dy;
      const scope = { ...fixedScope, [axis1.name]: v1, [axis2.name]: v2 };
      const z = safeEval(compiledZ, scope);
      const flat = j * cols + i;
      positions[flat * 3] = v1;
      positions[flat * 3 + 1] = v2;
      positions[flat * 3 + 2] = isNaN(z) ? 0 : z;
      if (!isNaN(z)) {
        if (z < zMin) zMin = z;
        if (z > zMax) zMax = z;
      }

      // Evaluate extra channels
      for (let ch = 0; ch < compiledChannels.length; ch++) {
        const val = safeEval(compiledChannels[ch], scope);
        channels[ch][flat] = isNaN(val) ? 0 : val;
        if (!isNaN(val)) {
          if (val < channelRanges[ch].min) channelRanges[ch].min = val;
          if (val > channelRanges[ch].max) channelRanges[ch].max = val;
        }
      }
    }
  }

  return { positions, zMin, zMax, channels, channelRanges, cols, rows };
}


// ═══════════════════════════════════════════════════════════
//  4D ROTATION AND PROJECTION
// ═══════════════════════════════════════════════════════════

/**
 * 4D rotation matrix construction.
 * There are 6 independent rotation planes in 4D: XY, XZ, XW, YZ, YW, ZW.
 * Each rotation angle generates a 4×4 rotation matrix; we multiply them together.
 *
 * @param {{ xy: number, xz: number, xw: number, yz: number, yw: number, zw: number }} angles
 *   Rotation angles in radians for each plane.
 * @returns {number[]} A flat 4×4 matrix (row-major, 16 elements)
 */
export function build4DRotationMatrix(angles) {
  const { xy = 0, xz = 0, xw = 0, yz = 0, yw = 0, zw = 0 } = angles;

  // Start with identity
  let mat = mat4Identity();

  // Apply each rotation plane
  if (xy !== 0) mat = mat4Mul(mat, rotXY(xy));
  if (xz !== 0) mat = mat4Mul(mat, rotXZ(xz));
  if (xw !== 0) mat = mat4Mul(mat, rotXW(xw));
  if (yz !== 0) mat = mat4Mul(mat, rotYZ(yz));
  if (yw !== 0) mat = mat4Mul(mat, rotYW(yw));
  if (zw !== 0) mat = mat4Mul(mat, rotZW(zw));

  return mat;
}

function mat4Identity() {
  return [1,0,0,0, 0,1,0,0, 0,0,1,0, 0,0,0,1];
}

function mat4Mul(a, b) {
  const r = new Array(16).fill(0);
  for (let i = 0; i < 4; i++) {
    for (let j = 0; j < 4; j++) {
      for (let k = 0; k < 4; k++) {
        r[i * 4 + j] += a[i * 4 + k] * b[k * 4 + j];
      }
    }
  }
  return r;
}

// Rotation in the XY plane (affects x and y)
function rotXY(a) {
  const c = Math.cos(a), s = Math.sin(a);
  return [c,-s,0,0, s,c,0,0, 0,0,1,0, 0,0,0,1];
}
function rotXZ(a) {
  const c = Math.cos(a), s = Math.sin(a);
  return [c,0,-s,0, 0,1,0,0, s,0,c,0, 0,0,0,1];
}
function rotXW(a) {
  const c = Math.cos(a), s = Math.sin(a);
  return [c,0,0,-s, 0,1,0,0, 0,0,1,0, s,0,0,c];
}
function rotYZ(a) {
  const c = Math.cos(a), s = Math.sin(a);
  return [1,0,0,0, 0,c,-s,0, 0,s,c,0, 0,0,0,1];
}
function rotYW(a) {
  const c = Math.cos(a), s = Math.sin(a);
  return [1,0,0,0, 0,c,0,-s, 0,0,1,0, 0,s,0,c];
}
function rotZW(a) {
  const c = Math.cos(a), s = Math.sin(a);
  return [1,0,0,0, 0,1,0,0, 0,0,c,-s, 0,0,s,c];
}

/**
 * Apply a 4D rotation matrix to a 4D point.
 */
function transform4D(mat, p) {
  return [
    mat[0]*p[0] + mat[1]*p[1] + mat[2]*p[2] + mat[3]*p[3],
    mat[4]*p[0] + mat[5]*p[1] + mat[6]*p[2] + mat[7]*p[3],
    mat[8]*p[0] + mat[9]*p[1] + mat[10]*p[2] + mat[11]*p[3],
    mat[12]*p[0] + mat[13]*p[1] + mat[14]*p[2] + mat[15]*p[3],
  ];
}

/**
 * Perspective project a 4D point to 3D.
 * Uses a viewpoint distance along the W axis.
 *
 * @param {number[]} p4 - [x, y, z, w]
 * @param {number} viewDist - Distance of the "eye" along W (default 3)
 * @returns {number[]} [x3, y3, z3]
 */
function perspectiveProject4Dto3D(p4, viewDist = 3) {
  const w = p4[3];
  const scale = viewDist / (viewDist - w);
  return [p4[0] * scale, p4[1] * scale, p4[2] * scale];
}

/**
 * Generate a 4D hypersphere and project to 3D.
 * Parametric: (cos a cos b cos c, cos a cos b sin c, cos a sin b, sin a)
 *
 * @param {number} radius
 * @param {{ xy, xz, xw, yz, yw, zw }} rotationAngles - 4D rotation angles
 * @param {number} resolution
 * @returns {{ positions: Float32Array, indices: Uint32Array, zMin, zMax, cols, rows, wValues: Float32Array }}
 */
export function generateHypersphere(radius, rotationAngles, resolution) {
  const rotMat = build4DRotationMatrix(rotationAngles);
  const cols = resolution;
  const rows = resolution;
  const positions = new Float32Array(cols * rows * 3);
  const wValues = new Float32Array(cols * rows);
  let zMin = Infinity, zMax = -Infinity;

  for (let j = 0; j < rows; j++) {
    for (let i = 0; i < cols; i++) {
      const a = (i / (cols - 1)) * Math.PI * 2 - Math.PI;   // -π to π
      const b = (j / (rows - 1)) * Math.PI - Math.PI / 2;   // -π/2 to π/2

      // 3-sphere parametrization (using 2 of 3 angles, fixing 3rd at varying values)
      const c = a; // reuse a different mapping for visual interest
      const p4 = [
        radius * Math.cos(a) * Math.cos(b),
        radius * Math.cos(a) * Math.sin(b),
        radius * Math.sin(a) * Math.cos(c * 0.5),
        radius * Math.sin(a) * Math.sin(c * 0.5),
      ];

      const rotated = transform4D(rotMat, p4);
      const p3 = perspectiveProject4Dto3D(rotated);

      const idx = (j * cols + i) * 3;
      positions[idx] = p3[0];
      positions[idx + 1] = p3[1];
      positions[idx + 2] = p3[2];
      wValues[j * cols + i] = rotated[3]; // store w for color encoding

      if (p3[2] < zMin) zMin = p3[2];
      if (p3[2] > zMax) zMax = p3[2];
    }
  }

  const indices = new Uint32Array((cols - 1) * (rows - 1) * 6);
  let ptr = 0;
  for (let j = 0; j < rows - 1; j++) {
    for (let i = 0; i < cols - 1; i++) {
      const aa = j * cols + i;
      const bb = aa + 1;
      const cc = aa + cols;
      const dd = cc + 1;
      indices[ptr++] = aa; indices[ptr++] = cc; indices[ptr++] = bb;
      indices[ptr++] = bb; indices[ptr++] = cc; indices[ptr++] = dd;
    }
  }

  return { positions, indices, zMin, zMax, cols, rows, wValues };
}

/**
 * Generate a tesseract (4D hypercube) wireframe and project to 3D.
 *
 * @param {number} size - Half-edge length
 * @param {{ xy, xz, xw, yz, yw, zw }} rotationAngles
 * @returns {{ vertices3D: number[][], edges: [number, number][], wValues: number[] }}
 */
export function generateTesseract(size, rotationAngles) {
  const rotMat = build4DRotationMatrix(rotationAngles);

  // 16 vertices of a tesseract: all combinations of ±size in 4D
  const vertices4D = [];
  for (let i = 0; i < 16; i++) {
    vertices4D.push([
      (i & 1 ? size : -size),
      (i & 2 ? size : -size),
      (i & 4 ? size : -size),
      (i & 8 ? size : -size),
    ]);
  }

  // 32 edges: connect vertices that differ in exactly one coordinate
  const edges = [];
  for (let i = 0; i < 16; i++) {
    for (let j = i + 1; j < 16; j++) {
      let diffCount = 0;
      for (let d = 0; d < 4; d++) {
        if (vertices4D[i][d] !== vertices4D[j][d]) diffCount++;
      }
      if (diffCount === 1) edges.push([i, j]);
    }
  }

  // Rotate and project
  const vertices3D = [];
  const wValues = [];
  for (const v of vertices4D) {
    const rotated = transform4D(rotMat, v);
    const p3 = perspectiveProject4Dto3D(rotated, 4);
    vertices3D.push(p3);
    wValues.push(rotated[3]);
  }

  return { vertices3D, edges, wValues };
}

/**
 * Generate a 4D parametric surface from user expressions.
 * The user provides 4 expressions for (x, y, z, w) in terms of (u, v).
 * We rotate in 4D and project the result to 3D.
 *
 * @param {string} exprX
 * @param {string} exprY
 * @param {string} exprZ
 * @param {string} exprW
 * @param {number} uMin
 * @param {number} uMax
 * @param {number} vMin
 * @param {number} vMax
 * @param {{ xy, xz, xw, yz, yw, zw }} rotationAngles
 * @param {number} resolution
 * @returns {{ positions, indices, zMin, zMax, wValues, cols, rows }}
 */
export function generate4DParametricSurface(exprX, exprY, exprZ, exprW, uMin, uMax, vMin, vMax, rotationAngles, resolution) {
  const cx = compileExpression(exprX);
  const cy = compileExpression(exprY);
  const cz = compileExpression(exprZ);
  const cw = compileExpression(exprW);
  if (!cx || !cy || !cz || !cw) throw new Error('Cannot parse 4D parametric expressions');

  const rotMat = build4DRotationMatrix(rotationAngles);
  const cols = resolution;
  const rows = resolution;
  const positions = new Float32Array(cols * rows * 3);
  const wValues = new Float32Array(cols * rows);
  let zMin = Infinity, zMax = -Infinity;

  const du = (uMax - uMin) / (cols - 1);
  const dv = (vMax - vMin) / (rows - 1);

  for (let j = 0; j < rows; j++) {
    for (let i = 0; i < cols; i++) {
      const u = uMin + i * du;
      const v = vMin + j * dv;
      const scope = { u, v };

      const px = safeEval(cx, scope);
      const py = safeEval(cy, scope);
      const pz = safeEval(cz, scope);
      const pw = safeEval(cw, scope);

      const p4 = [
        isNaN(px) ? 0 : px,
        isNaN(py) ? 0 : py,
        isNaN(pz) ? 0 : pz,
        isNaN(pw) ? 0 : pw,
      ];

      const rotated = transform4D(rotMat, p4);
      const p3 = perspectiveProject4Dto3D(rotated);

      const idx = (j * cols + i) * 3;
      positions[idx] = p3[0];
      positions[idx + 1] = p3[1];
      positions[idx + 2] = p3[2];
      wValues[j * cols + i] = rotated[3];

      if (p3[2] < zMin) zMin = p3[2];
      if (p3[2] > zMax) zMax = p3[2];
    }
  }

  const indices = new Uint32Array((cols - 1) * (rows - 1) * 6);
  let ptr = 0;
  for (let j = 0; j < rows - 1; j++) {
    for (let i = 0; i < cols - 1; i++) {
      const a = j * cols + i;
      const b = a + 1;
      const c = a + cols;
      const d = c + 1;
      indices[ptr++] = a; indices[ptr++] = c; indices[ptr++] = b;
      indices[ptr++] = b; indices[ptr++] = c; indices[ptr++] = d;
    }
  }

  return { positions, indices, zMin, zMax, wValues, cols, rows };
}


// ═══════════════════════════════════════════════════════════
//  N-DIMENSIONAL SHAPE GENERATORS
// ═══════════════════════════════════════════════════════════

/**
 * Generate an N-dimensional hypercube (2^n vertices).
 * @param {number} n - Dimensions
 * @param {number} size - Half-edge length
 * @returns {{ vertices: number[][], edges: [number,number][] }}
 */
export function generateNDHypercube(n, size = 1) {
  const numVerts = 1 << n; // 2^n
  const vertices = [];
  for (let i = 0; i < numVerts; i++) {
    const v = [];
    for (let d = 0; d < n; d++) {
      v.push((i >> d) & 1 ? size : -size);
    }
    vertices.push(v);
  }

  // Edges: connect vertices that differ in exactly one bit
  const edges = [];
  for (let i = 0; i < numVerts; i++) {
    for (let d = 0; d < n; d++) {
      const j = i ^ (1 << d);
      if (j > i) edges.push([i, j]);
    }
  }

  return { vertices, edges };
}

/**
 * Generate a regular N-simplex (n+1 vertices in n dimensions).
 * @param {number} n - Dimensions
 * @param {number} size - Scale
 * @returns {{ vertices: number[][], edges: [number,number][] }}
 */
export function generateNDSimplex(n, size = 2) {
  // Standard construction: vertices in n-space
  const vertices = [];

  for (let i = 0; i <= n; i++) {
    const v = new Array(n).fill(0);
    if (i < n) {
      // Place vertex i along axis i at height 1/sqrt(2)
      v[i] = size;
      // Adjust previous coordinates to maintain regularity
      for (let j = 0; j < i; j++) {
        v[j] = -size / (i + 1);
      }
    } else {
      // Last vertex: opposite to all
      for (let j = 0; j < n; j++) {
        v[j] = -size / (n + 1);
      }
    }
    vertices.push(v);
  }

  // Center the simplex
  const center = new Array(n).fill(0);
  for (const v of vertices) {
    for (let d = 0; d < n; d++) center[d] += v[d];
  }
  for (let d = 0; d < n; d++) center[d] /= vertices.length;
  for (const v of vertices) {
    for (let d = 0; d < n; d++) v[d] -= center[d];
  }

  // All pairs connected
  const edges = [];
  for (let i = 0; i < vertices.length; i++) {
    for (let j = i + 1; j < vertices.length; j++) {
      edges.push([i, j]);
    }
  }

  return { vertices, edges };
}

/**
 * Generate an N-orthoplex (cross-polytope): 2n vertices on each axis.
 * @param {number} n - Dimensions
 * @param {number} size - Distance from center
 * @returns {{ vertices: number[][], edges: [number,number][] }}
 */
export function generateNDOrthoplex(n, size = 2) {
  const vertices = [];
  for (let d = 0; d < n; d++) {
    const vPlus = new Array(n).fill(0);
    vPlus[d] = size;
    vertices.push(vPlus);
    const vMinus = new Array(n).fill(0);
    vMinus[d] = -size;
    vertices.push(vMinus);
  }

  // Edges: connect every vertex to every non-antipodal vertex
  const edges = [];
  for (let i = 0; i < vertices.length; i++) {
    for (let j = i + 1; j < vertices.length; j++) {
      // Don't connect antipodal pairs (same axis, opposite signs)
      const sameAxis = Math.floor(i / 2) === Math.floor(j / 2);
      if (!sameAxis) edges.push([i, j]);
    }
  }

  return { vertices, edges };
}

/**
 * Generate random points on the surface of an N-sphere.
 * Uses Gaussian sampling + normalization.
 * @param {number} n - Dimensions
 * @param {number} radius
 * @param {number} count - Number of points
 * @returns {{ vertices: number[][], edges: [number,number][] }}
 */
export function generateNDSphere(n, radius = 2, count = 500) {
  const vertices = [];

  for (let i = 0; i < count; i++) {
    const v = [];
    let norm = 0;
    for (let d = 0; d < n; d++) {
      // Box-Muller for Gaussian
      const u1 = Math.random() || 0.0001;
      const u2 = Math.random();
      const g = Math.sqrt(-2 * Math.log(u1)) * Math.cos(2 * Math.PI * u2);
      v.push(g);
      norm += g * g;
    }
    norm = Math.sqrt(norm);
    for (let d = 0; d < n; d++) v[d] = (v[d] / norm) * radius;
    vertices.push(v);
  }

  // Connect nearest neighbors for visual structure
  const edges = [];
  const k = Math.min(4, count - 1);
  for (let i = 0; i < count; i++) {
    const dists = [];
    for (let j = 0; j < count; j++) {
      if (i === j) continue;
      let d2 = 0;
      for (let d = 0; d < n; d++) d2 += (vertices[i][d] - vertices[j][d]) ** 2;
      dists.push({ j, d2 });
    }
    dists.sort((a, b) => a.d2 - b.d2);
    for (let m = 0; m < k; m++) {
      const j = dists[m].j;
      if (j > i) edges.push([i, j]);
    }
  }

  return { vertices, edges };
}

/**
 * Generate an N-dimensional torus via angle products.
 * @param {number} n - Dimensions (must be even, ≥ 4)
 * @param {number[]} radii - Radius for each circular factor
 * @param {number} count - Number of sample points
 * @returns {{ vertices: number[][], edges: [number,number][] }}
 */
export function generateNDTorus(n, radii = null, count = 600) {
  const pairs = Math.floor(n / 2);
  if (!radii) {
    radii = [];
    for (let p = 0; p < pairs; p++) radii.push(2 - p * 0.3);
  }

  const vertices = [];
  const samplesPerAngle = Math.max(4, Math.round(Math.pow(count, 1 / pairs)));

  // Generate grid of angles
  const angles = [];
  for (let p = 0; p < pairs; p++) {
    angles.push([]);
    for (let i = 0; i < samplesPerAngle; i++) {
      angles[p].push((i / samplesPerAngle) * 2 * Math.PI);
    }
  }

  // Recursive enumeration of angle combinations
  function enumerate(depth, currentAngles) {
    if (depth === pairs) {
      const v = new Array(n).fill(0);
      for (let p = 0; p < pairs; p++) {
        const r = radii[p] || 1;
        v[p * 2] = r * Math.cos(currentAngles[p]);
        v[p * 2 + 1] = r * Math.sin(currentAngles[p]);
      }
      // Fill odd dimension if n is odd
      if (n % 2 === 1) v[n - 1] = 0;
      vertices.push(v);
      return;
    }
    for (const a of angles[depth]) {
      if (vertices.length >= count) return;
      enumerate(depth + 1, [...currentAngles, a]);
    }
  }
  enumerate(0, []);

  // Edges: connect sequential points and wrap around
  const edges = [];
  for (let i = 0; i < vertices.length - 1; i++) {
    edges.push([i, i + 1]);
  }
  if (vertices.length > 2) edges.push([vertices.length - 1, 0]);

  // Also connect nearest neighbors for density
  const k = Math.min(3, vertices.length - 1);
  for (let i = 0; i < Math.min(vertices.length, 200); i++) {
    const dists = [];
    for (let j = 0; j < vertices.length; j++) {
      if (i === j) continue;
      let d2 = 0;
      for (let d = 0; d < n; d++) d2 += (vertices[i][d] - vertices[j][d]) ** 2;
      dists.push({ j, d2 });
    }
    dists.sort((a, b) => a.d2 - b.d2);
    for (let m = 0; m < k; m++) {
      const j = dists[m].j;
      if (j > i) edges.push([i, j]);
    }
  }

  return { vertices, edges };
}


// ═══════════════════════════════════════════════════════════
//  DIMENSIONAL PROJECTION / REDUCTION
// ═══════════════════════════════════════════════════════════

/**
 * Orthographic projection: keep only the first `targetDim` coordinates.
 * @param {number[][]} points - N-D points
 * @param {number} targetDim - Output dimension count
 * @param {number[]} [axesToKeep] - Which axes to keep (default: first targetDim)
 * @returns {number[][]}
 */
export function projectOrthographic(points, targetDim, axesToKeep = null) {
  if (!axesToKeep) {
    axesToKeep = [];
    for (let i = 0; i < targetDim; i++) axesToKeep.push(i);
  }
  return points.map((p) => axesToKeep.map((a) => p[a] || 0));
}

/**
 * Perspective projection chain: reduce one dimension at a time via perspective.
 * @param {number[][]} points - N-D points
 * @param {number} sourceDim - Current dimension count
 * @param {number} targetDim - Output dimension count
 * @param {number} viewDist - Perspective view distance
 * @returns {number[][]}
 */
export function projectPerspective(points, sourceDim, targetDim, viewDist = 4) {
  let current = points.map((p) => [...p]);

  for (let dim = sourceDim; dim > targetDim; dim--) {
    // Project away the last dimension via perspective
    current = current.map((p) => {
      const w = p[dim - 1]; // last coordinate
      const scale = viewDist / (viewDist - w);
      const projected = [];
      for (let d = 0; d < dim - 1; d++) {
        projected.push(p[d] * scale);
      }
      return projected;
    });
  }

  return current;
}

/**
 * PCA projection: find top `targetDim` principal components via power iteration.
 * @param {number[][]} points - N-D points
 * @param {number} targetDim - Output dimension count
 * @returns {number[][]}
 */
export function projectPCA(points, targetDim) {
  const n = points[0].length;
  const m = points.length;

  // Compute mean
  const mean = new Array(n).fill(0);
  for (const p of points) {
    for (let d = 0; d < n; d++) mean[d] += p[d];
  }
  for (let d = 0; d < n; d++) mean[d] /= m;

  // Center data
  const centered = points.map((p) => p.map((v, d) => v - mean[d]));

  // Power iteration to find top eigenvectors of covariance
  const components = [];

  for (let comp = 0; comp < targetDim; comp++) {
    // Random initial vector
    let vec = new Array(n).fill(0).map(() => Math.random() - 0.5);
    let norm = Math.sqrt(vec.reduce((s, v) => s + v * v, 0));
    vec = vec.map((v) => v / norm);

    // Power iteration (20 iterations)
    for (let iter = 0; iter < 20; iter++) {
      // Multiply by covariance: v_new = X^T * (X * v)
      const projected = centered.map((p) => {
        let dot = 0;
        for (let d = 0; d < n; d++) dot += p[d] * vec[d];
        return dot;
      });

      const newVec = new Array(n).fill(0);
      for (let i = 0; i < m; i++) {
        for (let d = 0; d < n; d++) {
          newVec[d] += centered[i][d] * projected[i];
        }
      }

      // Deflate: remove component from previous eigenvectors
      for (const prev of components) {
        let dot = 0;
        for (let d = 0; d < n; d++) dot += newVec[d] * prev[d];
        for (let d = 0; d < n; d++) newVec[d] -= dot * prev[d];
      }

      // Normalize
      norm = Math.sqrt(newVec.reduce((s, v) => s + v * v, 0));
      if (norm < 1e-10) break;
      vec = newVec.map((v) => v / norm);
    }

    components.push(vec);
  }

  // Project all points onto the components
  return centered.map((p) => {
    const result = [];
    for (const comp of components) {
      let dot = 0;
      for (let d = 0; d < n; d++) dot += p[d] * comp[d];
      result.push(dot);
    }
    return result;
  });
}

/**
 * Random projection (Johnson-Lindenstrauss).
 * @param {number[][]} points - N-D points
 * @param {number} targetDim - Output dimension count
 * @param {number} [seed] - Optional seed for reproducibility
 * @returns {number[][]}
 */
export function projectRandom(points, targetDim, seed = 42) {
  const n = points[0].length;
  // Simple seeded random
  let s = seed;
  function rng() {
    s = (s * 1103515245 + 12345) & 0x7fffffff;
    return (s / 0x7fffffff) * 2 - 1;
  }

  // Build random projection matrix: targetDim × n
  const sqrtN = Math.sqrt(n);
  const matrix = [];
  for (let r = 0; r < targetDim; r++) {
    const row = [];
    for (let d = 0; d < n; d++) row.push(rng() / sqrtN);
    matrix.push(row);
  }

  return points.map((p) => {
    const result = [];
    for (let r = 0; r < targetDim; r++) {
      let sum = 0;
      for (let d = 0; d < n; d++) sum += matrix[r][d] * p[d];
      result.push(sum);
    }
    return result;
  });
}

/**
 * Stepwise projection with fractional interpolation.
 * At step=sourceDim, output is source points projected to targetDim axes.
 * At step=targetDim, output is fully projected.
 * Fractional values blend between adjacent dimension projections.
 *
 * @param {number[][]} points - N-D points
 * @param {number} sourceDim - Original dimension count
 * @param {number} targetDim - Final dimension count
 * @param {string} method - 'orthographic', 'perspective', 'pca', 'random'
 * @param {number} step - Float from targetDim to sourceDim (e.g. 5.3 = between 5D and 6D)
 * @returns {number[][]} Points in targetDim-D
 */
export function projectStepwise(points, sourceDim, targetDim, method, step) {
  // Clamp step
  step = Math.max(targetDim, Math.min(sourceDim, step));

  const intStep = Math.floor(step);
  const frac = step - intStep;

  // If integer step, just project directly
  if (frac < 0.001 || intStep >= sourceDim) {
    return applyProjection(points, sourceDim, targetDim, method, intStep);
  }

  // Blend between intStep and intStep+1
  const ptsLo = applyProjection(points, sourceDim, targetDim, method, intStep);
  const ptsHi = applyProjection(points, sourceDim, targetDim, method, intStep + 1);

  // Lerp
  return ptsLo.map((lo, i) => {
    return lo.map((v, d) => {
      const hi = ptsHi[i] ? ptsHi[i][d] || 0 : 0;
      return v * (1 - frac) + hi * frac;
    });
  });
}

/**
 * Helper: apply a specific projection method, reducing from sourceDim
 * down to targetDim, with an intermediate cap at `capDim`.
 */
function applyProjection(points, sourceDim, targetDim, method, capDim) {
  // First reduce to capDim dimensions, then to targetDim
  let intermediate = points;

  // Reduce from sourceDim to capDim (just keep first capDim coords as a basis)
  if (capDim < sourceDim) {
    intermediate = points.map((p) => p.slice(0, capDim));
  }

  // Now reduce from capDim to targetDim
  if (capDim <= targetDim) {
    // Already at or below target — pad with zeros
    return intermediate.map((p) => {
      const r = [...p];
      while (r.length < targetDim) r.push(0);
      return r.slice(0, targetDim);
    });
  }

  switch (method) {
    case 'perspective':
      return projectPerspective(intermediate, capDim, targetDim);
    case 'pca':
      return projectPCA(intermediate, targetDim);
    case 'random':
      return projectRandom(intermediate, targetDim);
    case 'orthographic':
    default:
      return projectOrthographic(intermediate, targetDim);
  }
}
