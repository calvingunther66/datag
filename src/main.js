/**
 * main.js — Application orchestration: UI ↔ mathEngine ↔ renderer
 * Supports 3D graphs, N-dimensional visualization, and N-D encryption
 */
import * as THREE from 'three';
import { Renderer, samplePalette } from './renderer.js';
import {
  generateExplicitSurface,
  generateParametricSurface,
  generateParametricCurve,
  generateNDSliceSurface,
  generateNDPointCloud,
  generateHypersphere,
  generateTesseract,
  generate4DParametricSurface,
  generateNDHypercube,
  generateNDSimplex,
  generateNDOrthoplex,
  generateNDSphere,
  generateNDTorus,
  projectStepwise,
} from './mathEngine.js';
import {
  harvestEntropy,
  encodeVectorSpace,
  decodeVectorSpace,
  generateLatticeKeys,
  encryptLBE,
  decryptLBE,
  projectTo3D,
  exportKeySet,
  importKeySet,
  exportEncrypted,
  importEncrypted,
} from './ndCrypto.js';
import './style.css';

// ——————— PRESETS ———————
const PRESETS = {
  // Explicit z = f(x,y)
  ripple: {
    type: 'explicit',
    eq: 'sin(sqrt(x^2 + y^2))',
    xMin: -8, xMax: 8, yMin: -8, yMax: 8,
  },
  saddle: {
    type: 'explicit',
    eq: 'x^2 - y^2',
    xMin: -3, xMax: 3, yMin: -3, yMax: 3,
  },
  peaks: {
    type: 'explicit',
    eq: '3*(1-x)^2*exp(-(x^2)-(y+1)^2) - 10*(x/5 - x^3 - y^5)*exp(-x^2-y^2) - 1/3*exp(-(x+1)^2 - y^2)',
    xMin: -3, xMax: 3, yMin: -3, yMax: 3,
  },
  wave: {
    type: 'explicit',
    eq: 'sin(x) * cos(y)',
    xMin: -6, xMax: 6, yMin: -6, yMax: 6,
  },
  paraboloid: {
    type: 'explicit',
    eq: 'x^2 + y^2',
    xMin: -3, xMax: 3, yMin: -3, yMax: 3,
  },
  'egg-carton': {
    type: 'explicit',
    eq: 'sin(x) * sin(y)',
    xMin: -6, xMax: 6, yMin: -6, yMax: 6,
  },
  'monkey-saddle': {
    type: 'explicit',
    eq: 'x^3 - 3*x*y^2',
    xMin: -2, xMax: 2, yMin: -2, yMax: 2,
  },
  // Parametric surfaces
  torus: {
    type: 'parametric-surface',
    x: '(2 + 0.7*cos(v)) * cos(u)',
    y: '(2 + 0.7*cos(v)) * sin(u)',
    z: '0.7 * sin(v)',
    uMin: 0, uMax: 6.2832, vMin: 0, vMax: 6.2832,
  },
  sphere: {
    type: 'parametric-surface',
    x: '3 * sin(u) * cos(v)',
    y: '3 * sin(u) * sin(v)',
    z: '3 * cos(u)',
    uMin: 0, uMax: 3.1416, vMin: 0, vMax: 6.2832,
  },
  mobius: {
    type: 'parametric-surface',
    x: '(1 + v/2 * cos(u/2)) * cos(u)',
    y: '(1 + v/2 * cos(u/2)) * sin(u)',
    z: 'v/2 * sin(u/2)',
    uMin: 0, uMax: 6.2832, vMin: -1, vMax: 1,
  },
  klein: {
    type: 'parametric-surface',
    x: '(2 + cos(u/2) * sin(v) - sin(u/2) * sin(2*v)) * cos(u)',
    y: '(2 + cos(u/2) * sin(v) - sin(u/2) * sin(2*v)) * sin(u)',
    z: 'sin(u/2) * sin(v) + cos(u/2) * sin(2*v)',
    uMin: 0, uMax: 6.2832, vMin: 0, vMax: 6.2832,
  },
  helicoidal: {
    type: 'parametric-surface',
    x: 'v * cos(u)',
    y: 'v * sin(u)',
    z: 'u',
    uMin: 0, uMax: 6.2832, vMin: -2, vMax: 2,
  },
  catenoid: {
    type: 'parametric-surface',
    x: 'cosh(v) * cos(u)',
    y: 'cosh(v) * sin(u)',
    z: 'v',
    uMin: 0, uMax: 6.2832, vMin: -2, vMax: 2,
  },
  // Parametric curves
  helix: {
    type: 'parametric-curve',
    x: 'cos(t)',
    y: 'sin(t)',
    z: 't / (2*pi)',
    tMin: 0, tMax: 18.8496,
  },
  trefoil: {
    type: 'parametric-curve',
    x: 'sin(t) + 2*sin(2*t)',
    y: 'cos(t) - 2*cos(2*t)',
    z: '-sin(3*t)',
    tMin: 0, tMax: 6.2832,
  },
  viviani: {
    type: 'parametric-curve',
    x: '1 + cos(t)',
    y: 'sin(t)',
    z: '2*sin(t/2)',
    tMin: 0, tMax: 12.5664,
  },
  lissajous3d: {
    type: 'parametric-curve',
    x: '2*sin(3*t + 1)',
    y: '2*sin(2*t)',
    z: '2*sin(5*t)',
    tMin: 0, tMax: 6.2832,
  },

  // ——— N-Dimensional Presets ———
  'nd-4d-ripple': {
    type: 'nd', ndMode: 'slice', dims: 4,
    expr: 'sin(sqrt(x1^2 + x2^2 + x3^2)) * x4',
    axisX: 'x1', axisY: 'x2', axisXMin: -5, axisXMax: 5, axisYMin: -5, axisYMax: 5,
    extras: [
      { name: 'x3', min: -5, max: 5, value: 0 },
      { name: 'x4', min: -2, max: 2, value: 1 },
    ],
  },
  'nd-rosenbrock': {
    type: 'nd', ndMode: 'slice', dims: 4,
    expr: '(1-x1)^2 + 100*(x2-x1^2)^2 + (1-x3)^2 + 100*(x4-x3^2)^2',
    axisX: 'x1', axisY: 'x2', axisXMin: -2, axisXMax: 2, axisYMin: -1, axisYMax: 3,
    extras: [
      { name: 'x3', min: -2, max: 2, value: 1 },
      { name: 'x4', min: -1, max: 3, value: 1 },
    ],
  },
  'nd-5d-wave': {
    type: 'nd', ndMode: 'slice', dims: 5,
    expr: 'sin(x1 + x2) * cos(x3 + x4) * x5',
    axisX: 'x1', axisY: 'x2', axisXMin: -4, axisXMax: 4, axisYMin: -4, axisYMax: 4,
    extras: [
      { name: 'x3', min: -3, max: 3, value: 0 },
      { name: 'x4', min: -3, max: 3, value: 0 },
      { name: 'x5', min: -2, max: 2, value: 1 },
    ],
  },
  'nd-6d-gaussian': {
    type: 'nd', ndMode: 'slice', dims: 6,
    expr: 'exp(-(x1^2 + x2^2 + x3^2 + x4^2 + x5^2 + x6^2))',
    axisX: 'x1', axisY: 'x2', axisXMin: -3, axisXMax: 3, axisYMin: -3, axisYMax: 3,
    extras: [
      { name: 'x3', min: -3, max: 3, value: 0 },
      { name: 'x4', min: -3, max: 3, value: 0 },
      { name: 'x5', min: -3, max: 3, value: 0 },
      { name: 'x6', min: -3, max: 3, value: 0 },
    ],
  },
  'nd-hypersphere': {
    type: 'nd', ndMode: 'projection4d', projType: 'hypersphere',
  },
  'nd-tesseract': {
    type: 'nd', ndMode: 'projection4d', projType: 'tesseract',
  },
  'nd-clifford-torus': {
    type: 'nd', ndMode: 'projection4d', projType: 'custom4d',
    custom4d: {
      x: 'cos(u)', y: 'sin(u)', z: 'cos(v)', w: 'sin(v)',
      uMin: 0, uMax: 6.2832, vMin: 0, vMax: 6.2832,
    },
  },
};

// ——————— DOM REFERENCES ———————
const $ = (id) => document.getElementById(id);

const canvasContainer = $('canvas-container');
const sidebarToggle = $('sidebar-toggle');
const sidebar = $('sidebar');
const graphTypeControl = $('graph-type-control');
const explicitInput = $('explicit-input');
const paramSurfaceInput = $('param-surface-input');
const paramCurveInput = $('param-curve-input');
const ndInput = $('nd-input');
const ndModeControl = $('nd-mode-control');
const ndFuncInput = $('nd-func-input');
const ndProjInput = $('nd-proj-input');
const ndProjType = $('nd-proj-type');
const ndCustom4dInputs = $('nd-custom4d-inputs');
const ndDimCount = $('nd-dim-count');
const ndExpression = $('nd-expression');
const ndAxisX = $('nd-axis-x');
const ndAxisY = $('nd-axis-y');
const ndExtraSliders = $('nd-extra-sliders');
const presetSelect = $('preset-select');
const resolutionSlider = $('resolution');
const resolutionValue = $('resolution-value');
const wireframeToggle = $('wireframe-toggle');
const axesToggle = $('axes-toggle');
const animateToggle = $('animate-toggle');
const autoRotateToggle = $('auto-rotate-toggle');
const rotAnimateToggle = $('rot-animate-toggle');
const paletteGrid = $('palette-grid');
const btnPlot = $('btn-plot');
const btnScreenshot = $('btn-screenshot');
const btnResetView = $('btn-reset-view');
const errorToast = $('error-toast');
const errorMsg = $('error-msg');
const coordDisplay = $('coord-display');

// Encrypt DOM refs
const encryptInput = $('encrypt-input');
const encryptModeControl = $('encrypt-mode-control');
const encEncryptPanel = $('enc-encrypt-panel');
const encDecryptPanel = $('enc-decrypt-panel');
const encDimensions = $('enc-dimensions');
const encChunkSize = $('enc-chunk-size');
const encDataInput = $('enc-data-input');
const encDataOutput = $('enc-data-output');
const btnEncrypt = $('btn-encrypt');
const btnDecrypt = $('btn-decrypt');
const btnExportKey = $('btn-export-key');
const btnExportData = $('btn-export-data');
const encStatus = $('enc-status');
const encFingerprint = $('enc-fingerprint');
const encDimsDisplay = $('enc-dims-display');
const encPointsDisplay = $('enc-points-display');
const encSizeDisplay = $('enc-size-display');
const keyFileInput = $('key-file-input');
const dataFileInput = $('data-file-input');
const keyStatus = $('key-status');
const dataStatus = $('data-status');
const decKeyFp = $('dec-key-fp');
const decDataPoints = $('dec-data-points');

// Range inputs
const xMinInput = $('x-min'), xMaxInput = $('x-max');
const yMinInput = $('y-min'), yMaxInput = $('y-max');
const uMinInput = $('u-min'), uMaxInput = $('u-max');
const vMinInput = $('v-min'), vMaxInput = $('v-max');
const tMinInput = $('t-min'), tMaxInput = $('t-max');

const rangeXRow = $('range-x-row');
const rangeYRow = $('range-y-row');
const rangeURow = $('range-u-row');
const rangeVRow = $('range-v-row');
const rangeTRow = $('range-t-row');

// ——————— STATE ———————
let currentType = 'encrypt';
let currentNDMode = 'slice';
let currentEncMode = 'encrypt';
let isAnimating = false;
let animationId = null;
let animTime = 0;
let rotAnimId = null;
let isRotAnimating = false;

// Encryption state
let currentKeySet = null;
let currentEncryptedData = null;
let decKeySet = null;
let decEncryptedData = null;

// ——————— INIT RENDERER ———————
const renderer = new Renderer(canvasContainer);

// ——————— UI HELPERS ———————
function showError(msg) {
  errorMsg.textContent = msg;
  errorToast.classList.remove('hidden');
  setTimeout(() => errorToast.classList.add('hidden'), 4000);
}

function clearError() {
  errorToast.classList.add('hidden');
}

function setGraphType(type) {
  currentType = type;
  graphTypeControl.querySelectorAll('.seg-btn').forEach((btn) => {
    btn.classList.toggle('active', btn.dataset.type === type);
  });

  explicitInput.classList.toggle('hidden', type !== 'explicit');
  paramSurfaceInput.classList.toggle('hidden', type !== 'parametric-surface');
  paramCurveInput.classList.toggle('hidden', type !== 'parametric-curve');
  ndInput.classList.toggle('hidden', type !== 'nd');
  encryptInput.classList.toggle('hidden', type !== 'encrypt');

  // Show/hide standard range rows
  const showStdRanges = type !== 'nd' && type !== 'encrypt';
  rangeXRow.classList.toggle('hidden', type !== 'explicit' || !showStdRanges);
  rangeYRow.classList.toggle('hidden', type !== 'explicit' || !showStdRanges);
  rangeURow.classList.toggle('hidden', type === 'explicit' || type === 'parametric-curve' || !showStdRanges);
  rangeVRow.classList.toggle('hidden', type === 'explicit' || type === 'parametric-curve' || !showStdRanges);
  rangeTRow.classList.toggle('hidden', type !== 'parametric-curve' || !showStdRanges);

  // Hide all standard range controls when ND or Encrypt
  if (type === 'nd' || type === 'encrypt') {
    rangeXRow.classList.add('hidden');
    rangeYRow.classList.add('hidden');
    rangeURow.classList.add('hidden');
    rangeVRow.classList.add('hidden');
    rangeTRow.classList.add('hidden');
  }
}

function setNDMode(mode) {
  currentNDMode = mode;
  ndModeControl.querySelectorAll('.seg-btn').forEach((btn) => {
    btn.classList.toggle('active', btn.dataset.ndmode === mode);
  });
  ndFuncInput.classList.toggle('hidden', mode === 'projection4d' || mode === 'reduce');
  ndProjInput.classList.toggle('hidden', mode !== 'projection4d');
  const reducePanel = document.getElementById('nd-reduce-input');
  if (reducePanel) reducePanel.classList.toggle('hidden', mode !== 'reduce');
}

// ——————— N-D DYNAMIC CONTROLS ———————
function populateAxisDropdowns(dimCount) {
  const vars = [];
  for (let i = 1; i <= dimCount; i++) vars.push(`x${i}`);

  [ndAxisX, ndAxisY].forEach((sel, idx) => {
    const prev = sel.value;
    sel.innerHTML = '';
    vars.forEach((v) => {
      const opt = document.createElement('option');
      opt.value = v;
      opt.textContent = v;
      sel.appendChild(opt);
    });
    // Restore or default
    if (vars.includes(prev)) {
      sel.value = prev;
    } else {
      sel.value = vars[idx] || vars[0];
    }
  });
}

function buildExtraSliders(dimCount) {
  ndExtraSliders.innerHTML = '';
  const axX = ndAxisX.value;
  const axY = ndAxisY.value;
  const vars = [];
  for (let i = 1; i <= dimCount; i++) {
    const v = `x${i}`;
    if (v !== axX && v !== axY) vars.push(v);
  }

  vars.forEach((v) => {
    const row = document.createElement('div');
    row.className = 'nd-extra-slider-row';
    row.innerHTML = `
      <span class="nd-slider-label">${v}</span>
      <input type="range" class="styled-range nd-dim-slider"
             data-var="${v}" min="-5" max="5" step="0.01" value="0" />
      <span class="nd-slider-val" data-val-for="${v}">0.00</span>
    `;
    ndExtraSliders.appendChild(row);

    // Live update on drag
    const slider = row.querySelector('.nd-dim-slider');
    const valSpan = row.querySelector('.nd-slider-val');
    slider.addEventListener('input', () => {
      valSpan.textContent = parseFloat(slider.value).toFixed(2);
      plotND(); // Live re-plot on drag
    });
  });
}

function getExtraDimValues() {
  const extras = [];
  ndExtraSliders.querySelectorAll('.nd-dim-slider').forEach((slider) => {
    extras.push({ name: slider.dataset.var, value: parseFloat(slider.value) });
  });
  return extras;
}

function get4DRotation() {
  return {
    xw: parseFloat($('rot-xw').value),
    yw: parseFloat($('rot-yw').value),
    zw: parseFloat($('rot-zw').value),
    xy: parseFloat($('rot-xy').value),
    xz: parseFloat($('rot-xz').value),
    yz: parseFloat($('rot-yz').value),
  };
}

// Update rotation value displays
['xw', 'yw', 'zw', 'xy', 'xz', 'yz'].forEach((plane) => {
  const slider = $(`rot-${plane}`);
  const valSpan = $(`rot-${plane}-val`);
  slider.addEventListener('input', () => {
    valSpan.textContent = parseFloat(slider.value).toFixed(2);
    if (currentType === 'nd' && currentNDMode === 'projection4d') {
      plotND();
    }
  });
});

// ——————— PLOTTING ———————
function plot(tValue = 0) {
  clearError();
  const resolution = parseInt(resolutionSlider.value, 10);

  try {
    if (currentType === 'explicit') {
      const expr = $('eq-explicit').value.trim();
      if (!expr) { showError('Please enter an equation.'); return; }
      const xMin = parseFloat(xMinInput.value);
      const xMax = parseFloat(xMaxInput.value);
      const yMin = parseFloat(yMinInput.value);
      const yMax = parseFloat(yMaxInput.value);
      const data = generateExplicitSurface(expr, xMin, xMax, yMin, yMax, resolution, tValue);
      renderer.renderSurface(data);

    } else if (currentType === 'parametric-surface') {
      const exprX = $('eq-ps-x').value.trim();
      const exprY = $('eq-ps-y').value.trim();
      const exprZ = $('eq-ps-z').value.trim();
      if (!exprX || !exprY || !exprZ) { showError('Please enter all three parametric equations.'); return; }
      const uMin = parseFloat(uMinInput.value);
      const uMax = parseFloat(uMaxInput.value);
      const vMin = parseFloat(vMinInput.value);
      const vMax = parseFloat(vMaxInput.value);
      const data = generateParametricSurface(exprX, exprY, exprZ, uMin, uMax, vMin, vMax, resolution, tValue);
      renderer.renderSurface(data);

    } else if (currentType === 'parametric-curve') {
      const exprX = $('eq-pc-x').value.trim();
      const exprY = $('eq-pc-y').value.trim();
      const exprZ = $('eq-pc-z').value.trim();
      if (!exprX || !exprY || !exprZ) { showError('Please enter all three parametric equations.'); return; }
      const tMin = parseFloat(tMinInput.value);
      const tMax = parseFloat(tMaxInput.value);
      const data = generateParametricCurve(exprX, exprY, exprZ, tMin, tMax, Math.max(500, resolution * 10));
      renderer.renderCurve(data);

    } else if (currentType === 'nd') {
      plotND();
    }
  } catch (e) {
    showError(e.message || 'Error evaluating expression');
  }
}

function plotND() {
  clearError();
  const resolution = parseInt(resolutionSlider.value, 10);

  try {
    if (currentNDMode === 'slice') {
      const expr = ndExpression.value.trim();
      if (!expr) { showError('Please enter an expression.'); return; }
      const axis1 = {
        name: ndAxisX.value,
        min: parseFloat($('nd-ax-x-min').value),
        max: parseFloat($('nd-ax-x-max').value),
      };
      const axis2 = {
        name: ndAxisY.value,
        min: parseFloat($('nd-ax-y-min').value),
        max: parseFloat($('nd-ax-y-max').value),
      };
      const extraDims = getExtraDimValues();

      const data = generateNDSliceSurface(expr, axis1, axis2, extraDims, resolution);
      renderer.renderSurface(data);

    } else if (currentNDMode === 'pointcloud') {
      const expr = ndExpression.value.trim();
      if (!expr) { showError('Please enter an expression.'); return; }
      const axis1 = {
        name: ndAxisX.value,
        min: parseFloat($('nd-ax-x-min').value),
        max: parseFloat($('nd-ax-x-max').value),
      };
      const axis2 = {
        name: ndAxisY.value,
        min: parseFloat($('nd-ax-y-min').value),
        max: parseFloat($('nd-ax-y-max').value),
      };
      const extraDims = getExtraDimValues();

      // Use the expression as Z, and compute extra channel = derivative magnitude for color
      const res = Math.min(resolution, 120); // cap for point cloud perf
      const data = generateNDPointCloud(expr, [], axis1, axis2, extraDims, res);

      // Build color/size arrays from z value
      const vertexCount = data.positions.length / 3;
      const colors = new Float32Array(vertexCount * 3);
      const sizes = new Float32Array(vertexCount);
      const range = data.zMax - data.zMin || 1;

      for (let i = 0; i < vertexCount; i++) {
        const z = data.positions[i * 3 + 2];
        const t = (z - data.zMin) / range;
        const [r, g, b] = samplePalette(renderer.palette, t);
        colors[i * 3] = r;
        colors[i * 3 + 1] = g;
        colors[i * 3 + 2] = b;
        sizes[i] = 2.0 + t * 4.0; // bigger points for higher z
      }

      renderer.renderPointCloud({ positions: data.positions, colors, sizes });

    } else if (currentNDMode === 'projection4d') {
      const projType = ndProjType.value;
      const rotAngles = get4DRotation();
      const res = Math.min(resolution, 100);

      if (projType === 'hypersphere') {
        const data = generateHypersphere(2, rotAngles, res);
        renderer.renderSurface4D(data);

      } else if (projType === 'tesseract') {
        const data = generateTesseract(1.5, rotAngles);
        renderer.renderTesseract(data);

      } else if (projType === 'custom4d') {
        const exprX = $('nd-4d-x').value.trim();
        const exprY = $('nd-4d-y').value.trim();
        const exprZ = $('nd-4d-z').value.trim();
        const exprW = $('nd-4d-w').value.trim();
        if (!exprX || !exprY || !exprZ || !exprW) { showError('Please enter all four expressions.'); return; }
        const uMin = parseFloat($('nd-4d-umin').value);
        const uMax = parseFloat($('nd-4d-umax').value);
        const vMin = parseFloat($('nd-4d-vmin').value);
        const vMax = parseFloat($('nd-4d-vmax').value);
        const data = generate4DParametricSurface(exprX, exprY, exprZ, exprW, uMin, uMax, vMin, vMax, rotAngles, res);
        renderer.renderSurface4D(data);
      }
    }
  } catch (e) {
    showError(e.message || 'Error evaluating N-D expression');
  }
}

function startAnimation() {
  if (isAnimating) return;
  isAnimating = true;
  animTime = 0;

  function tick() {
    animTime += 0.03;
    plot(animTime);
    animationId = requestAnimationFrame(tick);
  }
  tick();
}

function stopAnimation() {
  isAnimating = false;
  if (animationId) {
    cancelAnimationFrame(animationId);
    animationId = null;
  }
}

function startRotAnimation() {
  if (isRotAnimating) return;
  isRotAnimating = true;

  function tick() {
    // Increment XW and YW angles
    const xwSlider = $('rot-xw');
    const ywSlider = $('rot-yw');
    xwSlider.value = (parseFloat(xwSlider.value) + 0.015) % 6.283;
    ywSlider.value = (parseFloat(ywSlider.value) + 0.01) % 6.283;
    $('rot-xw-val').textContent = parseFloat(xwSlider.value).toFixed(2);
    $('rot-yw-val').textContent = parseFloat(ywSlider.value).toFixed(2);
    plotND();
    rotAnimId = requestAnimationFrame(tick);
  }
  tick();
}

function stopRotAnimation() {
  isRotAnimating = false;
  if (rotAnimId) {
    cancelAnimationFrame(rotAnimId);
    rotAnimId = null;
  }
}

// ——————— LOAD PRESET ———————
function loadPreset(name) {
  const p = PRESETS[name];
  if (!p) return;

  // Stop any running animations
  if (isAnimating) { stopAnimation(); animateToggle.checked = false; }
  if (isRotAnimating) { stopRotAnimation(); rotAnimateToggle.checked = false; }

  setGraphType(p.type);

  if (p.type === 'explicit') {
    $('eq-explicit').value = p.eq;
    xMinInput.value = p.xMin; xMaxInput.value = p.xMax;
    yMinInput.value = p.yMin; yMaxInput.value = p.yMax;
    plot();

  } else if (p.type === 'parametric-surface') {
    $('eq-ps-x').value = p.x;
    $('eq-ps-y').value = p.y;
    $('eq-ps-z').value = p.z;
    uMinInput.value = p.uMin; uMaxInput.value = p.uMax;
    vMinInput.value = p.vMin; vMaxInput.value = p.vMax;
    plot();

  } else if (p.type === 'parametric-curve') {
    $('eq-pc-x').value = p.x;
    $('eq-pc-y').value = p.y;
    $('eq-pc-z').value = p.z;
    tMinInput.value = p.tMin; tMaxInput.value = p.tMax;
    plot();

  } else if (p.type === 'nd') {
    setNDMode(p.ndMode);

    if (p.ndMode === 'slice' || p.ndMode === 'pointcloud') {
      ndDimCount.value = p.dims;
      ndExpression.value = p.expr;
      populateAxisDropdowns(p.dims);
      ndAxisX.value = p.axisX;
      ndAxisY.value = p.axisY;
      $('nd-ax-x-min').value = p.axisXMin;
      $('nd-ax-x-max').value = p.axisXMax;
      $('nd-ax-y-min').value = p.axisYMin;
      $('nd-ax-y-max').value = p.axisYMax;

      // Build sliders with preset values
      buildExtraSliders(p.dims);
      if (p.extras) {
        p.extras.forEach((ex) => {
          const slider = ndExtraSliders.querySelector(`[data-var="${ex.name}"]`);
          if (slider) {
            slider.min = ex.min;
            slider.max = ex.max;
            slider.value = ex.value;
            const valSpan = ndExtraSliders.querySelector(`[data-val-for="${ex.name}"]`);
            if (valSpan) valSpan.textContent = ex.value.toFixed(2);
          }
        });
      }
      plotND();

    } else if (p.ndMode === 'projection4d') {
      ndProjType.value = p.projType;
      ndCustom4dInputs.classList.toggle('hidden', p.projType !== 'custom4d');

      if (p.projType === 'custom4d' && p.custom4d) {
        $('nd-4d-x').value = p.custom4d.x;
        $('nd-4d-y').value = p.custom4d.y;
        $('nd-4d-z').value = p.custom4d.z;
        $('nd-4d-w').value = p.custom4d.w;
        $('nd-4d-umin').value = p.custom4d.uMin;
        $('nd-4d-umax').value = p.custom4d.uMax;
        $('nd-4d-vmin').value = p.custom4d.vMin;
        $('nd-4d-vmax').value = p.custom4d.vMax;
      }

      // Reset rotation sliders
      ['xw', 'yw', 'zw', 'xy', 'xz', 'yz'].forEach((pl) => {
        $(`rot-${pl}`).value = 0;
        $(`rot-${pl}-val`).textContent = '0.00';
      });

      plotND();
    }
  }
}

// ——————— EVENT LISTENERS ———————

// Sidebar toggle
sidebarToggle.addEventListener('click', () => {
  sidebar.classList.toggle('collapsed');
  const svg = sidebarToggle.querySelector('svg');
  if (sidebar.classList.contains('collapsed')) {
    svg.style.transform = 'rotate(180deg)';
  } else {
    svg.style.transform = '';
  }
  setTimeout(() => renderer._onResize(), 350);
});

// Graph type buttons
graphTypeControl.addEventListener('click', (e) => {
  const btn = e.target.closest('.seg-btn');
  if (!btn) return;
  setGraphType(btn.dataset.type);
  presetSelect.value = '';
  if (btn.dataset.type === 'nd') {
    const dims = parseInt(ndDimCount.value, 10);
    populateAxisDropdowns(dims);
    buildExtraSliders(dims);
  }
});

// ND mode buttons
ndModeControl.addEventListener('click', (e) => {
  const btn = e.target.closest('.seg-btn');
  if (!btn) return;
  setNDMode(btn.dataset.ndmode);
});

// ND dimension count change
ndDimCount.addEventListener('change', () => {
  const dims = parseInt(ndDimCount.value, 10);
  populateAxisDropdowns(dims);
  buildExtraSliders(dims);
});

// ND axis assignment change → rebuild extra sliders
ndAxisX.addEventListener('change', () => {
  const dims = parseInt(ndDimCount.value, 10);
  buildExtraSliders(dims);
});
ndAxisY.addEventListener('change', () => {
  const dims = parseInt(ndDimCount.value, 10);
  buildExtraSliders(dims);
});

// ND projection type change
ndProjType.addEventListener('change', () => {
  ndCustom4dInputs.classList.toggle('hidden', ndProjType.value !== 'custom4d');
});

// 4D rotation animate toggle
rotAnimateToggle.addEventListener('change', () => {
  if (rotAnimateToggle.checked) {
    startRotAnimation();
  } else {
    stopRotAnimation();
  }
});

// Preset select
presetSelect.addEventListener('change', (e) => {
  if (e.target.value) loadPreset(e.target.value);
});

// Resolution slider
resolutionSlider.addEventListener('input', () => {
  resolutionValue.textContent = resolutionSlider.value;
});

// Wireframe toggle
wireframeToggle.addEventListener('change', () => {
  renderer.setWireframe(wireframeToggle.checked);
});

// Axes toggle
axesToggle.addEventListener('change', () => {
  renderer.setAxesVisible(axesToggle.checked);
});

// Animate toggle
animateToggle.addEventListener('change', () => {
  if (animateToggle.checked) {
    startAnimation();
  } else {
    stopAnimation();
  }
});

// Auto-rotate toggle
autoRotateToggle.addEventListener('change', () => {
  renderer.setAutoRotate(autoRotateToggle.checked);
});

// Palette buttons
paletteGrid.addEventListener('click', (e) => {
  const btn = e.target.closest('.palette-btn');
  if (!btn) return;
  paletteGrid.querySelectorAll('.palette-btn').forEach((b) => b.classList.remove('active'));
  btn.classList.add('active');
  renderer.setPalette(btn.dataset.palette);
  if (!isAnimating && !isRotAnimating) plot();
});

// Plot button
btnPlot.addEventListener('click', () => {
  if (isAnimating) { stopAnimation(); animateToggle.checked = false; }
  if (isRotAnimating) { stopRotAnimation(); rotAnimateToggle.checked = false; }
  plot();
});

// Screenshot button
btnScreenshot.addEventListener('click', () => {
  const dataUrl = renderer.screenshot();
  const a = document.createElement('a');
  a.href = dataUrl;
  a.download = `graphnd_${Date.now()}.png`;
  a.click();
});

// Reset view button
btnResetView.addEventListener('click', () => {
  renderer.resetView();
});

// Allow Enter key in equation inputs to plot
document.querySelectorAll('.eq-input').forEach((input) => {
  input.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') {
      e.preventDefault();
      if (isAnimating) { stopAnimation(); animateToggle.checked = false; }
      if (isRotAnimating) { stopRotAnimation(); rotAnimateToggle.checked = false; }
      plot();
    }
  });
});

// Raycaster for coordinate display
const raycaster = new THREE.Raycaster();
const mouse = new THREE.Vector2();

canvasContainer.addEventListener('mousemove', (e) => {
  const rect = canvasContainer.getBoundingClientRect();
  mouse.x = ((e.clientX - rect.left) / rect.width) * 2 - 1;
  mouse.y = -((e.clientY - rect.top) / rect.height) * 2 + 1;

  raycaster.setFromCamera(mouse, renderer.camera);

  if (renderer.surfaceMesh) {
    const intersects = raycaster.intersectObject(renderer.surfaceMesh);
    if (intersects.length > 0) {
      const p = intersects[0].point;
      coordDisplay.textContent = `x: ${p.x.toFixed(3)}  y: ${p.z.toFixed(3)}  z: ${p.y.toFixed(3)}`;
      coordDisplay.style.opacity = '1';
      return;
    }
  }
  coordDisplay.style.opacity = '0.5';
  coordDisplay.textContent = 'Hover over surface for coordinates';
});

// ——————— INITIAL SETUP ———————
populateAxisDropdowns(4);
buildExtraSliders(4);
plot();

// ═══════════════════════════════════════════════════════════
//  ENCRYPTION MODE
// ═══════════════════════════════════════════════════════════

function setEncryptMode(mode) {
  currentEncMode = mode;
  encryptModeControl.querySelectorAll('.seg-btn').forEach((btn) => {
    btn.classList.toggle('active', btn.dataset.encmode === mode);
  });
  encEncryptPanel.classList.toggle('hidden', mode !== 'encrypt');
  encDecryptPanel.classList.toggle('hidden', mode !== 'decrypt');
}

// Encrypt mode toggle
encryptModeControl.addEventListener('click', (e) => {
  const btn = e.target.closest('.seg-btn');
  if (!btn) return;
  setEncryptMode(btn.dataset.encmode);
});

function logTerminal(msg, type = 'info') {
  const term = $('enc-terminal');
  if (!term) return;
  const div = document.createElement('div');
  div.className = `term-line ${type}`;
  div.textContent = `> ${msg}`;
  term.appendChild(div);
  term.scrollTop = term.scrollHeight;
}

// Encrypt button
btnEncrypt.addEventListener('click', async () => {
  clearError();
  const text = encDataInput.value;
  if (!text.trim()) { showError('Please enter text to encrypt.'); return; }

  const dims = parseInt(encDimensions.value, 10);
  const term = $('enc-terminal');
  if (term) term.innerHTML = '';

  try {
    logTerminal(`Initiating Lattice-Based LWE Encryption Sequence...`, 'info');
    
    // 1. Harvest Entropy
    logTerminal(`Harvesting dynamic entropy (LBE) for seed generation...`, 'dimmed');
    const entropy = await harvestEntropy();
    logTerminal(`Derived deterministic seed: [${entropy.fingerprint}]`, 'success');
    
    // 2. Encode Vector Space
    logTerminal(`Encoding plaintext into ${dims}-dimensional vector space...`, 'dimmed');
    const encodedVectors = encodeVectorSpace(text, dims);
    logTerminal(`Encoded into matrix of shape (${encodedVectors.length}, ${dims})`, 'success');

    // 3. Generate Keys
    logTerminal(`Generating Orthogonal Transformation Matrix (Public Key Q)...`, 'dimmed');
    currentKeySet = generateLatticeKeys(dims, entropy.seed, entropy.fingerprint);
    logTerminal(`Generated Public Key Q and Private Trapdoor Q^T`, 'success');

    // 4. Encrypt (LWE)
    logTerminal(`Applying Transformation Matrix and injecting Gaussian noise...`, 'warning');
    currentEncryptedData = encryptLBE(encodedVectors, currentKeySet);
    
    logTerminal(`Encryption complete. Scattered ${currentEncryptedData.points.length} vectors in ${dims}D space.`, 'success');

    // Update status display
    encStatus.classList.remove('hidden');
    encFingerprint.textContent = currentKeySet.fingerprint;
    encDimsDisplay.textContent = dims.toLocaleString();
    encPointsDisplay.textContent = currentEncryptedData.points.length.toLocaleString();
    encSizeDisplay.textContent = `${text.length} bytes`;

    // Enable export buttons
    btnExportKey.disabled = false;
    btnExportData.disabled = false;

    // Visualize: project the N-D points to 3D
    logTerminal(`Projecting ${dims}D scattered points down to 3D for visualization...`, 'dimmed');
    const proj = projectTo3D(
      currentEncryptedData.points,
      dims,
      currentKeySet.seed
    );

    // Build colors and sizes for point cloud
    const numPts = currentEncryptedData.points.length;
    const colors = new Float32Array(numPts * 3);
    const sizes = new Float32Array(numPts);

    for (let i = 0; i < numPts; i++) {
      // High dimensional coloring relative to extra dimensions
      const pt = currentEncryptedData.points[i];
      let extra = 0;
      for (let d = 3; d < dims; d++) extra += Math.abs(pt[d] || 0);
      const t = (extra % 10) / 10;
      const [r, g, b] = samplePalette(renderer.palette, t);
      
      colors[i * 3] = r;
      colors[i * 3 + 1] = g;
      colors[i * 3 + 2] = b;
      sizes[i] = 3.0 + Math.sin(i * 0.5) * 2.0;
    }

    renderer.renderPointCloud({ positions: proj.positions, colors, sizes });
    logTerminal(`Visualization active. Rotate to inspect the data manifold.`, 'info');

  } catch (e) {
    showError(e.message || 'Encryption failed');
    logTerminal(`Error: ${e.message}`, 'warning');
  }
});

// Export key
btnExportKey.addEventListener('click', () => {
  if (!currentKeySet) return;
  const json = exportKeySet(currentKeySet);
  downloadJSON(json, `ndkey_${currentKeySet.fingerprint}.json`);
});

// Export encrypted data
btnExportData.addEventListener('click', () => {
  if (!currentEncryptedData) return;
  const json = exportEncrypted(currentEncryptedData);
  downloadJSON(json, `nddata_${currentEncryptedData.metadata.fingerprint}_${Date.now()}.json`);
});

function downloadJSON(jsonStr, filename) {
  const blob = new Blob([jsonStr], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

// File import: Key
keyFileInput.addEventListener('change', (e) => {
  const file = e.target.files[0];
  if (!file) return;
  const reader = new FileReader();
  reader.onload = (ev) => {
    try {
      decKeySet = importKeySet(ev.target.result);
      keyStatus.classList.remove('hidden');
      decKeyFp.textContent = decKeySet.fingerprint;
      checkDecryptReady();
    } catch (err) {
      showError('Invalid key file: ' + err.message);
    }
  };
  reader.readAsText(file);
});

// File import: Encrypted data
dataFileInput.addEventListener('change', (e) => {
  const file = e.target.files[0];
  if (!file) return;
  const reader = new FileReader();
  reader.onload = (ev) => {
    try {
      decEncryptedData = importEncrypted(ev.target.result);
      dataStatus.classList.remove('hidden');
      decDataPoints.textContent = decEncryptedData.points.length;
      checkDecryptReady();

      // Visualize the imported encrypted points
      if (decKeySet) {
        const proj = projectTo3D(
          decEncryptedData.points,
          decEncryptedData.metadata.dimensions,
          decKeySet.seed
        );
        const numPts = decEncryptedData.points.length;
        const colors = new Float32Array(numPts * 3);
        const sizes = new Float32Array(numPts);
        for (let i = 0; i < numPts; i++) {
          const t = i / (numPts - 1 || 1);
          const [r, g, b] = samplePalette(renderer.palette, t);
          colors[i * 3] = r;
          colors[i * 3 + 1] = g;
          colors[i * 3 + 2] = b;
          sizes[i] = 3.0;
        }
        renderer.renderPointCloud({ positions: proj.positions, colors, sizes });
      }
    } catch (err) {
      showError('Invalid data file: ' + err.message);
    }
  };
  reader.readAsText(file);
});

function checkDecryptReady() {
  btnDecrypt.disabled = !(decKeySet && decEncryptedData);
}

// Decrypt button
btnDecrypt.addEventListener('click', () => {
  clearError();
  if (!decKeySet || !decEncryptedData) {
    showError('Please import both key and data files.');
    return;
  }

  const term = $('enc-terminal');
  if (term && currentEncMode === 'decrypt') {
    term.innerHTML = '';
  }

  try {
    if (term) logTerminal(`Initiating Lattice-Based LWE Decryption Sequence...`, 'info');
    if (term) logTerminal(`Applying Private Trapdoor (Transpose of Q)...`, 'dimmed');
    
    // Reverse Transformation
    const result = decryptLBE(decEncryptedData, decKeySet);
    
    if (term) logTerminal(`Original data vector recovery successful.`, 'success');
    if (term) logTerminal(`Filtered Gaussian noise bounds and decoded ASCII bytes.`, 'success');
    
    encDataOutput.value = result;
  } catch (e) {
    showError('Decryption failed: ' + e.message);
    if (term) logTerminal(`Error: ${e.message}`, 'warning');
  }
});

// Drag-over styling for file drop zones
['key-drop-zone', 'data-drop-zone'].forEach((id) => {
  const zone = $(id);
  zone.addEventListener('dragover', (e) => {
    e.preventDefault();
    zone.classList.add('drag-over');
  });
  zone.addEventListener('dragleave', () => {
    zone.classList.remove('drag-over');
  });
  zone.addEventListener('drop', (e) => {
    e.preventDefault();
    zone.classList.remove('drag-over');
    const fileInput = zone.querySelector('input[type="file"]');
    if (e.dataTransfer.files.length) {
      fileInput.files = e.dataTransfer.files;
      fileInput.dispatchEvent(new Event('change'));
    }
  });
});


// ═══════════════════════════════════════════════════════════
//  DIMENSIONAL REDUCTION MODE
// ═══════════════════════════════════════════════════════════

const reduceShape = $('reduce-shape');
const reduceSourceDim = $('reduce-source-dim');
const reduceTargetDim = $('reduce-target-dim');
const reduceMethod = $('reduce-method');
const reduceStepSlider = $('reduce-step-slider');
const reduceStepVal = $('reduce-step-val');
const reduceStepDesc = $('reduce-step-desc');
const reduceAnimateToggle = $('reduce-animate-toggle');
const btnReducePlot = $('btn-reduce-plot');
const reduceInfo = $('reduce-info');

let reduceShapeData = null; // { vertices, edges }
let reduceAnimId = null;
let isReduceAnimating = false;

function generateReduceShape() {
  const shape = reduceShape.value;
  const n = parseInt(reduceSourceDim.value, 10);
  const targetDim = parseInt(reduceTargetDim.value, 10);

  // Cap hypercube at 10D (2^10 = 1024 vertices)
  const cappedN = shape === 'hypercube' ? Math.min(n, 10) : n;

  switch (shape) {
    case 'hypercube':
      reduceShapeData = generateNDHypercube(cappedN, 1.5);
      break;
    case 'simplex':
      reduceShapeData = generateNDSimplex(cappedN, 2);
      break;
    case 'orthoplex':
      reduceShapeData = generateNDOrthoplex(cappedN, 2);
      break;
    case 'hypersphere':
      reduceShapeData = generateNDSphere(cappedN, 2, Math.min(400, 50 * cappedN));
      break;
    case 'hypertorus':
      reduceShapeData = generateNDTorus(cappedN, null, Math.min(500, 80 * cappedN));
      break;
    default:
      reduceShapeData = generateNDHypercube(cappedN, 1.5);
  }

  // Update slider range
  reduceStepSlider.min = targetDim;
  reduceStepSlider.max = cappedN;
  reduceStepSlider.value = cappedN;
  reduceStepVal.textContent = cappedN.toFixed(2);
  reduceStepDesc.textContent = `${cappedN}D → ${targetDim}D`;

  // Update info
  reduceInfo.classList.remove('hidden');
  $('reduce-info-shape').textContent = reduceShape.options[reduceShape.selectedIndex].text;
  $('reduce-info-verts').textContent = reduceShapeData.vertices.length.toLocaleString();
  $('reduce-info-edges').textContent = reduceShapeData.edges.length.toLocaleString();
  $('reduce-info-view').textContent = `${cappedN}D`;

  renderReducedShape();
}

function renderReducedShape() {
  if (!reduceShapeData) return;
  clearError();

  const sourceDim = reduceShapeData.vertices[0].length;
  const targetDim = parseInt(reduceTargetDim.value, 10);
  const method = reduceMethod.value;
  const step = parseFloat(reduceStepSlider.value);

  try {
    const projected = projectStepwise(
      reduceShapeData.vertices, sourceDim, targetDim, method, step
    );

    // Update info
    $('reduce-info-view').textContent = `${step.toFixed(1)}D → ${targetDim}D`;
    reduceStepDesc.textContent = `${step.toFixed(1)}D → ${targetDim}D`;

    // Render as wireframe via the tesseract renderer (vertex spheres + edge lines)
    // Convert projected to the format renderTesseract expects
    const vertices3D = projected.map((p) => {
      const r = [p[0] || 0, p[1] || 0, targetDim >= 3 ? (p[2] || 0) : 0];
      return r;
    });

    // Compute a fake "w" value from original dimension for coloring
    const wValues = reduceShapeData.vertices.map((v) => {
      // Use sum of higher-dimension coordinates for color encoding
      let extra = 0;
      for (let d = targetDim; d < v.length; d++) extra += v[d];
      return extra;
    });

    renderer.renderTesseract({
      vertices3D,
      edges: reduceShapeData.edges,
      wValues,
    });

  } catch (e) {
    showError(e.message || 'Reduction failed');
  }
}

// Generate & Reduce button
btnReducePlot.addEventListener('click', () => {
  generateReduceShape();
});

// Step slider
reduceStepSlider.addEventListener('input', () => {
  reduceStepVal.textContent = parseFloat(reduceStepSlider.value).toFixed(2);
  renderReducedShape();
});

// Method change
reduceMethod.addEventListener('change', () => {
  if (reduceShapeData) renderReducedShape();
});

// Dimension inputs change: update slider range
reduceSourceDim.addEventListener('change', () => {
  const src = parseInt(reduceSourceDim.value, 10);
  const tgt = parseInt(reduceTargetDim.value, 10);
  reduceStepSlider.min = tgt;
  reduceStepSlider.max = src;
  reduceStepSlider.value = src;
  reduceStepVal.textContent = src.toFixed(2);
  reduceStepDesc.textContent = `${src}D → ${tgt}D`;
});

reduceTargetDim.addEventListener('change', () => {
  const src = parseInt(reduceSourceDim.value, 10);
  const tgt = parseInt(reduceTargetDim.value, 10);
  reduceStepSlider.min = tgt;
  reduceStepDesc.textContent = `${src}D → ${tgt}D`;
});

// Auto-collapse animation
reduceAnimateToggle.addEventListener('change', () => {
  if (reduceAnimateToggle.checked) {
    startReduceAnimation();
  } else {
    stopReduceAnimation();
  }
});

function startReduceAnimation() {
  if (isReduceAnimating) return;
  isReduceAnimating = true;
  const targetDim = parseInt(reduceTargetDim.value, 10);
  const sourceDim = parseInt(reduceStepSlider.max, 10);
  let direction = -1; // collapsing

  function tick() {
    let current = parseFloat(reduceStepSlider.value);
    current += direction * 0.02;

    if (current <= targetDim) {
      current = targetDim;
      direction = 1; // bounce back up
    } else if (current >= sourceDim) {
      current = sourceDim;
      direction = -1; // collapse back down
    }

    reduceStepSlider.value = current;
    reduceStepVal.textContent = current.toFixed(2);
    renderReducedShape();
    reduceAnimId = requestAnimationFrame(tick);
  }

  if (!reduceShapeData) generateReduceShape();
  tick();
}

function stopReduceAnimation() {
  isReduceAnimating = false;
  if (reduceAnimId) {
    cancelAnimationFrame(reduceAnimId);
    reduceAnimId = null;
  }
}
