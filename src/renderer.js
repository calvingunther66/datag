/**
 * renderer.js — Three.js 3D scene management
 * Supports surfaces, curves, point clouds, and tesseract wireframes
 */
import * as THREE from 'three';
import { OrbitControls } from 'three/addons/controls/OrbitControls.js';

// ——————— Color palettes ———————
const PALETTES = {
  viridis: [
    [0.267, 0.004, 0.329],
    [0.282, 0.141, 0.458],
    [0.253, 0.265, 0.530],
    [0.207, 0.372, 0.553],
    [0.164, 0.471, 0.558],
    [0.128, 0.567, 0.551],
    [0.134, 0.658, 0.518],
    [0.267, 0.749, 0.441],
    [0.478, 0.821, 0.318],
    [0.741, 0.873, 0.150],
    [0.993, 0.906, 0.144],
  ],
  plasma: [
    [0.051, 0.031, 0.531],
    [0.229, 0.029, 0.630],
    [0.381, 0.042, 0.680],
    [0.520, 0.028, 0.686],
    [0.648, 0.058, 0.639],
    [0.760, 0.137, 0.545],
    [0.856, 0.241, 0.428],
    [0.928, 0.360, 0.302],
    [0.972, 0.498, 0.177],
    [0.984, 0.651, 0.054],
    [0.940, 0.975, 0.131],
  ],
  inferno: [
    [0.001, 0.000, 0.014],
    [0.042, 0.035, 0.165],
    [0.137, 0.040, 0.329],
    [0.258, 0.039, 0.406],
    [0.382, 0.063, 0.390],
    [0.510, 0.104, 0.333],
    [0.638, 0.163, 0.253],
    [0.764, 0.248, 0.159],
    [0.871, 0.371, 0.065],
    [0.944, 0.536, 0.010],
    [0.988, 0.998, 0.645],
  ],
  cool: [
    [0.431, 0.251, 0.667],
    [0.361, 0.341, 0.776],
    [0.298, 0.431, 0.859],
    [0.239, 0.525, 0.906],
    [0.188, 0.616, 0.914],
    [0.157, 0.694, 0.890],
    [0.145, 0.761, 0.843],
    [0.137, 0.820, 0.784],
    [0.137, 0.871, 0.710],
    [0.208, 0.914, 0.635],
    [0.365, 0.953, 0.545],
  ],
  rainbow: [
    [1.0, 0.0, 0.0],
    [1.0, 0.33, 0.0],
    [1.0, 0.66, 0.0],
    [1.0, 1.0, 0.0],
    [0.5, 1.0, 0.0],
    [0.0, 1.0, 0.0],
    [0.0, 1.0, 0.5],
    [0.0, 0.8, 1.0],
    [0.0, 0.4, 1.0],
    [0.33, 0.0, 1.0],
    [0.66, 0.0, 1.0],
  ],
  ocean: [
    [0.008, 0.243, 0.541],
    [0.0, 0.290, 0.580],
    [0.0, 0.353, 0.639],
    [0.0, 0.435, 0.706],
    [0.0, 0.518, 0.769],
    [0.0, 0.600, 0.820],
    [0.0, 0.706, 0.847],
    [0.278, 0.773, 0.871],
    [0.455, 0.827, 0.894],
    [0.565, 0.878, 0.918],
    [0.678, 0.933, 0.945],
  ],
};

export function samplePalette(palette, t) {
  t = Math.max(0, Math.min(1, t));
  const colors = PALETTES[palette] || PALETTES.viridis;
  const n = colors.length - 1;
  const idx = t * n;
  const lo = Math.floor(idx);
  const hi = Math.min(lo + 1, n);
  const f = idx - lo;
  return [
    colors[lo][0] + f * (colors[hi][0] - colors[lo][0]),
    colors[lo][1] + f * (colors[hi][1] - colors[lo][1]),
    colors[lo][2] + f * (colors[hi][2] - colors[lo][2]),
  ];
}

export class Renderer {
  constructor(container) {
    this.container = container;
    this.palette = 'viridis';
    this.surfaceMesh = null;
    this.wireframeMesh = null;
    this.curveLine = null;
    this.pointCloud = null;
    this.tesseractGroup = null;
    this.axesGroup = null;
    this.showWireframe = false;
    this.showAxes = true;

    // Scene
    this.scene = new THREE.Scene();
    this.scene.background = new THREE.Color(0x0a0a0f);
    this.scene.fog = new THREE.FogExp2(0x0a0a0f, 0.015);

    // Camera
    this.camera = new THREE.PerspectiveCamera(50, 1, 0.1, 500);
    this.camera.position.set(10, 8, 10);

    // Renderer
    this.webglRenderer = new THREE.WebGLRenderer({
      antialias: true,
      alpha: false,
      preserveDrawingBuffer: true,
    });
    this.webglRenderer.setPixelRatio(Math.min(window.devicePixelRatio, 2));
    this.webglRenderer.shadowMap.enabled = false;
    this.webglRenderer.toneMapping = THREE.ACESFilmicToneMapping;
    this.webglRenderer.toneMappingExposure = 1.0;
    container.appendChild(this.webglRenderer.domElement);

    // Controls
    this.controls = new OrbitControls(this.camera, this.webglRenderer.domElement);
    this.controls.enableDamping = true;
    this.controls.dampingFactor = 0.08;
    this.controls.minDistance = 2;
    this.controls.maxDistance = 100;
    this.controls.autoRotate = false;
    this.controls.autoRotateSpeed = 1.2;

    // Lights
    const ambient = new THREE.AmbientLight(0xffffff, 0.5);
    this.scene.add(ambient);

    const dirLight = new THREE.DirectionalLight(0xffffff, 0.8);
    dirLight.position.set(8, 12, 10);
    this.scene.add(dirLight);

    const dirLight2 = new THREE.DirectionalLight(0x8888ff, 0.3);
    dirLight2.position.set(-6, -4, -8);
    this.scene.add(dirLight2);

    // Ground glow
    const groundGeo = new THREE.PlaneGeometry(60, 60);
    const groundMat = new THREE.MeshBasicMaterial({
      color: 0x7c6aff,
      transparent: true,
      opacity: 0.02,
    });
    const ground = new THREE.Mesh(groundGeo, groundMat);
    ground.rotation.x = -Math.PI / 2;
    ground.position.y = -0.1;
    this.scene.add(ground);

    // Create axes
    this._createAxes();

    // Resize
    this._onResize = this._onResize.bind(this);
    window.addEventListener('resize', this._onResize);
    this._onResize();

    // Animation loop
    this._animate = this._animate.bind(this);
    this._animate();
  }

  _onResize() {
    const w = this.container.clientWidth;
    const h = this.container.clientHeight;
    this.camera.aspect = w / h;
    this.camera.updateProjectionMatrix();
    this.webglRenderer.setSize(w, h);
  }

  _animate() {
    requestAnimationFrame(this._animate);
    this.controls.update();
    this.webglRenderer.render(this.scene, this.camera);
  }

  _createAxes() {
    if (this.axesGroup) this.scene.remove(this.axesGroup);
    this.axesGroup = new THREE.Group();

    const len = 8;
    const axisColors = [0xff4466, 0x44ff66, 0x4488ff];
    const dirs = [
      new THREE.Vector3(1, 0, 0),
      new THREE.Vector3(0, 1, 0),
      new THREE.Vector3(0, 0, 1),
    ];
    const labels = ['X', 'Y', 'Z'];

    dirs.forEach((dir, i) => {
      const points = [
        dir.clone().multiplyScalar(-len),
        dir.clone().multiplyScalar(len),
      ];
      const geo = new THREE.BufferGeometry().setFromPoints(points);
      const mat = new THREE.LineBasicMaterial({
        color: axisColors[i],
        transparent: true,
        opacity: 0.5,
      });
      this.axesGroup.add(new THREE.Line(geo, mat));

      for (let t = -len; t <= len; t++) {
        if (t === 0) continue;
        const tickLen = 0.1;
        const tickPoints = [];
        const p = dir.clone().multiplyScalar(t);
        const cross = i === 1 ? new THREE.Vector3(1, 0, 0) : new THREE.Vector3(0, 1, 0);
        tickPoints.push(p.clone().add(cross.clone().multiplyScalar(-tickLen)));
        tickPoints.push(p.clone().add(cross.clone().multiplyScalar(tickLen)));
        const tGeo = new THREE.BufferGeometry().setFromPoints(tickPoints);
        const tMat = new THREE.LineBasicMaterial({
          color: axisColors[i],
          transparent: true,
          opacity: 0.25,
        });
        this.axesGroup.add(new THREE.Line(tGeo, tMat));
      }

      const canvas = document.createElement('canvas');
      canvas.width = 64; canvas.height = 64;
      const ctx = canvas.getContext('2d');
      ctx.fillStyle = `#${axisColors[i].toString(16).padStart(6, '0')}`;
      ctx.font = 'bold 48px Inter, sans-serif';
      ctx.textAlign = 'center';
      ctx.textBaseline = 'middle';
      ctx.fillText(labels[i], 32, 32);
      const tex = new THREE.CanvasTexture(canvas);
      const spriteMat = new THREE.SpriteMaterial({ map: tex, transparent: true, opacity: 0.8 });
      const sprite = new THREE.Sprite(spriteMat);
      sprite.position.copy(dir.clone().multiplyScalar(len + 0.6));
      sprite.scale.set(0.8, 0.8, 0.8);
      this.axesGroup.add(sprite);
    });

    const gridHelper = new THREE.GridHelper(16, 16, 0x333355, 0x1a1a2e);
    gridHelper.material.transparent = true;
    gridHelper.material.opacity = 0.4;
    this.axesGroup.add(gridHelper);

    this.scene.add(this.axesGroup);
  }

  setAxesVisible(visible) {
    this.showAxes = visible;
    if (this.axesGroup) this.axesGroup.visible = visible;
  }

  setPalette(name) {
    this.palette = name;
  }

  setAutoRotate(enabled) {
    this.controls.autoRotate = enabled;
  }

  resetView() {
    this.camera.position.set(10, 8, 10);
    this.controls.target.set(0, 0, 0);
    this.controls.update();
  }

  /**
   * Render an explicit surface from mesh data.
   */
  renderSurface(data) {
    this._clearGraphObjects();

    const { positions, indices, zMin, zMax } = data;
    const geometry = new THREE.BufferGeometry();

    const vertexCount = positions.length / 3;
    const remapped = new Float32Array(positions.length);
    const colors = new Float32Array(vertexCount * 3);
    const range = zMax - zMin || 1;

    for (let i = 0; i < vertexCount; i++) {
      const x = positions[i * 3];
      const y = positions[i * 3 + 1];
      const z = positions[i * 3 + 2];
      remapped[i * 3] = x;
      remapped[i * 3 + 1] = z;
      remapped[i * 3 + 2] = y;

      const t = (z - zMin) / range;
      const [r, g, b] = samplePalette(this.palette, t);
      colors[i * 3] = r;
      colors[i * 3 + 1] = g;
      colors[i * 3 + 2] = b;
    }

    geometry.setAttribute('position', new THREE.BufferAttribute(remapped, 3));
    geometry.setAttribute('color', new THREE.BufferAttribute(colors, 3));
    geometry.setIndex(new THREE.BufferAttribute(indices, 1));
    geometry.computeVertexNormals();

    const material = new THREE.MeshPhongMaterial({
      vertexColors: true,
      side: THREE.DoubleSide,
      shininess: 40,
      specular: 0x222244,
      transparent: true,
      opacity: 0.92,
    });

    this.surfaceMesh = new THREE.Mesh(geometry, material);
    this.scene.add(this.surfaceMesh);

    const wireMat = new THREE.MeshBasicMaterial({
      color: 0xffffff,
      wireframe: true,
      transparent: true,
      opacity: 0.08,
    });
    this.wireframeMesh = new THREE.Mesh(geometry, wireMat);
    this.wireframeMesh.visible = this.showWireframe;
    this.scene.add(this.wireframeMesh);
  }

  /**
   * Render a surface from 4D data, using wValues for color encoding.
   * The positions are already projected to 3D by the math engine.
   */
  renderSurface4D(data) {
    this._clearGraphObjects();

    const { positions, indices, wValues } = data;
    const geometry = new THREE.BufferGeometry();
    const vertexCount = positions.length / 3;
    const remapped = new Float32Array(positions.length);
    const colors = new Float32Array(vertexCount * 3);

    // Find w range for color mapping
    let wMin = Infinity, wMax = -Infinity;
    for (let i = 0; i < wValues.length; i++) {
      if (wValues[i] < wMin) wMin = wValues[i];
      if (wValues[i] > wMax) wMax = wValues[i];
    }
    const wRange = wMax - wMin || 1;

    for (let i = 0; i < vertexCount; i++) {
      // Positions are already in 3D projected space — use x,z,y swap for Three.js y-up
      remapped[i * 3] = positions[i * 3];
      remapped[i * 3 + 1] = positions[i * 3 + 2]; // z → y (up)
      remapped[i * 3 + 2] = positions[i * 3 + 1]; // y → z (depth)

      // Color from 4th dimension (w)
      const t = (wValues[i] - wMin) / wRange;
      const [r, g, b] = samplePalette(this.palette, t);
      colors[i * 3] = r;
      colors[i * 3 + 1] = g;
      colors[i * 3 + 2] = b;
    }

    geometry.setAttribute('position', new THREE.BufferAttribute(remapped, 3));
    geometry.setAttribute('color', new THREE.BufferAttribute(colors, 3));
    geometry.setIndex(new THREE.BufferAttribute(indices, 1));
    geometry.computeVertexNormals();

    const material = new THREE.MeshPhongMaterial({
      vertexColors: true,
      side: THREE.DoubleSide,
      shininess: 40,
      specular: 0x222244,
      transparent: true,
      opacity: 0.88,
    });

    this.surfaceMesh = new THREE.Mesh(geometry, material);
    this.scene.add(this.surfaceMesh);

    const wireMat = new THREE.MeshBasicMaterial({
      color: 0xffffff,
      wireframe: true,
      transparent: true,
      opacity: 0.08,
    });
    this.wireframeMesh = new THREE.Mesh(geometry, wireMat);
    this.wireframeMesh.visible = this.showWireframe;
    this.scene.add(this.wireframeMesh);
  }

  /**
   * Render a tesseract wireframe.
   * @param {{ vertices3D: number[][], edges: [number,number][], wValues: number[] }} data
   */
  renderTesseract(data) {
    this._clearGraphObjects();

    const { vertices3D, edges, wValues } = data;
    this.tesseractGroup = new THREE.Group();

    // Find w range
    let wMin = Infinity, wMax = -Infinity;
    for (const w of wValues) {
      if (w < wMin) wMin = w;
      if (w > wMax) wMax = w;
    }
    const wRange = wMax - wMin || 1;

    // Draw edges
    for (const [i, j] of edges) {
      const a = vertices3D[i];
      const b = vertices3D[j];
      const points = [
        new THREE.Vector3(a[0], a[2], a[1]), // swap y/z for Three.js
        new THREE.Vector3(b[0], b[2], b[1]),
      ];
      const geo = new THREE.BufferGeometry().setFromPoints(points);

      // Color edge by average w
      const avgW = (wValues[i] + wValues[j]) / 2;
      const t = (avgW - wMin) / wRange;
      const [r, g, bb] = samplePalette(this.palette, t);
      const col = new THREE.Color(r, g, bb);

      const mat = new THREE.LineBasicMaterial({
        color: col,
        transparent: true,
        opacity: 0.8,
        linewidth: 2,
      });
      this.tesseractGroup.add(new THREE.Line(geo, mat));
    }

    // Draw vertex spheres
    const sphereGeo = new THREE.SphereGeometry(0.08, 12, 12);
    for (let i = 0; i < vertices3D.length; i++) {
      const v = vertices3D[i];
      const t = (wValues[i] - wMin) / wRange;
      const [r, g, b] = samplePalette(this.palette, t);
      const mat = new THREE.MeshPhongMaterial({
        color: new THREE.Color(r, g, b),
        emissive: new THREE.Color(r * 0.3, g * 0.3, b * 0.3),
      });
      const sphere = new THREE.Mesh(sphereGeo, mat);
      sphere.position.set(v[0], v[2], v[1]); // swap y/z
      this.tesseractGroup.add(sphere);
    }

    this.scene.add(this.tesseractGroup);
  }

  /**
   * Render a point cloud with per-point color and size.
   * @param {{ positions: Float32Array, colors: Float32Array, sizes: Float32Array }} data
   */
  renderPointCloud(data) {
    this._clearGraphObjects();

    const { positions, colors, sizes } = data;
    const geometry = new THREE.BufferGeometry();
    const vertexCount = positions.length / 3;

    // Remap y/z for Three.js
    const remapped = new Float32Array(positions.length);
    for (let i = 0; i < vertexCount; i++) {
      remapped[i * 3] = positions[i * 3];
      remapped[i * 3 + 1] = positions[i * 3 + 2];
      remapped[i * 3 + 2] = positions[i * 3 + 1];
    }

    geometry.setAttribute('position', new THREE.BufferAttribute(remapped, 3));
    geometry.setAttribute('color', new THREE.BufferAttribute(colors, 3));
    geometry.setAttribute('size', new THREE.BufferAttribute(sizes, 1));

    // Custom shader for per-point size
    const material = new THREE.ShaderMaterial({
      uniforms: {
        opacity: { value: 0.85 },
      },
      vertexShader: `
        attribute float size;
        varying vec3 vColor;
        void main() {
          vColor = color;
          vec4 mvPosition = modelViewMatrix * vec4(position, 1.0);
          gl_PointSize = size * (200.0 / -mvPosition.z);
          gl_PointSize = clamp(gl_PointSize, 1.0, 40.0);
          gl_Position = projectionMatrix * mvPosition;
        }
      `,
      fragmentShader: `
        uniform float opacity;
        varying vec3 vColor;
        void main() {
          float dist = length(gl_PointCoord - vec2(0.5));
          if (dist > 0.5) discard;
          float alpha = opacity * smoothstep(0.5, 0.3, dist);
          gl_FragColor = vec4(vColor, alpha);
        }
      `,
      vertexColors: true,
      transparent: true,
      depthWrite: false,
    });

    this.pointCloud = new THREE.Points(geometry, material);
    this.scene.add(this.pointCloud);
  }

  /**
   * Render a parametric curve from vertex data.
   */
  renderCurve(data) {
    this._clearGraphObjects();

    const { positions } = data;
    const geometry = new THREE.BufferGeometry();
    const vertexCount = positions.length / 3;
    const remapped = new Float32Array(positions.length);
    const colors = new Float32Array(vertexCount * 3);

    for (let i = 0; i < vertexCount; i++) {
      const x = positions[i * 3];
      const y = positions[i * 3 + 1];
      const z = positions[i * 3 + 2];
      remapped[i * 3] = x;
      remapped[i * 3 + 1] = z;
      remapped[i * 3 + 2] = y;

      const t = i / (vertexCount - 1);
      const [r, g, b] = samplePalette(this.palette, t);
      colors[i * 3] = r;
      colors[i * 3 + 1] = g;
      colors[i * 3 + 2] = b;
    }

    geometry.setAttribute('position', new THREE.BufferAttribute(remapped, 3));
    geometry.setAttribute('color', new THREE.BufferAttribute(colors, 3));

    const material = new THREE.LineBasicMaterial({
      vertexColors: true,
      linewidth: 2,
    });

    this.curveLine = new THREE.Line(geometry, material);
    this.scene.add(this.curveLine);

    // Tube for thickness
    const curve3Points = [];
    for (let i = 0; i < vertexCount; i++) {
      curve3Points.push(new THREE.Vector3(remapped[i*3], remapped[i*3+1], remapped[i*3+2]));
    }

    if (curve3Points.length > 1) {
      try {
        const tubeCurve = new THREE.CatmullRomCurve3(curve3Points, false);
        const tubeGeo = new THREE.TubeGeometry(tubeCurve, Math.min(vertexCount, 500), 0.04, 8, false);
        const tubeColors = new Float32Array(tubeGeo.attributes.position.count * 3);
        for (let i = 0; i < tubeGeo.attributes.position.count; i++) {
          const t = i / tubeGeo.attributes.position.count;
          const [r, g, b] = samplePalette(this.palette, t);
          tubeColors[i * 3] = r;
          tubeColors[i * 3 + 1] = g;
          tubeColors[i * 3 + 2] = b;
        }
        tubeGeo.setAttribute('color', new THREE.BufferAttribute(tubeColors, 3));
        const tubeMat = new THREE.MeshPhongMaterial({
          vertexColors: true,
          side: THREE.DoubleSide,
          shininess: 60,
        });
        const tubeMesh = new THREE.Mesh(tubeGeo, tubeMat);
        this.surfaceMesh = tubeMesh;
        this.scene.add(tubeMesh);
      } catch (e) {
        // Fallback: just show the line
      }
    }
  }

  setWireframe(show) {
    this.showWireframe = show;
    if (this.wireframeMesh) this.wireframeMesh.visible = show;
  }

  _clearGraphObjects() {
    if (this.surfaceMesh) {
      this.scene.remove(this.surfaceMesh);
      this.surfaceMesh.geometry?.dispose();
      this.surfaceMesh.material?.dispose();
      this.surfaceMesh = null;
    }
    if (this.wireframeMesh) {
      this.scene.remove(this.wireframeMesh);
      this.wireframeMesh.geometry?.dispose();
      this.wireframeMesh.material?.dispose();
      this.wireframeMesh = null;
    }
    if (this.curveLine) {
      this.scene.remove(this.curveLine);
      this.curveLine.geometry?.dispose();
      this.curveLine.material?.dispose();
      this.curveLine = null;
    }
    if (this.pointCloud) {
      this.scene.remove(this.pointCloud);
      this.pointCloud.geometry?.dispose();
      this.pointCloud.material?.dispose();
      this.pointCloud = null;
    }
    if (this.tesseractGroup) {
      this.tesseractGroup.traverse((child) => {
        if (child.geometry) child.geometry.dispose();
        if (child.material) child.material.dispose();
      });
      this.scene.remove(this.tesseractGroup);
      this.tesseractGroup = null;
    }
  }

  screenshot() {
    this.webglRenderer.render(this.scene, this.camera);
    return this.webglRenderer.domElement.toDataURL('image/png');
  }

  dispose() {
    window.removeEventListener('resize', this._onResize);
    this._clearGraphObjects();
    this.webglRenderer.dispose();
  }
}
