// The README's moving picture: the Ringmast4r top hat stands inside a globe made of the characters the program draws with.
// The land is the program's own map (EARTH_MAP in dashboard.py, handed over by render_hero.py as earth.json), one character for
// each cell, picked the way the program picks them: the more land around a cell, the heavier the character. Around the globe is
// a thin shell of glass. Streaks come in from every side and end on it in a ring: connections that were blocked.
// The hat is the one from the Ringmast4r profile page (same proportions, measured from the brand photo of the hat).
//
// Everything repeats after exactly one loop, so the last frame meets the first: the hat turns once one way, the globe once the
// other way, and every streak flies and bursts once or twice.
//
// The canvas is TRANSPARENT; render_hero.py adds the ground, the reflection, the glow and the type.
// window.renderFrame(phase, layer): 'solid' = hat, globe and streaks; 'mirror' = the same, upside down under the floor;
// 'fx' = rings on the floor and sparks (hidden where something solid is in front of them).

import * as THREE from 'three';

const q = new URLSearchParams(location.search);
const W = +(q.get('w') || 1200), H = +(q.get('h') || 630);
const TAU = Math.PI * 2, ACCENT = 0x8A203C, HOT = 0xff4f74;
const FLOOR = -1.22;
const canvas = document.getElementById('hero');
const V = (x = 0, y = 0, z = 0) => new THREE.Vector3(x, y, z);

const renderer = new THREE.WebGLRenderer({ canvas, antialias: true, alpha: true, preserveDrawingBuffer: true, premultipliedAlpha: false });
renderer.setPixelRatio(1);
renderer.setSize(W, H, false);
renderer.setClearColor(0x000000, 0);
renderer.autoClear = false;
renderer.toneMapping = THREE.ACESFilmicToneMapping;
renderer.toneMappingExposure = 1.12;
renderer.outputColorSpace = THREE.SRGBColorSpace;

const scene = new THREE.Scene();
const camera = new THREE.PerspectiveCamera(24, W / H, 0.1, 100);
camera.position.set(0, 2.05, 10.4);
camera.lookAt(0, 0.02, 0);
camera.updateMatrixWorld();
const world = new THREE.Group(); scene.add(world);            // everything solid; mirrored for the reflection

// ---------- light: a dark room, a warm box above, red strips left and right, a cold light from behind ----------
function stageEnv() {
  const env = new THREE.Scene();
  env.add(new THREE.Mesh(new THREE.SphereGeometry(20, 32, 16),
    new THREE.MeshBasicMaterial({ color: new THREE.Color(0.016, 0.011, 0.012), side: THREE.BackSide })));
  const card = (w, h, x, y, z, rgb, k) => {
    const m = new THREE.Mesh(new THREE.PlaneGeometry(w, h),
      new THREE.MeshBasicMaterial({ color: new THREE.Color(...rgb).multiplyScalar(k), side: THREE.DoubleSide }));
    m.position.set(x, y, z); m.lookAt(0, 0, 0); env.add(m);
  };
  card(7, 7, 0, 11, 1, [1, 0.96, 0.90], 3.4);
  card(9, 2.2, 0, 3.2, 12, [1, 0.94, 0.86], 2.0);
  card(3, 6, -8, 2, 7, [1, 0.95, 0.94], 1.9);
  card(1.4, 12, 9, 1, 2, [1, 0.16, 0.30], 4.5);
  card(1.4, 12, -9, 1, -2, [0.95, 0.12, 0.26], 3.6);
  card(4, 8, 3, 3, -10, [1, 0.80, 0.84], 2.0);
  card(20, 6, 0, -9, 0, [0.10, 0.015, 0.03], 1);
  const pm = new THREE.PMREMGenerator(renderer);
  const tex = pm.fromScene(env, 0.02).texture;
  pm.dispose();
  return tex;
}
scene.environment = stageEnv();
const key = new THREE.SpotLight(0xfff1dc, 80, 30, 0.5, 0.6, 1.2); key.position.set(0.5, 9, 3.5); key.target.position.set(0, 0, 0);
const rimR = new THREE.DirectionalLight(0xff4a6a, 1.8); rimR.position.set(5, 2, -4);
const rimW = new THREE.DirectionalLight(0xffe6ea, 1.4); rimW.position.set(-4, 4, -5);
scene.add(key, key.target, rimR, rimW);

const M = o => new THREE.MeshPhysicalMaterial(o);
const gold = M({ color: 0xd9a64e, metalness: 1, roughness: 0.28, envMapIntensity: 1.25 });
const glow = (c, k = 1) => { const m = new THREE.MeshBasicMaterial({ color: new THREE.Color(c).multiplyScalar(k) }); m.toneMapped = false; return m; };
function mulberry32(a) { return () => { a |= 0; a = a + 0x6D2B79F5 | 0; let t = Math.imul(a ^ a >>> 15, 1 | a); t = t + Math.imul(t ^ t >>> 7, 61 | t) ^ t; return ((t ^ t >>> 14) >>> 0) / 4294967296; }; }

// ---------- the hat (from the Ringmast4r profile page; crown base radius 1, brim at y = 0) ----------
const HAT_SCALE = 0.60, HAT_Y = -0.60;
const CH = 1.62, TOP = 1.245, BRIM = 1.5;
const rc = y => 1 + (TOP - 1) * Math.pow(Math.max(0, y) / CH, 1.35);
const spin = new THREE.Group(); world.add(spin);
const hat = new THREE.Group(); hat.scale.setScalar(HAT_SCALE); spin.add(hat);
const feltTop = M({ color: 0x070709, roughness: 0.85, sheen: 0.5, sheenColor: 0x24222a, sheenRoughness: 0.6, envMapIntensity: 0.6, side: THREE.DoubleSide });
const felt = M({ color: 0x0b0b0e, roughness: 0.78, sheen: 1, sheenColor: 0x4a4650, sheenRoughness: 0.45, envMapIntensity: 0.9, side: THREE.DoubleSide });
const satin = M({ color: 0xa00c14, roughness: 0.32, sheen: 0.5, sheenColor: 0xd83a3a, sheenRoughness: 0.35, clearcoat: 0.2, clearcoatRoughness: 0.3,
  anisotropy: 0.75, anisotropyRotation: Math.PI / 2, envMapIntensity: 0.75 });
const goldCord = M({ color: 0xc89a4c, metalness: 0.85, roughness: 0.45, envMapIntensity: 1.1 });
const socket = M({ color: 0x050403, roughness: 0.6 });

function crown() {
  const pts = [];
  for (let i = 0; i <= 60; i++) { const y = -0.02 + (CH - 0.05 + 0.02) * i / 60; pts.push(new THREE.Vector2(rc(y), y)); }
  const f = 0.05, cx = rc(CH) - f, cy = CH - f;
  for (let i = 1; i <= 10; i++) { const a = i / 10 * Math.PI / 2; pts.push(new THREE.Vector2(cx + f * Math.cos(a), cy + f * Math.sin(a))); }
  const lid = [new THREE.Vector2(cx, CH)];
  for (let i = 1; i <= 12; i++) { const r = cx * (1 - i / 12); lid.push(new THREE.Vector2(r, CH + 0.012 * Math.sin(i / 12 * Math.PI / 2))); }
  const g = new THREE.Group();
  g.add(new THREE.Mesh(new THREE.LatheGeometry(pts, 192), felt), new THREE.Mesh(new THREE.LatheGeometry(lid, 192), feltTop));
  return g;
}
const brimTop = r => 0.16 * Math.pow((r - 0.96) / (BRIM - 0.96), 2.6);
function brim() {
  const pts = [];
  for (let i = 0; i <= 40; i++) { const r = 0.96 + (BRIM - 0.96) * i / 40; pts.push(new THREE.Vector2(r, brimTop(r))); }
  const lip = 0.024, ly = brimTop(BRIM) - lip;
  for (let i = 1; i < 12; i++) { const a = Math.PI / 2 - i / 12 * Math.PI; pts.push(new THREE.Vector2(BRIM + lip * Math.cos(a), ly + lip * Math.sin(a))); }
  for (let i = 0; i <= 40; i++) { const r = BRIM - (BRIM - 0.96) * i / 40; pts.push(new THREE.Vector2(r, brimTop(r) - 2 * lip)); }
  pts.push(pts[0].clone());
  return new THREE.Mesh(new THREE.LatheGeometry(pts, 192), felt);
}
const PHI = 60 * Math.PI / 180;
function bandShape(y0, y1) {
  const rr = rc((y0 + y1) / 2), Sx = PHI * rr, rcorner = Math.min(0.11, (y1 - y0) / 2);
  const clip = s => {
    const e = Math.abs(s) - (Sx - rcorner);
    if (e <= 0) return [y0, y1];
    const dy = rcorner - Math.sqrt(Math.max(0, rcorner * rcorner - e * e));
    return [y0 + dy, y1 - dy];
  };
  return { rr, Sx, rcorner, clip };
}
function band(y0, y1) {
  const { rr, Sx, clip } = bandShape(y0, y1);
  const NU = 160, NV = 20, P = [], UV = [], I = [];
  for (let i = 0; i <= NU; i++) {
    const s = -Sx + 2 * Sx * i / NU, phi = s / rr;
    const [a, b] = clip(s * 0.999);
    const end = Math.min(1, (Sx - Math.abs(s)) / 0.12);
    for (let j = 0; j <= NV; j++) {
      const v = j / NV, y = a + (b - a) * v;
      const r = rc(y) + 0.008 + 0.022 * Math.sin(Math.PI * v) * Math.sqrt(end);
      P.push(r * Math.sin(phi), y, r * Math.cos(phi)); UV.push(i / NU, v);
    }
  }
  for (let i = 0; i < NU; i++) for (let j = 0; j < NV; j++) { const a = i * (NV + 1) + j, b = a + NV + 1; I.push(a, b, a + 1, b, b + 1, a + 1); }
  const g = new THREE.BufferGeometry();
  g.setAttribute('position', new THREE.Float32BufferAttribute(P, 3));
  g.setAttribute('uv', new THREE.Float32BufferAttribute(UV, 2));
  g.setIndex(I); g.computeVertexNormals();
  return new THREE.Mesh(g, satin);
}
function rope(y0, y1) {
  const { rr, Sx, rcorner } = bandShape(y0, y1);
  const pad = 0.02, outline = [];
  const X = Sx + pad, Y0 = y0 - pad, Y1 = y1 + pad, R = rcorner + pad;
  const seg = (ax, ay, bx, by, n) => { for (let i = 0; i < n; i++) outline.push([ax + (bx - ax) * i / n, ay + (by - ay) * i / n]); };
  const arc = (cx, cy, a0, n) => { for (let i = 0; i < n; i++) { const a = a0 + i / n * Math.PI / 2; outline.push([cx + R * Math.cos(a), cy + R * Math.sin(a)]); } };
  seg(-X + R, Y0, X - R, Y0, 300); arc(X - R, Y0 + R, -Math.PI / 2, 30);
  seg(X, Y0 + R, X, Y1 - R, 30); arc(X - R, Y1 - R, 0, 30);
  seg(X - R, Y1, -X + R, Y1, 300); arc(-X + R, Y1 - R, Math.PI / 2, 30);
  seg(-X, Y1 - R, -X, Y0 + R, 30); arc(-X + R, Y0 + R, Math.PI, 30);
  const rho = 0.013, lift = 0.02;
  const pos = outline.map(([s, y]) => { const phi = s / rr, r = rc(y) + lift; return V(r * Math.sin(phi), y, r * Math.cos(phi)); });
  const n = pos.length, group = new THREE.Group();
  let len = 0; for (let i = 0; i < n; i++) len += pos[i].distanceTo(pos[(i + 1) % n]);
  const twists = Math.round(len / 0.055);
  for (let k = 0; k < 3; k++) {
    const pts = [];
    for (let i = 0; i < n; i++) {
      const p = pos[i], t = pos[(i + 1) % n].clone().sub(pos[(i - 1 + n) % n]).normalize();
      const out = V(p.x, 0, p.z).normalize();
      const nrm = out.clone().sub(t.clone().multiplyScalar(out.dot(t))).normalize();
      const bin = V().crossVectors(t, nrm);
      const th = i / n * twists * TAU + k * TAU / 3;
      pts.push(p.clone().addScaledVector(nrm, rho * Math.cos(th)).addScaledVector(bin, rho * Math.sin(th)));
    }
    group.add(new THREE.Mesh(new THREE.TubeGeometry(new THREE.CatmullRomCurve3(pts, true), Math.round(n * 1.6), rho * 0.95, 6, true), gold));
  }
  return group;
}
function skull() {
  const g = new THREE.Group();
  const add = (geo, mat, x, y, z, sx = 1, sy = 1, sz = 1) => { const m = new THREE.Mesh(geo, mat); m.position.set(x, y, z); m.scale.set(sx, sy, sz); g.add(m); };
  const ball = new THREE.SphereGeometry(1, 24, 16), box = new THREE.BoxGeometry(1, 1, 1);
  add(ball, gold, 0, 0.012, 0, 0.05, 0.054, 0.028);
  add(ball, gold, -0.024, -0.012, 0.01, 0.02, 0.018, 0.018); add(ball, gold, 0.024, -0.012, 0.01, 0.02, 0.018, 0.018);
  add(box, gold, 0, -0.034, 0.006, 0.034, 0.02, 0.022);
  add(ball, socket, -0.019, 0.002, 0.024, 0.017, 0.019, 0.01); add(ball, socket, 0.019, 0.002, 0.024, 0.017, 0.019, 0.01);
  add(ball, socket, 0, -0.018, 0.026, 0.007, 0.01, 0.006);
  add(box, socket, 0, -0.033, 0.0175, 0.03, 0.0028, 0.002);
  for (let i = -2; i <= 2; i++) add(box, socket, i * 0.0066, -0.033, 0.0175, 0.0016, 0.015, 0.002);
  return g;
}
function fringe() {
  const rng = mulberry32(5), P = [], N = [], I = [];
  for (let k = 0; k < 300; k++) {
    const phi = rng() * TAU, r = 0.99 + rng() * 0.02, L = 0.2 + rng() * 0.34, dphi = (rng() - 0.5) * 0.6, pts = [];
    for (let i = 0; i <= 6; i++) {
      const t = i / 6, rr = r + L * t, ph = phi + dphi * t * t + (rng() - 0.5) * 0.03;
      pts.push(V(rr * Math.sin(ph), brimTop(Math.min(rr, BRIM)) + 0.012 + 0.03 * Math.sin(t * Math.PI) * rng() + (i === 0 ? 0.03 : 0), rr * Math.cos(ph)));
    }
    const geo = new THREE.TubeGeometry(new THREE.CatmullRomCurve3(pts), 16, 0.0055 + rng() * 0.003, 5, false);
    const base = P.length / 3;
    P.push(...geo.attributes.position.array); N.push(...geo.attributes.normal.array);
    for (const x of geo.index.array) I.push(base + x);
  }
  const g = new THREE.BufferGeometry();
  g.setAttribute('position', new THREE.Float32BufferAttribute(P, 3));
  g.setAttribute('normal', new THREE.Float32BufferAttribute(N, 3));
  g.setIndex(I);
  return new THREE.Mesh(g, goldCord);
}
function buildHat() {
  hat.add(crown(), brim());
  for (const [y0, y1] of [[1.14, 1.4], [0.7, 0.96], [0.26, 0.52]]) {
    hat.add(band(y0, y1), rope(y0, y1));
    const { rr, Sx } = bandShape(y0, y1), ym = (y0 + y1) / 2;
    for (const side of [-1, 1]) {
      const phi = side * (Sx - 0.15) / rr, r = rc(ym) + 0.055;
      const s = skull(); s.position.set(r * Math.sin(phi), ym, r * Math.cos(phi)); s.rotation.y = phi * 0.35; s.scale.setScalar(2.0);
      hat.add(s);
    }
  }
  hat.add(fringe());
}

// ---------- the globe: one character for each cell of the program's map, standing on a sphere ----------
// Rows of equal latitude, as many characters in a row as fit. The program's own ladder of characters is  @ # % o = + - . `
// from the most land to the least; the same ladder is used here. Characters shine (they add their light to what is behind),
// so one that is turned away or in front of the hat can be dimmed without hiding anything.
const GLOBE_R = 1.58, GLOBE_Y = 0.40, ROWS = 50;
const globe = new THREE.Group(); globe.position.y = GLOBE_Y; world.add(globe);
const ghosts = [];                                              // things of light and glass: they hide nothing
const LADDER = ['@', '#', '%', 'o', '=', '+', '-', '.'];
const cells = [];                                               // { mesh, index, n: outward direction on the globe, heavy }
const near = new THREE.Color(0xffe3e8), rim = new THREE.Color(HOT), far = new THREE.Color(0x8f1f3d), ink = new THREE.Color();

function glyphTexture(ch) {
  const c = document.createElement('canvas'); c.width = c.height = 128;
  const g = c.getContext('2d');
  g.font = '500 104px "DM Mono"'; g.textAlign = 'center'; g.textBaseline = 'alphabetic'; g.fillStyle = '#fff';
  const m = g.measureText(ch), mid = (m.actualBoundingBoxAscent - m.actualBoundingBoxDescent) / 2;
  g.fillText(ch, 64, 64 + mid);                                 // every character sits in the middle of its cell
  const t = new THREE.CanvasTexture(c); t.colorSpace = THREE.SRGBColorSpace; t.anisotropy = 8;
  return t;
}
function buildGlobe(map) {
  const mh = map.length, mw = map[0].length;
  const land = (lat, lon) => {                                  // lat 90 = north; the map's first row is the north
    const y = Math.min(mh - 1, Math.max(0, Math.round((90 - lat) / 180 * (mh - 1))));
    const x = ((Math.round((lon + 180) / 360 * (mw - 1)) % mw) + mw) % mw;
    return map[y][x] !== ' ';
  };
  const lists = LADDER.map(() => []);
  const dLat = 180 / ROWS;
  for (let i = 0; i < ROWS; i++) {
    const lat = 90 - (i + 0.5) * dLat, c = Math.cos(lat * Math.PI / 180), cols = Math.max(6, Math.round(ROWS * 2 * c)), dLon = 360 / cols;
    for (let j = 0; j < cols; j++) {
      const lon = -180 + (j + 0.5) * dLon;
      let d = 0;
      for (const [a, b, w] of [[0, 0, 4], [dLat, 0, 1], [-dLat, 0, 1], [0, dLon, 1], [0, -dLon, 1], [dLat, dLon, .5], [dLat, -dLon, .5], [-dLat, dLon, .5], [-dLat, -dLon, .5]])
        if (land(Math.max(-89, Math.min(89, lat + a)), lon + b)) d += w / 10;
      let k;
      if (land(lat, lon)) k = d >= 0.99 ? 0 : d >= 0.8 ? 1 : d >= 0.65 ? 2 : 3;
      else k = d >= 0.3 ? 4 : d >= 0.15 ? 5 : d > 0 ? 6 : ((i + j) % 2 ? -1 : 7);
      if (k < 0) continue;
      const la = lat * Math.PI / 180, lo = lon * Math.PI / 180;
      lists[k].push({ n: V(Math.cos(la) * Math.sin(lo), Math.sin(la), Math.cos(la) * Math.cos(lo)), heavy: k < 4 ? 1 : k < 7 ? 0.62 : 0.30 });
    }
  }
  const size = GLOBE_R * Math.PI / ROWS * 1.22, plane = new THREE.PlaneGeometry(size, size), up = V(0, 1, 0), m4 = new THREE.Matrix4(), x = V(), y = V();
  lists.forEach((list, k) => {
    if (!list.length) return;
    const mat = new THREE.MeshBasicMaterial({ map: glyphTexture(LADDER[k]), transparent: true, depthWrite: false, side: THREE.DoubleSide, blending: THREE.AdditiveBlending });
    mat.toneMapped = false;
    const mesh = new THREE.InstancedMesh(plane, mat, list.length); mesh.frustumCulled = false;
    list.forEach((cell, index) => {
      x.crossVectors(up, cell.n).normalize(); y.crossVectors(cell.n, x);
      m4.makeBasis(x, y, cell.n).setPosition(cell.n.clone().multiplyScalar(GLOBE_R));
      mesh.setMatrixAt(index, m4); mesh.setColorAt(index, near);
      cells.push({ mesh, index, n: cell.n, heavy: cell.heavy });
    });
    globe.add(mesh); ghosts.push(mesh);
  });
  // the glass around it
  const glass = new THREE.Mesh(new THREE.SphereGeometry(GLOBE_R * 1.045, 96, 64),
    new THREE.MeshPhysicalMaterial({ color: 0xff8aa0, transparent: true, opacity: 0.075, roughness: 0.08, metalness: 0, depthWrite: false, side: THREE.DoubleSide, envMapIntensity: 1.5 }));
  glass.position.y = GLOBE_Y; world.add(glass); ghosts.push(glass);
}
const toEye = V(), turned = V();
function lightGlobe() {
  toEye.copy(camera.position).sub(globe.position).normalize();
  const touched = new Set();
  for (const c of cells) {
    turned.copy(c.n).applyQuaternion(globe.quaternion);
    const f = turned.dot(toEye);                                 // 1 = facing us, -1 = on the far side
    const edge = 1 - Math.abs(f);
    if (f >= 0) ink.copy(near).lerp(rim, edge * edge).multiplyScalar(c.heavy * (0.36 + 0.64 * edge * edge));
    else ink.copy(far).lerp(rim, edge * edge * edge).multiplyScalar(c.heavy * (0.50 + 0.50 * edge));
    c.mesh.setColorAt(c.index, ink); touched.add(c.mesh);
  }
  for (const m of touched) m.instanceColor.needsUpdate = true;
}

// ---------- blocked connections: a streak flies in, ends on the glass, a ring spreads where it ended ----------
const SHELL = GLOBE_R * 1.045, shots = [];
function buildShots() {
  const rng = mulberry32(23), streak = new THREE.CylinderGeometry(0.011, 0.002, 1, 8, 1).translate(0, -0.5, 0).rotateX(-Math.PI / 2);   // its head at the origin, its tail behind
  const head = new THREE.SphereGeometry(0.021, 12, 8), ring = new THREE.RingGeometry(0.92, 1, 48);
  for (let k = 0; k < 16; k++) {
    const az = (k / 16 + 0.04 * (rng() - 0.5)) * TAU + 0.35;
    let el = (-0.10 + 0.62 * rng()) * (k % 3 === 2 ? 0.4 : 1);
    if (Math.cos(az) > 0.2) el = 0.30 + 0.30 * rng();           // one that comes from our side comes from above, or it would fly through the name
    const n = V(Math.cos(el) * Math.sin(az), Math.sin(el), Math.cos(el) * Math.cos(az));
    const g = new THREE.Group(); g.position.y = GLOBE_Y; g.lookAt(n.x, GLOBE_Y + n.y, n.z); world.add(g);                         // +z of this group points away from the globe
    const white = k % 4 === 0, body = new THREE.Mesh(streak, glow(white ? 0xfff0f2 : HOT, 1.5)), tip = new THREE.Mesh(head, glow(0xffffff, 1.6));
    const mat = new THREE.MeshBasicMaterial({ color: white ? 0xffffff : HOT, transparent: true, depthWrite: false, side: THREE.DoubleSide, blending: THREE.AdditiveBlending }); mat.toneMapped = false;
    const burst = new THREE.Mesh(ring, mat); burst.position.z = SHELL + 0.004;
    const flash = new THREE.Mesh(new THREE.CircleGeometry(1, 32), mat.clone()); flash.position.z = SHELL + 0.003;
    g.add(body, tip, burst, flash); ghosts.push(burst, flash);
    shots.push({ body, tip, burst, flash, off: rng(), twice: k % 2 === 0, len: 0.55 + 0.5 * rng() });
  }
}
function setShots(p) {
  for (const s of shots) {
    const t = (p * (s.twice ? 2 : 1) + s.off) % 1;              // 0 .. 0.45 flying, 0.45 .. 1 the ring
    const flying = t < 0.45, u = t / 0.45, b = (t - 0.45) / 0.55;
    s.body.visible = s.tip.visible = flying;
    if (flying) {
      const d = SHELL + (1 - u) ** 1.25 * 5.2;                   // slower as it arrives
      s.body.position.z = s.tip.position.z = d;
      s.body.scale.set(1, 1, s.len * Math.min(1, u * 4) * (0.35 + 0.65 * (1 - u)));
    }
    s.burst.visible = s.flash.visible = !flying;
    if (!flying) {
      s.burst.scale.setScalar(0.04 + 0.30 * (1 - (1 - b) ** 2.2)); s.burst.material.opacity = 0.95 * (1 - b) ** 1.6;
      s.flash.scale.setScalar(0.035 + 0.05 * b); s.flash.material.opacity = Math.max(0, 1 - b * 5);
    }
  }
}

// ---------- fx: rings on the floor, sparks rising from it ----------
const fx = new THREE.Group(); scene.add(fx);
const ringMat = (c, o) => { const m = new THREE.MeshBasicMaterial({ color: c, transparent: true, opacity: o, depthWrite: false, side: THREE.DoubleSide }); m.toneMapped = false; return m; };
const flat = (r0, r1, mat, y) => { const m = new THREE.Mesh(new THREE.RingGeometry(r0, r1, 200), mat); m.rotation.x = -Math.PI / 2; m.position.y = FLOOR + y; fx.add(m); return m; };
flat(3.10, 3.148, ringMat(HOT, 0.85), 0.002); flat(3.27, 3.283, ringMat(0xffffff, 0.22), 0.002);
const rings = [0, 1 / 3, 2 / 3].map(off => ({ m: flat(0.986, 1, ringMat(HOT, 0), 0.003), off }));
function sprite() {
  const c = document.createElement('canvas'); c.width = c.height = 64; const g = c.getContext('2d'), r = g.createRadialGradient(32, 32, 0, 32, 32, 32);
  r.addColorStop(0, 'rgba(255,255,255,1)'); r.addColorStop(0.30, 'rgba(255,255,255,.85)'); r.addColorStop(0.6, 'rgba(255,255,255,.20)'); r.addColorStop(1, 'rgba(255,255,255,0)');
  g.fillStyle = r; g.fillRect(0, 0, 64, 64); return new THREE.CanvasTexture(c);
}
const SPARKS = 300, hot = new THREE.Color(0xfff0f2), mid = new THREE.Color(HOT), cold = new THREE.Color(0x5c0e22), tint = new THREE.Color();
const sparkGeo = new THREE.BufferGeometry();
sparkGeo.setAttribute('position', new THREE.BufferAttribute(new Float32Array(SPARKS * 3), 3)); sparkGeo.setAttribute('color', new THREE.BufferAttribute(new Float32Array(SPARKS * 4), 4));
const sparks = new THREE.Points(sparkGeo, new THREE.PointsMaterial({ size: 0.16, map: sprite(), transparent: true, depthWrite: false, toneMapped: false, vertexColors: true }));   // three.js counts point sizes as if the lens were 90 degrees wide
sparks.frustumCulled = false; fx.add(sparks);
const rnd = mulberry32(41), seeds = Array.from({ length: SPARKS }, () => [rnd(), rnd(), rnd(), rnd(), rnd()]);
function setSparks(p) {
  const v = V();
  seeds.forEach((s, i) => {                                      // born and gone within the loop, once or twice
    const t = (p * (1 + Math.floor(s[4] * 2)) + s[0]) % 1, a = s[1] * TAU, r = 1.9 + 2.2 * s[2];
    v.set(Math.sin(a) * r + 0.10 * Math.sin(TAU * (t * 2 + s[0])), FLOOR + t * (0.7 + 1.9 * s[3]), Math.cos(a) * r * 0.8);
    const age = 0.2 + 0.8 * t, alpha = 0.85 * Math.min(1, t * 8) * (1 - t) ** 1.1;
    tint.copy(hot).lerp(mid, Math.min(1, age * 2.2)).lerp(cold, Math.max(0, age * 1.6 - 0.6));
    sparkGeo.attributes.position.setXYZ(i, v.x, v.y, v.z); sparkGeo.attributes.color.setXYZW(i, tint.r, tint.g, tint.b, alpha);
  });
  sparkGeo.attributes.position.needsUpdate = true; sparkGeo.attributes.color.needsUpdate = true;
}

function setPhase(p) {
  spin.position.set(0, HAT_Y + 0.02 * Math.sin(p * TAU * 2), 0);
  spin.rotation.set(0, TAU * p - 0.62 * Math.sin(TAU * p), 0);      // one turn, slow while face-on
  globe.rotation.set(0, -TAU * p + 0.5, 0);                         // the globe turns once the other way, at one pace
  globe.updateMatrixWorld(true);
  lightGlobe(); setShots(p);
  for (const r of rings) { const t = (p + r.off) % 1; r.m.scale.setScalar(2.0 + t * 1.6); r.m.material.opacity = Math.pow(1 - t, 1.5) * 0.7 * Math.min(1, t * 8); }
  setSparks(p);
}

const depthOnly = new THREE.MeshBasicMaterial({ colorWrite: false, side: THREE.DoubleSide });
window.renderFrame = (p, layer = 'solid') => {
  setPhase(p); renderer.clear();
  if (layer === 'fx') {
    const seen = ghosts.map(g => g.visible);
    for (const g of ghosts) g.visible = false;                   // light and glass hide nothing
    fx.visible = false; world.visible = true; scene.overrideMaterial = depthOnly; renderer.render(scene, camera); scene.overrideMaterial = null;
    fx.visible = true; world.visible = false; renderer.render(scene, camera); world.visible = true;
    ghosts.forEach((g, i) => { g.visible = seen[i]; });
  } else {
    const upside = layer === 'mirror'; fx.visible = false;
    world.scale.y = upside ? -1 : 1; world.position.y = upside ? 2 * FLOOR : 0; world.updateMatrixWorld(true);
    renderer.render(scene, camera);
    world.scale.y = 1; world.position.y = 0; world.updateMatrixWorld(true);
  }
  return canvas.toDataURL('image/png');
};
window.floorY = () => { const v = V(0, FLOOR, 0).project(camera); return (1 - v.y) / 2 * H; };
window.glInfo = () => { const gl = renderer.getContext(), e = gl.getExtension('WEBGL_debug_renderer_info'); return e ? gl.getParameter(e.UNMASKED_RENDERER_WEBGL) : gl.getParameter(gl.RENDERER); };

try {
  const font = new FontFace('DM Mono', 'url(vendor/fonts/DMMono-Medium.ttf)', { weight: '500' });
  await font.load(); document.fonts.add(font);
  const map = await (await fetch('earth.json')).json();
  buildHat(); buildGlobe(map); buildShots(); setPhase(0);
  document.body.dataset.cells = String(cells.length);
  document.body.dataset.ready = '1';
} catch (e) { document.body.dataset.error = String(e && e.stack || e); }
