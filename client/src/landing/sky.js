/**
 * Animated sky for the landing page, on a 2D canvas (no WebGL, no libraries).
 *
 * Morning: a bright sky with volumetric-looking clouds flying toward the
 * viewer. Each cloud is a pre-rendered sprite built from dozens of shaded
 * "puffs" (dark underside first, lit tops last) and placed in 3D: screen
 * position and size come from a perspective divide, so near clouds are big,
 * fast and fade out as they pass the camera, and far ones fade in.
 * Evening: the same fly-through with dim, moonlit clouds over a dark sky with
 * twinkling stars.
 *
 * Pauses when the tab is hidden; with prefers-reduced-motion it draws a single
 * still frame.
 */

const rand = (a, b) => a + Math.random() * (b - a);

const PALETTES = {
  morning: {
    sky: [[0, '#2f7be0'], [0.45, '#6eaef0'], [0.78, '#b9dcfb'], [1, '#eaf5ff']],
    glow: { x: 0.78, y: 0.12, r: 0.55, color: 'rgba(255, 240, 205, 0.55)' },
    shade: [176, 196, 224],
    mid: [226, 236, 249],
    light: [255, 255, 255],
    cloudAlpha: 0.95,
    stars: 0,
  },
  evening: {
    sky: [[0, '#030409'], [0.5, '#070a14'], [0.85, '#0d1222'], [1, '#121831']],
    glow: { x: 0.22, y: 0.1, r: 0.42, color: 'rgba(150, 170, 255, 0.10)' },
    shade: [10, 12, 22],
    mid: [30, 36, 58],
    light: [92, 104, 146],
    cloudAlpha: 0.5,
    stars: 220,
  },
};

/** One cloud sprite: a flat-bottomed heap of shaded puffs. */
function makeCloudSprite(p, seed) {
  const w = 640;
  const h = 300;
  const c = document.createElement('canvas');
  c.width = w;
  c.height = h;
  const g = c.getContext('2d');
  const puffs = [];
  const n = 26 + Math.floor(seed * 18);
  const base = h * 0.72;
  for (let i = 0; i < n; i++) {
    const t = Math.random();
    const x = w * (0.14 + 0.72 * t);
    // Taller in the middle, flatter at the ends: a cumulus silhouette.
    const height = Math.sin(Math.PI * t) * (0.55 + seed * 0.3);
    const r = rand(38, 78) * (0.55 + height);
    const y = base - r * 0.55 - rand(0, h * 0.32 * height);
    puffs.push({ x, y: Math.min(y, base - r * 0.35), r });
  }
  puffs.sort((a, b) => b.y - a.y); // bottom puffs first

  const puff = (x, y, r, color, alpha, hx = -0.3, hy = -0.4) => {
    const grad = g.createRadialGradient(x + r * hx, y + r * hy, r * 0.1, x, y, r);
    grad.addColorStop(0, `rgba(${color[0]}, ${color[1]}, ${color[2]}, ${alpha})`);
    grad.addColorStop(0.65, `rgba(${color[0]}, ${color[1]}, ${color[2]}, ${alpha * 0.75})`);
    grad.addColorStop(1, `rgba(${color[0]}, ${color[1]}, ${color[2]}, 0)`);
    g.fillStyle = grad;
    g.beginPath();
    g.arc(x, y, r, 0, Math.PI * 2);
    g.fill();
  };
  // Shadowed underside, then body, then sunlit tops.
  for (const q of puffs) puff(q.x, q.y + q.r * 0.22, q.r * 1.05, p.shade, 0.55, 0, 0.2);
  for (const q of puffs) puff(q.x, q.y, q.r, p.mid, 0.7);
  for (const q of puffs) puff(q.x - q.r * 0.12, q.y - q.r * 0.2, q.r * 0.72, p.light, 0.75);
  // Soft flat base.
  g.globalCompositeOperation = 'destination-out';
  const fade = g.createLinearGradient(0, base - 6, 0, h);
  fade.addColorStop(0, 'rgba(0,0,0,0)');
  fade.addColorStop(0.35, 'rgba(0,0,0,0.85)');
  fade.addColorStop(1, 'rgba(0,0,0,1)');
  g.fillStyle = fade;
  g.fillRect(0, base - 6, w, h);
  g.globalCompositeOperation = 'source-over';
  return c;
}

/**
 * @param {HTMLCanvasElement} canvas
 * @param {{mode?: 'morning'|'evening', reducedMotion?: boolean, clouds?: number, speed?: number, alpha?: number}} [opts]
 *   `clouds`, `speed` and `alpha` calm the sky down (the dashboard uses fewer, slower, fainter clouds).
 */
export function createSky(canvas, opts = {}) {
  const ctx = canvas.getContext('2d');
  let mode = opts.mode ?? 'morning';
  let sprites = [];
  let clouds = [];
  let stars = [];
  let width = 0;
  let height = 0;
  let dpr = 1;
  let raf = 0;
  let last = 0;
  let running = false;
  const cam = { x: 0, y: 0, tx: 0, ty: 0 };
  const FAR = 3200;
  const NEAR = 120;
  const FOCAL = 520;

  function spawn(z) {
    const wide = Math.max(width, 900);
    // Most clouds sit below the horizon line and drift up past the camera; a few overhead.
    const low = Math.random() < 0.72;
    return {
      sprite: sprites[Math.floor(Math.random() * sprites.length)],
      x: rand(-wide * 2.2, wide * 2.2),
      y: low ? rand(140, 520) : rand(-620, -260),
      z,
      size: rand(900, 1700),
      speed: rand(160, 260) * (opts.speed ?? 1),
      drift: rand(-14, 14),
      flip: Math.random() < 0.5,
    };
  }

  function build() {
    const p = PALETTES[mode];
    sprites = Array.from({ length: 7 }, (_, i) => makeCloudSprite(p, i / 6));
    clouds = Array.from({ length: opts.clouds ?? 34 }, () => spawn(rand(NEAR + 100, FAR)));
    stars = Array.from({ length: p.stars }, () => ({ x: Math.random(), y: Math.random() * 0.8, r: rand(0.4, 1.4), phase: rand(0, Math.PI * 2), speed: rand(0.6, 2.2) }));
  }

  function resize() {
    const rect = canvas.getBoundingClientRect();
    dpr = Math.min(window.devicePixelRatio || 1, 2);
    width = Math.max(1, rect.width);
    height = Math.max(1, rect.height);
    canvas.width = Math.round(width * dpr);
    canvas.height = Math.round(height * dpr);
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  }

  function drawBackground(t) {
    const p = PALETTES[mode];
    const g = ctx.createLinearGradient(0, 0, 0, height);
    for (const [o, c] of p.sky) g.addColorStop(o, c);
    ctx.fillStyle = g;
    ctx.fillRect(0, 0, width, height);
    const gl = p.glow;
    const rg = ctx.createRadialGradient(width * gl.x, height * gl.y, 0, width * gl.x, height * gl.y, Math.max(width, height) * gl.r);
    rg.addColorStop(0, gl.color);
    rg.addColorStop(1, 'rgba(0,0,0,0)');
    ctx.fillStyle = rg;
    ctx.fillRect(0, 0, width, height);
    for (const s of stars) {
      const a = 0.35 + 0.65 * (0.5 + 0.5 * Math.sin(s.phase + t * s.speed));
      ctx.fillStyle = `rgba(220, 228, 255, ${a})`;
      ctx.beginPath();
      ctx.arc(s.x * width - cam.x * 0.02, s.y * height - cam.y * 0.02, s.r, 0, Math.PI * 2);
      ctx.fill();
    }
  }

  function drawClouds() {
    const p = PALETTES[mode];
    const cx = width / 2;
    const cy = height * 0.42;
    const scaleW = width / 1400;
    clouds.sort((a, b) => b.z - a.z);
    for (const c of clouds) {
      const s = (FOCAL / c.z) * Math.max(scaleW, 0.6);
      const w = c.size * s;
      const h = w * (c.sprite.height / c.sprite.width);
      const x = cx + (c.x - cam.x) * s - w / 2;
      const y = cy + (c.y - cam.y) * s - h / 2;
      if (x > width || x + w < 0 || y > height || y + h < 0) continue;
      const fadeIn = Math.min(1, (FAR - c.z) / 700);
      const fadeOut = Math.min(1, (c.z - NEAR) / 380);
      ctx.globalAlpha = Math.max(0, Math.min(fadeIn, fadeOut)) * p.cloudAlpha * (opts.alpha ?? 1);
      if (c.flip) {
        ctx.save();
        ctx.translate(x + w, y);
        ctx.scale(-1, 1);
        ctx.drawImage(c.sprite, 0, 0, w, h);
        ctx.restore();
      } else {
        ctx.drawImage(c.sprite, x, y, w, h);
      }
    }
    ctx.globalAlpha = 1;
  }

  function step(dt) {
    cam.x += (cam.tx - cam.x) * Math.min(1, dt * 2);
    cam.y += (cam.ty - cam.y) * Math.min(1, dt * 2);
    for (let i = 0; i < clouds.length; i++) {
      const c = clouds[i];
      c.z -= c.speed * dt;
      c.x += c.drift * dt;
      if (c.z < NEAR) clouds[i] = spawn(FAR);
    }
  }

  function frame(now) {
    if (!running) return;
    const t = now / 1000;
    const dt = Math.min(0.05, last ? t - last : 0);
    last = t;
    step(dt);
    drawBackground(t);
    drawClouds();
    raf = requestAnimationFrame(frame);
  }

  function start() {
    if (running || opts.reducedMotion) return;
    running = true;
    last = 0;
    raf = requestAnimationFrame(frame);
  }
  function stop() {
    running = false;
    cancelAnimationFrame(raf);
  }
  function still() {
    drawBackground(0);
    drawClouds();
  }

  const onResize = () => {
    resize();
    if (!running) still();
  };
  const onPointer = (e) => {
    cam.tx = (e.clientX / window.innerWidth - 0.5) * 260;
    cam.ty = (e.clientY / window.innerHeight - 0.5) * 120;
  };
  const onVisibility = () => (document.hidden ? stop() : start());

  resize();
  build();
  if (opts.reducedMotion) still();
  else start();
  window.addEventListener('resize', onResize);
  window.addEventListener('pointermove', onPointer, { passive: true });
  document.addEventListener('visibilitychange', onVisibility);

  return {
    setMode(next) {
      if (next === mode) return;
      mode = next;
      build();
      if (!running) still();
    },
    destroy() {
      stop();
      window.removeEventListener('resize', onResize);
      window.removeEventListener('pointermove', onPointer);
      document.removeEventListener('visibilitychange', onVisibility);
    },
  };
}
