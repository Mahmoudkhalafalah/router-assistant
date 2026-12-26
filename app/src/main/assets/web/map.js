// The heat map: a floor plan, the measured spots, and the colours between them.
'use strict';
const Heat = (() => {
  const W = 1000;                       // every plan is 1000 units wide, whatever the picture
  const REACH = 3;                      // metres around a spot that still count as measured
  const MIN_SPOTS = 3;
  const kinds = {
    signal: { name: 'Signal', unit: 'dBm', lo: -85, mid: -72, hi: -50, low: 'Weak', high: 'Strong', better: 1 },
    link: { name: 'Link speed', unit: 'Mbit/s', lo: 10, mid: 120, hi: 500, low: 'Slow', high: 'Fast', better: 1 },
    ping: { name: 'Response', unit: 'ms', lo: 60, mid: 20, hi: 3, low: 'Slow', high: 'Quick', better: -1 },
  };
  const hex = h => [1, 3, 5].map(i => parseInt(h.slice(i, i + 2), 16));
  const WEAK = hex('#cf4030'), EVEN = hex('#f0e3bd'), STRONG = hex('#1f6fb5');
  const mix = (a, b, t) => a.map((x, i) => Math.round(x + (b[i] - x) * t));
  /** 0 is weak, .5 is the edge of usable, 1 is strong. The two ends stay apart for colour-blind eyes too. */
  function quality(kind, v) { const k = kinds[kind]; const f = (a, b) => Math.min(1, Math.max(0, (v - a) / (b - a))); return (k.better > 0 ? v < k.mid : v > k.mid) ? f(k.lo, k.mid) / 2 : .5 + f(k.mid, k.hi) / 2; }
  const colour = q => q < .5 ? mix(WEAK, EVEN, q * 2) : mix(EVEN, STRONG, q * 2 - 1);

  /** The value of a spot for this kind and band, or null when it was not measured there. */
  function value(s, kind, band) {
    if (kind === 'signal') return band === 'all' ? s.rssi : s.band === band ? s.rssi : s.bands && s.bands[band] != null ? s.bands[band] : null;
    if (band !== 'all' && s.band !== band) return null;
    return kind === 'link' ? s.link : s.ping;
  }
  const metre = plan => plan.scale || W / 12;     // without a scale, a home about 12 metres wide is assumed

  function guess(points, x, y, reach) {
    let sum = 0, w = 0, near = Infinity;
    for (const p of points) { const d2 = (p.x - x) ** 2 + (p.y - y) ** 2; if (d2 < near) near = d2; const k = 1 / Math.max(d2, 9) ** 1.4; sum += p.v * k; w += k; }
    const d = Math.sqrt(near); return d > reach ? null : { v: sum / w, a: d < reach * .7 ? 1 : 1 - (d - reach * .7) / (reach * .3) };
  }
  const points = (round, kind, band) => (round ? round.spots : []).map(s => ({ x: s.x, y: s.y, v: value(s, kind, band), s })).filter(p => p.v != null);

  /** Shares of the measured area. A median would hide the one bad room, so it is counted by area. */
  function stats(plan, round, band = 'all') {
    const p = points(round, 'signal', band); if (p.length < MIN_SPOTS) return { spots: p.length };
    const reach = REACH * metre(plan); let n = 0, weak = 0, good = 0;
    for (let y = 0; y < plan.h; y += 20) for (let x = 0; x < W; x += 20) { const g = guess(p, x, y, reach); if (!g) continue; n++; if (g.v < -75) weak++; if (g.v >= -65) good++; }
    const worst = p.reduce((a, b) => b.v < a.v ? b : a);
    return { spots: p.length, weak: n ? weak / n : 0, good: n ? good / n : 0, worst: worst.v, worstAt: roomAt(plan, worst.x, worst.y) };
  }
  const roomAt = (plan, x, y) => { const r = (plan.rooms || []).find(r => x >= r.x && x <= r.x + r.w && y >= r.y && y <= r.y + r.h); return r ? r.name : null; };

  /** Pairs spots of two rounds that lie within a metre, and says only what is clear. */
  function compare(plan, a, b, band = 'all') {
    const pa = points(a, 'signal', band), pb = points(b, 'signal', band); const out = [];
    for (const q of pb) { let best = null, d = metre(plan) ** 2; for (const p of pa) { const k = (p.x - q.x) ** 2 + (p.y - q.y) ** 2; if (k <= d) { d = k; best = p; } } if (best) out.push({ x: q.x, y: q.y, before: best.v, after: q.v, diff: q.v - best.v, room: roomAt(plan, q.x, q.y) }); }
    const up = out.filter(o => o.diff >= 5).length, down = out.filter(o => o.diff <= -5).length;
    return { pairs: out, up, down, same: out.length - up - down, other: pb.length - out.length };
  }

  const images = new Map();
  function image(plan, ready) { if (!plan.image) return null; let i = images.get(plan.id); if (!i) { i = new Image(); i.onload = () => ready(); i.src = plan.image; images.set(plan.id, i); } return i.complete && i.naturalWidth ? i : null; }

  function draw(canvas, plan, o) {
    const css = canvas.clientWidth || 340, dpr = Math.min(3, window.devicePixelRatio || 1), s = css / W;
    canvas.width = Math.round(css * dpr); canvas.height = Math.round(css * plan.h / W * dpr); canvas.style.height = css * plan.h / W + 'px';
    const c = canvas.getContext('2d'); c.scale(dpr * s, dpr * s); const u = 1 / s; const dark = matchMedia('(prefers-color-scheme: dark)').matches;
    paint(c, plan, o, u, dark && !o.paper, () => draw(canvas, plan, o));
  }
  function paint(c, plan, o, u, dark, again) {
    const paper = dark ? '#161d2d' : '#ffffff', ink = dark ? '#dfe5f3' : '#1a2338', grid = dark ? 'rgba(255,255,255,.05)' : 'rgba(29,63,140,.07)';
    c.fillStyle = paper; c.fillRect(0, 0, W, plan.h);
    const img = image(plan, again);
    if (img) { c.globalAlpha = dark ? .75 : 1; c.drawImage(img, 0, 0, W, plan.h); c.globalAlpha = 1; }
    else { c.strokeStyle = grid; c.lineWidth = u; const g = metre(plan); for (let x = 0; x <= W; x += g) { c.beginPath(); c.moveTo(x, 0); c.lineTo(x, plan.h); c.stroke(); } for (let y = 0; y <= plan.h; y += g) { c.beginPath(); c.moveTo(0, y); c.lineTo(W, y); c.stroke(); } }
    const diff = o.compare ? compare(plan, o.compare, o.round, o.band) : null;
    const p = diff ? diff.pairs.map(d => ({ x: d.x, y: d.y, v: d.diff })) : points(o.round, o.kind, o.band);
    if (p.length >= (diff ? 2 : MIN_SPOTS)) {
      const N = 110, M = Math.round(N * plan.h / W), t = document.createElement('canvas'); t.width = N; t.height = M; const tc = t.getContext('2d'), d = tc.createImageData(N, M), reach = REACH * metre(plan);
      for (let j = 0; j < M; j++) for (let i = 0; i < N; i++) { const g = guess(p, (i + .5) / N * W, (j + .5) / M * plan.h, reach); if (!g) continue; const [r, gg, b] = colour(diff ? .5 + Math.max(-.5, Math.min(.5, g.v / 24)) : quality(o.kind, g.v)); d.data.set([r, gg, b, Math.round((img ? 165 : 215) * g.a)], (j * N + i) * 4); }
      tc.putImageData(d, 0, 0); c.imageSmoothingEnabled = true; c.imageSmoothingQuality = 'high'; c.drawImage(t, 0, 0, W, plan.h);
    }
    c.lineWidth = 2.5 * u; c.strokeStyle = ink; c.font = `600 ${12.5 * u}px Figtree, "Noto Sans Arabic", sans-serif`; c.textBaseline = 'top'; c.textAlign = 'left';
    for (const r of plan.rooms || []) { c.strokeRect(r.x, r.y, r.w, r.h); if (r.name) { // The name goes into the corner that no measured spot covers.
      const wide = Math.min(c.measureText(r.name).width, r.w - 12 * u), tall = 14 * u, L = r.x + 7 * u, R = r.x + r.w - 7 * u - wide, T = r.y + 7 * u, B = r.y + r.h - 7 * u - tall, marks = p.map(q => [q.x, q.y, 24 * u, 14 * u]); const rt = (o.round && o.round.router) || plan.router; if (rt) marks.push([rt.x, rt.y, 16 * u, 16 * u]);
      const free = ([x, y]) => !marks.some(([a, b, w, h]) => a + w > x && a - w < x + wide && b + h > y && b - h < y + tall); const [x, y] = [[L, T], [L, B], [R, T], [R, B], [L, (T + B) / 2]].find(free) || [L, T];
      c.fillStyle = p.length ? '#101728' : ink; c.fillText(r.name, x, y, Math.max(20, r.w - 12 * u)); } }
    const router = (o.round && o.round.router) || plan.router;
    if (router) { const R = 14 * u; c.fillStyle = '#142d66'; c.beginPath(); c.arc(router.x, router.y, R, 0, 7); c.fill(); c.strokeStyle = '#fff'; c.lineWidth = 2 * u; c.stroke(); c.beginPath(); c.arc(router.x, router.y + 3 * u, 1.6 * u, 0, 7); c.fillStyle = '#fff'; c.fill(); for (const k of [5, 9]) { c.beginPath(); c.arc(router.x, router.y + 3 * u, k * u, -Math.PI * .78, -Math.PI * .22); c.stroke(); } }
    c.textAlign = 'center'; c.textBaseline = 'middle'; c.font = `700 ${12 * u}px Figtree, sans-serif`;
    for (const q of p) {
      const t = diff ? (q.v > 0 ? '+' : '') + Math.round(q.v) : String(Math.round(q.v)); const w = c.measureText(t).width + 12 * u, h = 20 * u;
      c.fillStyle = o.pick && q.s === o.pick ? '#142d66' : '#fff'; c.strokeStyle = 'rgba(16,23,40,.55)'; c.lineWidth = u; c.beginPath(); c.roundRect ? c.roundRect(q.x - w / 2, q.y - h / 2, w, h, 6 * u) : c.rect(q.x - w / 2, q.y - h / 2, w, h); c.fill(); c.stroke();
      c.fillStyle = o.pick && q.s === o.pick ? '#fff' : '#101728'; c.fillText(t, q.x, q.y + .5 * u);
    }
    if (o.at) { c.strokeStyle = '#fff'; c.lineWidth = 6 * u; const x = o.at; for (const [k, l] of [['#fff', 7], ['#142d66', 3]]) { c.strokeStyle = k; c.lineWidth = l * u; c.beginPath(); c.arc(x.x, x.y, 15 * u, 0, 7); c.stroke(); } if (o.progress != null) { c.strokeStyle = '#ffb020'; c.lineWidth = 4 * u; c.beginPath(); c.arc(x.x, x.y, 15 * u, -Math.PI / 2, -Math.PI / 2 + o.progress * 2 * Math.PI); c.stroke(); } }
    if (o.line) { c.strokeStyle = '#ffb020'; c.lineWidth = 4 * u; c.beginPath(); c.moveTo(o.line[0].x, o.line[0].y); if (o.line[1]) c.lineTo(o.line[1].x, o.line[1].y); c.stroke(); for (const q of o.line) { c.fillStyle = '#ffb020'; c.beginPath(); c.arc(q.x, q.y, 7 * u, 0, 7); c.fill(); } }
    if (o.rect) { c.setLineDash([8 * u, 5 * u]); c.strokeStyle = '#2f66d0'; c.lineWidth = 3 * u; c.strokeRect(o.rect.x, o.rect.y, o.rect.w, o.rect.h); c.setLineDash([]); }
  }

  /** A picture to share: the map, its name, date and scale of colours. */
  function picture(plan, o) {
    const k = 1.4, top = 110, foot = 90, c = document.createElement('canvas'); c.width = W * k; c.height = (plan.h + top + foot) * k; const x = c.getContext('2d'); x.scale(k, k); x.fillStyle = '#fff'; x.fillRect(0, 0, W, plan.h + top + foot);
    x.fillStyle = '#131a2b'; x.font = '700 38px Figtree, "Noto Sans Arabic", sans-serif'; x.textBaseline = 'top'; x.fillText(plan.name, 24, 22, W - 48); x.font = '500 24px Figtree, sans-serif'; x.fillStyle = '#566179'; x.fillText(`${kinds[o.kind].name}${o.band === 'all' ? '' : ', ' + o.band + ' GHz'}, ${o.round.name}, ${new Date(o.round.at).toLocaleDateString('en', { dateStyle: 'medium' })}`, 24, 68, W - 48);
    x.save(); x.translate(0, top); x.beginPath(); x.rect(0, 0, W, plan.h); x.clip(); paint(x, plan, o, 2, false, () => { }); x.restore();
    const g = x.createLinearGradient(180, 0, W - 180, 0); g.addColorStop(0, '#cf4030'); g.addColorStop(.5, '#f0e3bd'); g.addColorStop(1, '#1f6fb5'); x.fillStyle = g; x.fillRect(180, plan.h + top + 34, W - 360, 18); x.fillStyle = '#131a2b'; x.font = '600 22px Figtree, sans-serif'; x.fillText(kinds[o.kind].low, 24, plan.h + top + 30); x.textAlign = 'right'; x.fillText(kinds[o.kind].high, W - 24, plan.h + top + 30);
    return c.toDataURL('image/png');
  }

  /** Invented rounds for the demo: distance and walls make the signal, and nothing here is a real home. */
  function demoPlan() {
    const rooms = [['Living room', 40, 40, 420, 300], ['Kitchen', 460, 40, 230, 200], ['Office', 690, 40, 270, 300], ['Hall', 460, 240, 230, 300], ['Bedroom', 40, 340, 420, 320], ['Kids', 690, 340, 270, 320], ['Bath', 460, 540, 230, 120]].map(([name, x, y, w, h]) => ({ name, x, y, w, h }));
    const at = [[150, 120], [350, 250], [560, 120], [800, 110], [890, 270], [575, 380], [140, 440], [370, 590], [780, 430], [880, 600], [575, 600], [110, 610]];
    const walls = (a, b) => { let n = 0, last = null; for (let i = 0; i <= 40; i++) { const x = a.x + (b.x - a.x) * i / 40, y = a.y + (b.y - a.y) * i / 40; const r = rooms.findIndex(r => x >= r.x && x < r.x + r.w && y >= r.y && y < r.y + r.h); if (r >= 0 && last != null && r !== last) n++; if (r >= 0) last = r; } return n; };
    const round = (id, name, router, days) => ({ id, name, router, at: Date.now() - days * 864e5, spots: at.map(([x, y], i) => { const d = Math.hypot(x - router.x, y - router.y) / 80, r = Math.round(-36 - 17 * Math.log10(Math.max(1, d)) * 1.25 - walls(router, { x, y }) * 8 + (i * 7 % 5) - 2), five = Math.round(r - 7 - walls(router, { x, y }) * 2); return { id: 's' + i, x, y, rssi: r, band: '2.4', bands: { '2.4': r, '5': five }, link: Math.max(12, Math.round(150 + (r + 45) * 3.2)), ping: Math.max(2, Math.round(3 + Math.max(0, -60 - r) * 1.3)), at: Date.now() - days * 864e5 }; }) });
    return { id: 'demo', name: 'Demo flat', h: 700, scale: 80, rooms, rounds: [round('a', 'Before', { x: 85, y: 85 }, 6), round('b', 'Router in the hall', { x: 560, y: 330 }, 5)] };
  }
  return { W, REACH, MIN_SPOTS, kinds, draw, stats, compare, picture, demoPlan, points, value, metre, roomAt, quality, guess, forget: id => images.delete(id) };
})();
if (typeof module !== 'undefined') module.exports = Heat;
