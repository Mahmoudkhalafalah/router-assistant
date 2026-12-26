// Runs the real screens in a page simulator against the dev server, and saves what they show for drawing.
const { JSDOM, VirtualConsole } = require('jsdom'), { createCanvas, GlobalFonts, Image } = require('@napi-rs/canvas'), fs = require('fs');
GlobalFonts.registerFromPath('' + __dirname + '/../../app/src/main/assets/web/figtree.woff2', 'Figtree');
exports.open = async (base, { width = 390, native = null } = {}) => {
  const errors = []; const vc = new VirtualConsole(); vc.on('jsdomError', e => errors.push('page: ' + (e.detail?.stack || e.message))); vc.on('error', (...a) => errors.push('console: ' + a.join(' ')));
  const calls = [];
  const dom = await JSDOM.fromURL(base + '/', { runScripts: 'dangerously', resources: 'usable', pretendToBeVisual: true, virtualConsole: vc, beforeParse(w) {
    w.fetch = async (u, o) => { calls.push(u); const r = await fetch(new URL(u, base), o); return r; }; w.matchMedia = () => ({ matches: false, addEventListener() { } });
    w.TextEncoder = TextEncoder; if (native) w.Phone = native(w);
    Object.defineProperty(w.HTMLElement.prototype, 'clientWidth', { get() { return width - 64; } }); w.HTMLElement.prototype.scrollIntoView = () => { }; w.HTMLElement.prototype.setPointerCapture = () => { };
    w.HTMLElement.prototype.getBoundingClientRect = function () { return { left: 0, top: 0, width: width - 64, height: (width - 64) * (this.height || 1) / (this.width || 1), right: 0, bottom: 0 }; };
    w.HTMLCanvasElement.prototype.getContext = function () { { this.__c = createCanvas(this.width || 1, this.height || 1); const g = this.__c.getContext('2d'), d = g.drawImage.bind(g); g.drawImage = (i, ...a) => d(i.__c || i, ...a); } return this.__c.getContext('2d'); };
    w.HTMLCanvasElement.prototype.toDataURL = function (t) { return this.__c.toDataURL(t || 'image/png'); };
    w.addEventListener('unhandledrejection', e => errors.push('promise: ' + (e.reason?.stack || e.reason)));
  } });
  process.on('unhandledRejection', e => errors.push('promise: ' + (e?.stack || e)));
  const w = dom.window, d = w.document, sleep = ms => new Promise(r => setTimeout(r, ms));
  await new Promise(r => w.addEventListener('load', r)); 
  const until = async (f, what, ms = 15000) => { const t = Date.now(); while (Date.now() - t < ms) { try { if (f()) return; } catch (e) { } await sleep(40); } throw new Error('never came: ' + what + '\n' + d.querySelector('#sheet').textContent.slice(0, 300) + '\n' + d.querySelector('#view').textContent.slice(0, 300)); };
  const q = s => d.querySelector(s), visible = () => q('#sheet').hidden ? q('#view') : q('#sheet');
  const idle = () => until(() => !q('.spin') , 'spinner gone', 25000);
  const click = async (s, n = 0) => { let e = typeof s === 'string' ? [...d.querySelectorAll(s)][n] : s; if (!e) throw new Error('no element ' + s); e.click(); await sleep(60); await idle(); };
  const text = async t => { const e = [...visible().querySelectorAll('button')].find(b => b.textContent.trim().startsWith(t)); if (!e) throw new Error(`no button "${t}" in ${visible().textContent.slice(0, 300)}`); return click(e); };
  const tap = async (s, x, y) => { const e = q(s); const m = new w.MouseEvent('pointerdown', { bubbles: true, clientX: x, clientY: y }); m.pointerId = 1; e.dispatchEvent(m); await sleep(20); };
  const ptr = (s, type, x, y) => { const m = new w.MouseEvent(type, { bubbles: true, clientX: x, clientY: y }); m.pointerId = 1; q(s).dispatchEvent(m); };
  const type = (s, v) => { const e = q(s); e.value = v; e.dispatchEvent(new w.Event('input', { bubbles: true })); e.dispatchEvent(new w.Event('change', { bubbles: true })); };
  const snap = name => { const c = d.documentElement.cloneNode(true), from = [...d.querySelectorAll('canvas')], to = [...c.querySelectorAll('canvas')]; to.forEach((e, i) => { const im = d.createElement('img'); im.src = from[i].__c ? from[i].__c.toDataURL('image/png') : ''; im.style.width = '100%'; im.style.display = 'block'; e.replaceWith(im); });
    [...d.querySelectorAll('input,select')].forEach((e, i) => { const t = c.querySelectorAll('input,select')[i]; if (e.type === 'checkbox') e.checked ? t.setAttribute('checked', '') : t.removeAttribute('checked'); else if (e.tagName === 'SELECT') [...t.options].forEach((o, k) => k === e.selectedIndex ? o.setAttribute('selected', '') : o.removeAttribute('selected')); else t.setAttribute('value', e.value); });
    c.querySelectorAll('script,meta[http-equiv]').forEach(e => e.remove()); fs.mkdirSync('out', { recursive: true }); fs.writeFileSync(`out/${name}.html`, '<!doctype html>' + c.outerHTML); };
  return { w, d, q, sleep, until, idle, click, text, tap, ptr, type, snap, errors, calls, visible, close: () => w.close() };
};
