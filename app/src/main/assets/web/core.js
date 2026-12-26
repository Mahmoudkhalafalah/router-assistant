// The bridge to the phone, small helpers and icons.
'use strict';
const native = window.Phone || null;
let demo = false;
const waiting = new Map(); let nextCall = 1;
window.__done = (id, json) => { const f = waiting.get(id); waiting.delete(id); if (f) f(json); };
class AppError extends Error { constructor(m, code) { super(m); this.code = code; } }

async function api(method, args) {
  let json;
  if (native) json = await new Promise(r => { const id = nextCall++; waiting.set(id, r); native.call(id, demo, method, JSON.stringify(args || {})); });
  else { const r = await fetch('/api/' + method + (demo ? '?demo=1' : ''), { method: 'POST', body: JSON.stringify(args || {}) }); json = await r.text(); }
  const r = typeof json === 'string' ? JSON.parse(json) : json;
  if (r.error) throw new AppError(r.error, r.code);
  return r.ok;
}
/** Things only Android can do. In a browser on a desktop they answer with something harmless. */
async function phone(what, args) {
  if (demo && what === 'page') throw new AppError('The demo router has no page of its own');
  if (demo && what === 'watch') return { ok: true };
  if (native) return api('phone.' + what, args);
  if (what === 'perms') return { location: true, notify: true, locationOn: true, battery: true };
  if (what === 'save') { window.__saved = args; return { ok: true }; }
  return { ok: true };
}

const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const $ = (s, e) => (e || document).querySelector(s);
const $$ = (s, e) => [...(e || document).querySelectorAll(s)];
const median = a => { const b = a.filter(x => x != null).sort((x, y) => x - y); return b.length ? b[b.length >> 1] : null; };
const uid = () => Date.now().toString(36) + Math.random().toString(36).slice(2, 6);

const fmt = {
  bytes(n) { if (n == null) return ''; if (n < 1e6) return Math.round(n / 1e3) + ' KB'; if (n < 1e9) return (n < 1e7 ? (n / 1e6).toFixed(1) : Math.round(n / 1e6)) + ' MB'; return (n < 1e11 ? (n / 1e9).toFixed(1) : Math.round(n / 1e9)) + ' GB'; },
  rate(k) { if (k == null) return ''; return k < 1000 ? k + ' kbit/s' : (k / 1000).toFixed(k < 10000 ? 1 : 0) + ' Mbit/s'; },
  time(t) { return new Date(t).toLocaleTimeString('en', { hour: 'numeric', minute: '2-digit' }); },
  date(t) { return new Date(t).toLocaleDateString('en', { month: 'short', day: 'numeric' }); },
  when(t) { if (!t) return 'never'; const d = new Date(t), n = new Date(); const days = Math.round((new Date(n.getFullYear(), n.getMonth(), n.getDate()) - new Date(d.getFullYear(), d.getMonth(), d.getDate())) / 864e5); if (Date.now() - t < 90e3) return 'just now'; if (days === 0) return fmt.time(t); if (days === 1) return 'yesterday, ' + fmt.time(t); if (days < 7) return d.toLocaleDateString('en', { weekday: 'long' }) + ', ' + fmt.time(t); return fmt.date(t); },
  span(s) { if (s == null) return ''; const m = Math.round(s / 60); if (m < 60) return Math.max(1, m) + ' min'; const h = Math.floor(m / 60); if (h < 48) return h + ' h' + (m % 60 ? ' ' + (m % 60) + ' min' : ''); return Math.floor(h / 24) + ' days'; },
  mins(m) { return m < 60 ? m + ' min' : Math.floor(m / 60) + ' h' + (m % 60 ? ' ' + (m % 60) + ' min' : ''); },
  day(s) { const [y, m, d] = s.split('-').map(Number); return new Date(y, m - 1, d); },
};
const signalWord = r => r == null ? 'Not known' : r >= -55 ? 'Very strong' : r >= -65 ? 'Strong' : r >= -75 ? 'Usable' : 'Weak';
const lock = { open: 'No password', wep: 'WEP (old)', wpa: 'WPA (old)', 'wpa+wpa2': 'WPA/WPA2', wpa2: 'WPA2', 'wpa2+wpa3': 'WPA2/WPA3', wpa3: 'WPA3' };

const I = (() => {
  const p = {
    home: 'M4 11l8-7 8 7v8a1 1 0 0 1-1 1h-5v-6h-4v6H5a1 1 0 0 1-1-1z', map: 'M4 6l5-2 6 2 5-2v14l-5 2-6-2-5 2zM9 4v14M15 6v14', devices: 'M4 5h12v9H4zM2 18h12M17 9h4v11h-4z', net: 'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM3 12h18M12 3c3 3 3 15 0 18M12 3c-3 3-3 15 0 18', router: 'M4 14h16v5H4zM8 16.5h.01M12 16.5h.01M8 14V9M16 14V9M9 6a4.5 4.5 0 0 1 6 0M6.5 3.5a8 8 0 0 1 11 0',
    phone: 'M8 3h8v18H8zM11 18h2', tablet: 'M5 3h14v18H5zM11 18h2', computer: 'M5 5h14v10H5zM2 19h20', tv: 'M3 5h18v12H3zM8 21h8', printer: 'M7 9V4h10v5M7 17H4V9h16v8h-3M7 14h10v6H7z', camera: 'M4 7h11v10H4zM15 11l5-3v8l-5-3', game: 'M7 8h10a4 4 0 0 1 4 5l-1 4a2 2 0 0 1-3.500.500L14.500 15h-5l-2 2.500A2 2 0 0 1 4 17l-1-4a4 4 0 0 1 4-5zM8 10.500v3M6.500 12h3M16 11h.01M17.500 13h.01', watch: 'M8 7h8v10H8zM9 7l1-4h4l1 4M9 17l1 4h4l1-4', speaker: 'M7 3h10v18H7zM12 7h.01M12 12a2.500 2.500 0 1 0 0 5 2.500 2.500 0 0 0 0-5z', smart: 'M9 18h6M10 21h4M12 3a6 6 0 0 0-3.500 10.900L9 16h6l.5-2.100A6 6 0 0 0 12 3z', network: 'M4 14h16v5H4zM8 16.500h.01M8 14V9M16 14V9', other: 'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM9.500 9.500a2.500 2.500 0 1 1 3.500 2.300c-.7.300-1 .8-1 1.700M12 17h.01',
    x: 'M6 6l12 12M18 6L6 18', next: 'M9 5l7 7-7 7', back: 'M15 5l-7 7 7 7', plus: 'M12 5v14M5 12h14', check: 'M5 12l5 5 9-10', alert: 'M12 4l9 16H3zM12 10v4M12 17h.01', spark: 'M12 3v4M12 17v4M3 12h4M17 12h4M6 6l2.500 2.500M15.500 15.500L18 18M18 6l-2.500 2.500M8.500 15.500L6 18', block: 'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM6 6l12 12', clock: 'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM12 7v5l3 2', gauge: 'M4 17a8.500 8.500 0 1 1 16 0M12 15l4-5', data: 'M7 20V8M4 11l3-3 3 3M17 4v12M14 13l3 3 3-3', drop: 'M4 12h4l2-6 4 12 2-6h4', gear: 'M4 7h9M19 7h1M4 17h1M11 17h9M13 7a3 3 0 1 0 6 0 3 3 0 0 0-6 0zM5 17a3 3 0 1 0 6 0 3 3 0 0 0-6 0z', page: 'M6 3h8l4 4v14H6zM14 3v4h4M9 12h6M9 16h6', qr: 'M4 4h6v6H4zM14 4h6v6h-6zM4 14h6v6H4zM14 14h2v2h-2zM18 18h2v2h-2zM18 14h2M14 18v2', bell: 'M6 16V11a6 6 0 0 1 12 0v5l1.500 2h-15zM10 21h4', power: 'M12 3v9M7 6.500a8 8 0 1 0 10 0', undo: 'M4 9h10a5 5 0 0 1 0 10H8M4 9l4-4M4 9l4 4', share: 'M12 15V4M8 7l4-4 4 4M5 13v7h14v-7', pin: 'M12 21s7-6 7-11a7 7 0 1 0-14 0c0 5 7 11 7 11zM12 8a2.500 2.500 0 1 0 0 5 2.500 2.500 0 0 0 0-5z', photo: 'M4 6h16v13H4zM4 16l5-5 4 4 2-2 5 5M15 10h.01', pen: 'M4 20l1-4L16 5l3 3L8 19zM14 7l3 3', trash: 'M5 7h14M9 7V4h6v3M7 7l1 13h8l1-13', lock: 'M6 11h12v9H6zM8 11V8a4 4 0 0 1 8 0v3', search: 'M11 4a7 7 0 1 0 0 14 7 7 0 0 0 0-14zM16 16l4 4', wake: 'M12 4v2M5 7l1.500 1.500M19 7l-1.500 1.500M4 15h2M18 15h2M8 15a4 4 0 0 1 8 0M3 19h18', save: 'M12 4v11M8 11l4 4 4-4M5 20h14', wifi: 'M3 9a13 13 0 0 1 18 0M6 12.500a8.500 8.500 0 0 1 12 0M9 16a4 4 0 0 1 6 0M12 19.500h.01',
  };
  return n => `<svg class="i" viewBox="0 0 24 24" aria-hidden="true"><path d="${p[n] || p.other}"/></svg>`;
})();

let toastTimer;
function toast(t) { const e = $('#toast'); e.textContent = t; e.hidden = false; clearTimeout(toastTimer); toastTimer = setTimeout(() => e.hidden = true, 4500); }

// Sheets keep their own back step, so the phone's back button closes them first.
let sheetClosed = null, sheetFocus = null;
function sheet(title, body, onClose) {
  const s = $('#sheet'); if (s.hidden) sheetFocus = document.activeElement;
  sheetClosed = onClose || null;
  s.innerHTML = `<div class="in"><div class="top between"><h2 id="sheetTitle">${esc(title)}</h2><button class="x" data-act="close" aria-label="Close">${I('x')}</button></div><div class="stack" id="sheetBody" style="gap:16px">${body}</div></div>`;
  s.hidden = false; $('#shade').hidden = false; s.scrollTop = 0; $('.x', s).focus({ preventScroll: true });
  return $('#sheetBody');
}
function closeSheet() { const s = $('#sheet'); if (s.hidden) return false; s.hidden = true; s.innerHTML = ''; $('#shade').hidden = true; const f = sheetClosed; sheetClosed = null; if (sheetFocus && sheetFocus.isConnected) sheetFocus.focus({ preventScroll: true }); if (f) f(); return true; }
/** Asks before anything that changes the router or can't be undone. */
function ask(title, text, yes, danger) {
  return new Promise(r => { let done = false; const b = sheet(title, `<p>${esc(text)}</p><div class="btns"><button class="btn" id="askNo">Cancel</button><button class="btn ${danger ? 'bad' : 'main'}" id="askYes">${esc(yes)}</button></div>`, () => { if (!done) r(false); }); $('#askNo', b).onclick = () => closeSheet(); $('#askYes', b).onclick = () => { done = true; closeSheet(); r(true); }; });
}
const busy = t => `<div class="row" style="padding:12px 0" role="status"><span class="spin"></span><span class="sub">${esc(t)}</span></div>`;
const note = (t, k, i) => `<div class="note ${k || ''}">${I(i || (k ? 'alert' : 'page'))}<div>${t}</div></div>`;
const toggle = (on, attr, label) => `<span class="switch"><input type="checkbox" role="switch" ${on ? 'checked' : ''} ${attr} aria-label="${esc(label)}"><span></span></span>`;
