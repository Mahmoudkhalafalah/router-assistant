const { open } = require('./h'); (async () => { const p = await open('http://127.0.0.1:8233'); const { q, d, click, until, idle, sleep } = p; const body = () => q('#sheetBody').textContent.replace(/\s+/g, ' ');
  await until(() => q('.hero h1'), 'home'); await until(() => q('#up') && !q('#up').hidden, 'card'); console.log('card:', q('#up').textContent.replace(/\s+/g, ' ')); if (p.snap) p.snap('update-1-home');
  await click('[data-act=update]'); await until(() => q('#ug'), 'sheet'); console.log('sheet:', body(), '| li', d.querySelectorAll('.notes li').length, 'img', d.querySelectorAll('.notes img').length); if (p.snap) p.snap('update-2-sheet');
  await click('#ug'); await until(() => q('#ui') || q('.note.bad'), 'done', 9000); console.log('after:', body()); if (p.snap) p.snap('update-3-done');
  await click('[data-act=close]'); await click('[data-act=connectSettings]'); await until(() => q('#u1'), 'settings'); console.log('settings:', body().match(/Updates of this app.{0,160}/)[0], '|', body().slice(-420)); if (p.snap) p.snap('update-4-settings');
  await click('[data-act=close]'); await click('[data-act=update]'); await until(() => q('#uk'), 'again'); await click('#uk'); await sleep(900); console.log('hidden after skip:', q('#up').hidden, p.errors); process.exit(p.errors.length ? 1 : 0);
})().catch(e => { console.log('FAILED', e.stack); process.exit(1) });
