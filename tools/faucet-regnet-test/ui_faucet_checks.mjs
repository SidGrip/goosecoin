#!/usr/bin/env node
// Deterministic UI & stylesheet regression checks for the desktop wallet Faucet tab.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const scriptDir = path.dirname(fileURLToPath(import.meta.url));
const walletSrc = process.argv[2] ? path.resolve(process.argv[2]) : path.resolve(scriptDir, '../..');
const uiDir = path.join(walletSrc, 'node/crates/goose-wallet-app/ui');

const faucetCode = fs.readFileSync(path.join(uiDir, 'faucet.js'), 'utf8');
const sceneCode = fs.readFileSync(path.join(uiDir, 'faucet-scene.js'), 'utf8');
const appCode = fs.readFileSync(path.join(uiDir, 'app.js'), 'utf8');
const cssCode = fs.readFileSync(path.join(uiDir, 'app.css'), 'utf8');

// 1. Evaluate faucet.js in a minimal sandbox and verify apex-preserving trajectory compactor.
const sandbox = {
  window: {},
  performance: { now: () => 1000 },
  document: { hidden: false, addEventListener() {}, removeEventListener() {} },
};
vm.runInNewContext(faucetCode, sandbox, { filename: 'faucet.js' });
const GOOSE_FAUCET = sandbox.window.GOOSE_FAUCET;
assert.ok(GOOSE_FAUCET && typeof GOOSE_FAUCET.compactTrajectory === 'function', 'compactTrajectory exported');

// Build a 2,400-point slow sneak where the exact nest apex is at an odd index (1213) that uniform stride would drop.
const dense = [];
for (let i = 0; i < 2400; i++) {
  const frac = i <= 1213 ? i / 1213 : (2399 - i) / (2399 - 1213);
  const y = Number((0.86 - frac * 0.62).toFixed(4));
  dense.push({ x: 0.5, y: i === 1213 ? 0.238 : y, t: i * 12 });
}
const compacted = GOOSE_FAUCET.compactTrajectory(dense, 1100);
assert.ok(compacted.length <= 1100, `compacted length ${compacted.length} exceeds 1100`);
assert.deepEqual(compacted[0], dense[0], 'start point preserved');
assert.deepEqual(compacted[compacted.length - 1], dense[dense.length - 1], 'end point preserved');
assert.ok(compacted.some(p => p.y === 0.238), 'minimum-y nest apex point must be preserved');
for (let i = 1; i < compacted.length; i++) {
  assert.ok(compacted[i].t > compacted[i - 1].t, 'timestamps strictly increasing');
}

// 2. Verify zero audio-named remnants and no inline CSS comments in the faucet CSS section.
assert.ok(!sceneCode.includes('beepTimer'), 'beepTimer remnant removed');
assert.ok(!sceneCode.includes('clampSounded'), 'clampSounded remnant removed');
const gfCssStart = cssCode.indexOf('.gf-layout');
assert.ok(gfCssStart > 0, 'faucet CSS section exists');
assert.ok(!cssCode.slice(gfCssStart).includes('/*'), 'no inline CSS comments in faucet styling section');

// 3. Verify key frontend state-machine, security, and web-wallet isolation invariants.
assert.ok(faucetCode.includes("a.rocket.state === 'launching'"), 'uses real launching state name');
assert.ok(!faucetCode.includes("a.rocket.state === 'launch'"), 'old launch typo removed');
assert.ok(faucetCode.includes('!isTimerLocked(a)'), 'Buy Rockets gated on cooldown/timer lock');
assert.ok(faucetCode.includes('!rp.lockedReason'), 'Buy Rockets and Launch gated on server locked_reason');
assert.ok(faucetCode.includes('!rp.padBroken'), 'Launch and Buy Rockets gated on broken launchpad');
assert.ok(faucetCode.includes("'Launchpad Broken'"), 'Rocket card shows Launchpad Broken state');
assert.ok(sceneCode.includes("sat.targetKind === 'launchpad'"), 'Scene handles falling satellite smashing launchpad');
assert.ok(faucetCode.includes('a.rawTouch = { x: pt.x, y: pt.y }'), 'touch rawTouch updated on move');
assert.ok(!faucetCode.includes('Back to Nest'), 'old Back to Nest labels removed');
assert.ok(faucetCode.includes("'Payout Broadcast'"), 'provisional claim sheet uses honest pending title');
assert.ok(appCode.includes('const myGen = ++SEND.gen;'), 'openSend isolates overlapping drafts');
assert.ok(appCode.includes('function reopenSendSheet('), 'address-book return rebinds SEND.gen cleanup');
assert.ok(appCode.includes('checkToSoon.cancel();'), 'Send sheet close cancels pending debounce timers');
assert.ok(appCode.includes('if (gen !== SEND.gen || seq !== SEND.seq) return;'), 'checkTo bound to SEND.gen');
assert.ok(appCode.includes('if (gen !== SEND.gen || seq !== SEND.qseq) return;'), 'quoteNow bound to SEND.gen');
assert.ok(faucetCode.includes('front.inert = true;'), 'flipped Launchpad Rocket controls become inert');
assert.ok(faucetCode.includes('a.goose.koLeft > 0 || a.goose.koWakeLeft > 0'), 'wake-up bite guard spans full koWakeLeft');
assert.ok(sceneCode.includes('window.GOOSE_I18N ? window.GOOSE_I18N.t(s) : s'), 'canvas diorama wires GOOSE_I18N.t helper');
assert.ok(appCode.includes("document.body.classList.toggle('has-faucet', hasFaucet())"), 'faucet shell class toggled');
assert.ok(cssCode.includes('body.has-faucet .rail{'), 'desktop rail overflow scoped to body.has-faucet');
assert.ok(cssCode.includes('body.has-faucet .tabbar'), 'web wallet mobile tabbar unaffected');

// 4. Verify all registered language packs load in i18n.js and translate Faucet UI, canvas, and tokenized notices.
const langDir = path.join(uiDir, 'lang');
const i18nCode = fs.readFileSync(path.join(langDir, 'i18n.js'), 'utf8');
const indexCode = fs.readFileSync(path.join(langDir, 'index.js'), 'utf8');
const packCodes = [...indexCode.matchAll(/GOOSE_I18N\.have\('([^']+)'/g)].map(m => m[1]);
assert.ok(packCodes.length >= 10, `expected >= 10 language packs, found ${packCodes.length}`);
const faucetI18nSamples = [
  'Faucet',
  'Sneak slowly to the nest and grab a Goose egg',
  'Launchpad Rocket',
  'Buy Rockets',
  'Feed the Goose',
  'Daily pool left',
  'Resets in 14:22:09',
  'Buy 2 Rockets',
  'Select 1 or 2 Rockets',
  'Waiting for 1 confirmation on-chain.',
  'Waiting for 2 confirmations on-chain.',
  '2 rockets ready — first one heading to the launchpad.',
  'Rockets fueled!',
  'CLICK TO START',
  'GOOSE WATCHES ↑',
  'BONK!! Goose knocked out!',
  'The rogue satellite smashed right into the observatory!',
  '+0.07 GOOSE received · block 48,215',
  'Come back when the timer hits 00:00',
  'Night cover active — goose is 5% less alert in the dark!',
];
let baselinePackKeys = null;
for (const code of packCodes) {
  const packSrc = fs.readFileSync(path.join(langDir, `${code}.js`), 'utf8');
  const ctx = {
    window: {},
    document: {
      currentScript: { src: 'lang/i18n.js' },
      documentElement: { lang: 'en', dir: 'ltr', classList: { add() {}, remove() {} } },
      body: { nodeType: 1, matches() { return false; }, getAttribute() { return null; } },
      createTreeWalker: () => ({ nextNode: () => null }),
      createElement: () => ({}),
      head: { appendChild() {} },
    },
    NodeFilter: { SHOW_ELEMENT: 1, SHOW_TEXT: 4, FILTER_ACCEPT: 1, FILTER_REJECT: 2 },
    MutationObserver: class { observe() {} },
    setTimeout,
    clearTimeout,
    Promise,
  };
  ctx.window = ctx;
  vm.runInNewContext(i18nCode, ctx, { filename: 'i18n.js' });
  vm.runInNewContext(indexCode, ctx, { filename: 'index.js' });
  const packsSeen = [];
  const origPack = ctx.window.GOOSE_I18N.pack;
  ctx.window.GOOSE_I18N.pack = (c, p) => { packsSeen.push([c, p]); origPack(c, p); };
  vm.runInNewContext(packSrc, ctx, { filename: `${code}.js` });
  assert.equal(packsSeen.length, 1, `${code}: pack registered once`);
  const keys = Object.keys(packsSeen[0][1].t || {});
  if (baselinePackKeys === null) baselinePackKeys = new Set(keys);
  else assert.equal(keys.length, baselinePackKeys.size, `${code}: key count matches baseline`);
  await ctx.window.GOOSE_I18N.use(code);
  for (const sample of faucetI18nSamples) {
    assert.ok(ctx.window.GOOSE_I18N.word(sample) !== null, `${code}: missing translation for ${sample}`);
  }
}

console.log(`UI_FAUCET_CHECKS: PASS (compactor apex, zero audio remnants, timer lock, SEND.gen isolation, web scoping, ${packCodes.length} lang packs)`);
