// Checks a GOOSECOIN signed message (node/docs/SIGNED-MESSAGES.md) with the audited noble libraries,
// independently of the Rust wallet. A Discord bot can import verifyProof() as it is.
//
//   npm ci && node verify.mjs PROOF_FILE      (or the proof on stdin)
//   node verify.mjs --self-test               checks the fixed proof the Rust tests check

import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import { sha3_256 } from '@noble/hashes/sha3.js';
import { readFileSync } from 'node:fs';

const enc = new TextEncoder();
export const CONTEXT = enc.encode('goosecoin|msg');
const PREFIX = enc.encode('goosecoin|signed-message|');
const BEGIN = '-----BEGIN GOOSECOIN SIGNED MESSAGE-----';
const SIGNATURE = '-----BEGIN SIGNATURE-----';
const END = '-----END GOOSECOIN SIGNED MESSAGE-----';
const MAX_BYTES = 1024;

// bech32m (BIP-350), human-readable part "goose": the address of 32 bytes
const CHARSET = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
function polymod(v) {
  const G = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
  let c = 1;
  for (const x of v) {
    const b = c >>> 25;
    c = ((c & 0x1ffffff) << 5) ^ x;
    for (let i = 0; i < 5; i++) if ((b >>> i) & 1) c ^= G[i];
  }
  return c >>> 0;
}
export function addressOf(pk) {
  const h = sha3_256(new Uint8Array([...enc.encode('goosecoin|addr|'), ...pk]));
  const data = [];
  let acc = 0, bits = 0;
  for (const x of h) { acc = (acc << 8) | x; bits += 8; while (bits >= 5) { bits -= 5; data.push((acc >>> bits) & 31); } }
  if (bits) data.push((acc << (5 - bits)) & 31);
  const hrp = 'goose';
  const exp = [...hrp].map(c => c.charCodeAt(0) >> 5).concat([0], [...hrp].map(c => c.charCodeAt(0) & 31));
  const m = polymod([...exp, ...data, 0, 0, 0, 0, 0, 0]) ^ 0x2bc830a3;
  const chk = [0, 1, 2, 3, 4, 5].map(i => (m >>> (5 * (5 - i))) & 31);
  return 'goose1' + [...data, ...chk].map(d => CHARSET[d]).join('');
}

function textOk(t) {
  const n = enc.encode(t).length;
  if (n < 1 || n > MAX_BYTES) return false;
  if (t.trim() !== t || t.startsWith('-----')) return false;
  for (const ch of t) {
    const c = ch.codePointAt(0);
    if (c < 0x20 || (c >= 0x7f && c <= 0x9f) || [0x2028, 0x2029, 0x200e, 0x200f, 0x61c, 0xfeff].includes(c)) return false;
    if ((c >= 0x202a && c <= 0x202e) || (c >= 0x2066 && c <= 0x2069)) return false;
  }
  return true;
}

function b64(s) {
  if (!/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(s)) return null;
  const b = Buffer.from(s, 'base64');
  return b.toString('base64') === s ? new Uint8Array(b) : null; // one text form per byte string
}

/** Returns {address, message} for a good proof, or throws with the reason. */
export function verifyProof(proof) {
  const lines = proof.split('\n').map(l => l.trim());
  const start = lines.indexOf(BEGIN);
  if (start < 0) throw new Error('no BEGIN line');
  const text = lines[start + 1];
  if (lines[start + 2] !== SIGNATURE) throw new Error('the message is one line, then BEGIN SIGNATURE');
  if (text === undefined || !textOk(text)) throw new Error('the message is not one line of plain text');
  const f = {};
  let ended = false;
  for (const l of lines.slice(start + 3)) {
    if (l === END) { ended = true; break; }
    if (!l) continue;
    const i = l.indexOf(':');
    const name = i < 0 ? null : l.slice(0, i);
    if (!['address', 'key', 'sig'].includes(name)) throw new Error('unknown line in the signature part');
    if (name in f) throw new Error(`the field ${name} is there twice`);
    f[name] = l.slice(i + 1).trim();
  }
  if (!ended) throw new Error('no END line');
  const pk = b64(f.key ?? ''), sig = b64(f.sig ?? '');
  if (!pk || !sig || pk.length !== 1312 || sig.length !== 2420) throw new Error('bad key or sig');
  const address = addressOf(pk);
  if ((f.address ?? '').toLowerCase() !== address) throw new Error('the key does not belong to the address');
  const t = enc.encode(text);
  const msg = new Uint8Array([...PREFIX, t.length & 255, t.length >> 8, ...t]);
  if (!ml_dsa44.verify(sig, msg, pk, { context: CONTEXT })) throw new Error('the signature does not match');
  return { address, message: text };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const arg = process.argv[2];
  const vector = new URL('../../crates/goose-wallet/tests/vectors/signed-message-1.txt', import.meta.url);
  const proof = readFileSync(arg === '--self-test' ? vector : arg ?? 0, 'utf8');
  try {
    const v = verifyProof(proof);
    if (arg === '--self-test') {
      const bad = proof.replace('code 7f3a9c', 'code 7f3a9d');
      let refused = false;
      try { verifyProof(bad); } catch { refused = true; }
      if (!refused || v.address !== 'goose16399q5zlw7cljr7vg70k24g7e7kwneq429y3nuu5qcfl67fuqgss7u84zv') throw new Error('self-test failed');
    }
    console.log(JSON.stringify({ ok: true, ...v }));
  } catch (e) {
    console.log(JSON.stringify({ ok: false, error: e.message }));
    process.exit(1);
  }
}
