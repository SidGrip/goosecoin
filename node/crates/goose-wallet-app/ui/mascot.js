'use strict';
// The mascot, as the Mine scene draws him on its canvas.
// Ported 1 for 1 from the old wallet (wallet/wallet/ui/js/mascot.js). The only change: it is a classic script that
// sets GOOSE_MASCOT, where the old file was an ES module with exports.
//
// THE MASCOT IS SWAPPABLE. He is drawn in exactly two places:
//   1. art.js: MASCOT and MARK (every still picture of him in the pages)
//   2. this file: drawMascot() (the animated one in the Mine scene, raid.js)
// To change the mascot (he is due to become a dog), replace those two symbols and this function. Keep the
// function's contract and the scene does not need to know what kind of animal he is.
//
// The contract: draw him standing with his feet on (x, y), about 150 units tall at size 1, facing right when
// pose.face is 1. Return where his mouth is, so the scene can put crumbs, stolen things and the honk there.

const GOOSE_MASCOT = (() => {
const TAU = Math.PI * 2;

/** His own colours, and his own noise. The scene's paper colours come in through `col` (white, shade, ink, mint, yolk, clay).
    shout is what bursts out of him when the chain finds a block; shouts is the verb the page uses for it. */
const MASCOT = { name: "goose", shout: "HONK!", shouts: "honks", beak: "#F08A24", beakDk: "#D96B12", mouth: "#7A2B12", size: 1.14 };

const mix = (a, b, t) => a + (b - a) * t;
function ell(c, x, y, rx, ry, r) { c.beginPath(); c.ellipse(x, y, Math.max(0.01, rx), Math.max(0.01, ry), r || 0, 0, TAU); c.fill(); }
function rr(c, x, y, w, h, r) { c.beginPath(); c.moveTo(x + r, y); c.arcTo(x + w, y, x + w, y + h, r); c.arcTo(x + w, y + h, x, y + h, r); c.arcTo(x, y + h, x, y, r); c.arcTo(x, y, x + w, y, r); c.closePath(); c.fill(); }
function tri(c, a, b, d, e, f, h) { c.beginPath(); c.moveTo(a, b); c.lineTo(d, e); c.lineTo(f, h); c.closePath(); c.fill(); }
function ln(c, p) { c.beginPath(); for (let n = 0; n < p.length; n += 2) { if (n) c.lineTo(p[n], p[n + 1]); else c.moveTo(p[n], p[n + 1]); } c.stroke(); }

/* the things he steals and carries in his mouth: a flask, a chip, a toy rocket, a dish, an atom */
function loot(g, col, kind, x, y, T) {
  g.save(); g.translate(x, y); g.rotate(0.35 + 0.16 * Math.sin(T * 9));
  if (kind === 0) { g.fillStyle = col.ink; g.fillRect(-3, -3, 6, 8); g.fillStyle = col.mint; g.beginPath(); g.moveTo(-3, 4); g.lineTo(3, 4); g.lineTo(11, 19); g.lineTo(-11, 19); g.closePath(); g.fill(); }
  else if (kind === 1) { g.fillStyle = col.ink; rr(g, -9, 0, 18, 18, 3); g.fillStyle = col.yolk; g.fillRect(-4, 5, 8, 8); g.strokeStyle = col.ink; g.lineWidth = 2; ln(g, [-13, 5, -9, 5]); ln(g, [-13, 13, -9, 13]); ln(g, [9, 5, 13, 5]); ln(g, [9, 13, 13, 13]); }
  else if (kind === 2) { g.fillStyle = col.white; rr(g, -5, 2, 10, 20, 5); g.fillStyle = col.clay; tri(g, -5, 7, 0, -5, 5, 7); tri(g, -5, 16, -10, 23, -5, 22); tri(g, 5, 16, 10, 23, 5, 22); }
  else if (kind === 3) { g.strokeStyle = col.ink; g.lineWidth = 3; ln(g, [0, 0, 0, 9]); g.fillStyle = col.white; ell(g, 0, 15, 12, 7, 0.3); g.fillStyle = col.shade; ell(g, 1, 16, 8, 4, 0.3); }
  else { g.strokeStyle = col.ink; g.lineWidth = 2; g.beginPath(); g.ellipse(0, 11, 12, 5, 0.6, 0, TAU); g.stroke(); g.beginPath(); g.ellipse(0, 11, 12, 5, -0.6, 0, TAU); g.stroke(); g.fillStyle = col.yolk; ell(g, 0, 11, 4, 4); }
  g.restore();
}
const LOOT_KINDS = 5;

/**
 * Draw the mascot.
 *   g      2D context, already in the scene's coordinates
 *   x, y   where his feet are
 *   pose   { T        scene time in seconds (for small wobbles)
 *            size     1 is normal
 *            dir      +1 or -1: the way he is heading
 *            face     -1..1: the same, smoothed, so a turn squashes through 0
 *            run      0..1: how fast he is going (0 stands still)
 *            stride   the phase of his steps
 *            rear     0..1: reared back before a honk
 *            honk     0..1: honking
 *            open     0..1: mouth open
 *            squat    0..1: the little squeeze when he lays an egg (1 at the start, fading to 0)
 *            squatT   seconds since that squeeze began
 *            bite     null, or { x, y, k }: a point in scene coordinates his neck stretches to, k 0..1
 *            loot     -1 for nothing, or 0..LOOT_KINDS-1: what he carries in his mouth }
 *   col    the scene's colours: { white, shade, ink, mint, yolk, clay, ground } (ground is the shadow under him)
 * Returns { x, y }: where his head is, in scene coordinates.
 */
function drawMascot(g, x, y, pose, col) {
  const S = MASCOT.size * (pose.size || 1), run = pose.run, T = pose.T;
  const bob = -Math.abs(Math.sin(pose.stride)) * 5 * run;
  const sq = pose.squat || 0, sqz = 1 - 0.16 * sq * Math.sin((pose.squatT || 0) * 24);
  g.fillStyle = col.ground; ell(g, x, y + 2, 36 * S, 9 * S);
  g.save(); g.translate(x, y); g.scale(S * pose.face, S * sqz);
  // legs
  g.lineWidth = 6; g.lineCap = "round"; g.lineJoin = "round";
  for (let k = 0; k < 2; k++) {
    const p = pose.stride + k * Math.PI, fx = -4 + 15 * Math.cos(p) * run + (k ? 6 : -6) * (1 - run), fy = -Math.max(0, Math.sin(p)) * 9 * run;
    g.strokeStyle = k ? MASCOT.beak : MASCOT.beakDk; ln(g, [-4, -30 + bob, fx, fy, fx + 9, fy]);
  }
  // body, tail and wing
  const tilt = 0.1 * run - 0.3 * pose.rear + 0.12 * pose.honk;
  g.save(); g.translate(-4, -46 + bob); g.rotate(tilt);
  g.fillStyle = col.white; tri(g, -28, -10, -54, -27 + 5 * Math.sin(T * 18) * (pose.honk + sq), -20, -20);
  ell(g, 0, 0, 37, 24);
  g.save(); g.translate(-4, -1); g.rotate(-0.12 + 0.32 * Math.sin(pose.stride) * run - 0.9 * pose.rear); g.fillStyle = col.shade; ell(g, -8, 2, 21, 12); g.restore();
  g.restore();
  // neck: a tube from the body to wherever the head is
  const nbx = 20, nby = -58 + bob;
  let hx = 46, hy = -102 + bob * 0.6, ha = 0.08;
  hx += (22 - 46) * pose.rear * (1 - pose.honk) + (66 - 46) * pose.honk;
  hy += (-134 + 102) * pose.rear * (1 - pose.honk) + (-108 + 102) * pose.honk;
  ha += -0.5 * pose.rear * (1 - pose.honk) - 0.16 * pose.honk;
  if (pose.bite && pose.bite.k > 0) {
    const bx = (pose.bite.x - x) / (S * pose.dir), by = (pose.bite.y - y) / S, k = pose.bite.k;
    ha = mix(ha, Math.atan2(by - nby, bx - nbx), k); hx = mix(hx, bx - 26 * Math.cos(ha), k); hy = mix(hy, by - 26 * Math.sin(ha), k);
  }
  g.strokeStyle = col.white; g.lineWidth = 16; g.beginPath(); g.moveTo(nbx, nby); g.quadraticCurveTo(nbx + (hx - nbx) * 0.2 - 3, nby + (hy - nby) * 0.72, hx, hy); g.stroke();
  // the stolen VISITOR badge, swinging
  const sw = Math.sin(pose.stride * 0.5) * 5 * run;
  g.strokeStyle = col.ink; g.lineWidth = 2; ln(g, [nbx - 5, nby - 9, nbx - 14 - 9 * run + sw, nby + 13]);
  g.fillStyle = col.yolk; rr(g, nbx - 20 - 9 * run + sw, nby + 11, 11, 13, 2);
  // head
  g.save(); g.translate(hx, hy); g.rotate(ha);
  const op = pose.open;
  g.save(); g.rotate(op * 0.5); g.fillStyle = MASCOT.beakDk; tri(g, 6, 1, 32, 3, 6, 10); g.restore();
  if (op > 0.08) { g.fillStyle = MASCOT.mouth; tri(g, 8, 0, 30, -3 - op * 8, 28, 4 + op * 11); }
  g.save(); g.rotate(-op * 0.45); g.fillStyle = MASCOT.beak; g.beginPath(); g.moveTo(6, -8); g.lineTo(26, -6); g.lineTo(37, 0); g.lineTo(6, 3); g.closePath(); g.fill();
  if (op > 0.3) { g.fillStyle = col.white; for (let k = 0; k < 4; k++) tri(g, 12 + k * 5, 2, 14.5 + k * 5, 6.5, 17 + k * 5, 2); }
  g.restore();
  g.fillStyle = col.white; ell(g, 0, 0, 13, 12.5);
  g.save(); g.translate(-2, -12); g.rotate(-0.32); g.fillStyle = col.ink; rr(g, -10, -6, 20, 11, 4); g.fillStyle = col.mint; rr(g, -7.5, -4, 15, 7, 3); g.restore();   // lab goggles, pushed up
  g.fillStyle = col.ink; ell(g, 4.5, -2, 2.3, 2.3);
  g.strokeStyle = col.ink; g.lineWidth = 2.6; ln(g, [-1, -8.5, 10, -4.5]);                                                                                  // the brow that never relaxes
  if (pose.loot >= 0 && op < 0.5) loot(g, col, pose.loot, 33, 6, T);
  g.restore();
  g.restore();
  return { x: x + S * pose.dir * hx, y: y + S * hy };
}
  return { drawMascot, LOOT_KINDS, MASCOT };
})();
