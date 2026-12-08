/* The QR code on Receive. The encoder is the vendored qrcode-generator (vendor/qrcode.js, MIT, unchanged: see
   vendor/LICENSE-qrcode-generator.txt for its version and checksum). Nothing is fetched. window.GOOSE_QR.svg(text)
   draws the text as an SVG string on a white quiet zone of four squares, or returns null when it cannot. */
(() => {
  'use strict';
  function make(text) { try { const q = window.qrcode(0, 'M'); q.addData(String(text), 'Byte'); q.make(); return q; } catch (e) { return null; } }
  function svg(text, label) {
    const q = make(text); if (!q) return null;
    const n = q.getModuleCount(), z = 4, size = n + 2 * z; let d = '';
    for (let r = 0; r < n; r++) { let c = 0; while (c < n) { if (q.isDark(r, c)) { let e = c; while (e < n && q.isDark(r, e)) e++; d += `M${c + z} ${r + z}h${e - c}v1h${c - e}z`; c = e; } else c++; } }
    return `<svg class="qr" viewBox="0 0 ${size} ${size}" role="img" aria-label="${label || 'QR code'}" shape-rendering="crispEdges"><rect width="${size}" height="${size}" fill="#fff"/><path d="${d}" fill="#000"/></svg>`;
  }
  window.GOOSE_QR = { svg };
})();
