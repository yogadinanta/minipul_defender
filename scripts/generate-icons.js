'use strict';

const fs = require('fs');
const path = require('path');
const zlib = require('zlib');

const ASSETS_DIR = path.join(__dirname, '..', 'assets');

function clamp(v, min, max) {
  return v < min ? min : v > max ? max : v;
}

function mix(a, b, t) {
  return a + (b - a) * t;
}

function blendPixel(buf, width, x, y, r, g, b, a) {
  if (x < 0 || y < 0 || x >= width) return;
  const idx = (y * width + x) * 4;
  if (idx < 0 || idx + 3 >= buf.length) return;
  const sa = clamp(a, 0, 1);
  if (sa <= 0) return;
  const da = buf[idx + 3] / 255;
  const outA = sa + da * (1 - sa);
  if (outA <= 0) return;
  buf[idx] = Math.round((r * sa + buf[idx] * da * (1 - sa)) / outA);
  buf[idx + 1] = Math.round((g * sa + buf[idx + 1] * da * (1 - sa)) / outA);
  buf[idx + 2] = Math.round((b * sa + buf[idx + 2] * da * (1 - sa)) / outA);
  buf[idx + 3] = Math.round(outA * 255);
}

function sdRoundedRect(px, py, hw, hh, radius) {
  const dx = Math.abs(px) - hw + radius;
  const dy = Math.abs(py) - hh + radius;
  return Math.hypot(Math.max(dx, 0), Math.max(dy, 0)) + Math.min(Math.max(dx, dy), 0) - radius;
}

function sdSegment(px, py, ax, ay, bx, by) {
  const pax = px - ax;
  const pay = py - ay;
  const bax = bx - ax;
  const bay = by - ay;
  const denom = bax * bax + bay * bay;
  const h = denom > 0 ? clamp((pax * bax + pay * bay) / denom, 0, 1) : 0;
  return Math.hypot(pax - bax * h, pay - bay * h);
}

function pointInShield(nx, ny) {
  // Normalized coords centered at (0, 0), approx range [-1, 1]
  // Shield top at y = -0.68, bottom tip at y = 0.72, shoulders around x = +-0.56
  if (ny < -0.68 || ny > 0.72) return -1;
  const ax = Math.abs(nx);
  let halfWidth;
  if (ny < -0.45) {
    // Gentle arch along top shoulder
    const t = (ny - -0.68) / 0.23; // 0..1
    halfWidth = mix(0.08, 0.56, Math.pow(clamp(t, 0, 1), 0.45));
  } else if (ny < 0.08) {
    // Slightly tapering sides
    const t = (ny - -0.45) / 0.53;
    halfWidth = mix(0.56, 0.48, t);
  } else {
    // Smooth curve to bottom tip
    const t = (ny - 0.08) / 0.64;
    halfWidth = 0.48 * Math.pow(Math.max(0, 1 - t), 0.78);
  }
  return halfWidth - ax;
}

function renderIcon(size) {
  const buf = Buffer.alloc(size * size * 4);
  const aa = 2.0 / size;

  for (let y = 0; y < size; y++) {
    const ny = ((y + 0.5) / size) * 2 - 1;
    for (let x = 0; x < size; x++) {
      const nx = ((x + 0.5) / size) * 2 - 1;

      // Deep navy rounded badge background
      const dBg = sdRoundedRect(nx, ny, 0.9, 0.9, 0.36);
      if (dBg < aa) {
        const bgAlpha = clamp(1 - (dBg + aa) / (2 * aa), 0, 1);
        const grad = clamp((ny + 1) * 0.5, 0, 1);
        const r = mix(15, 7, grad);
        const g = mix(27, 15, grad);
        const b = mix(52, 30, grad);
        blendPixel(buf, size, x, y, r, g, b, bgAlpha);

        // Subtle emerald glow ring near edge
        const ringDist = Math.abs(dBg + 0.045);
        if (ringDist < 0.025) {
          const ringAlpha = clamp(1 - ringDist / 0.025, 0, 1) * 0.38 * bgAlpha;
          blendPixel(buf, size, x, y, 16, 185, 129, ringAlpha);
        }
      }

      // Outer emerald/cyan shield
      const sOuter = pointInShield(nx, ny);
      if (sOuter > -0.025) {
        const aOuter = clamp((sOuter + 0.02) / 0.045, 0, 1);
        const gShield = clamp((ny + 0.68) / 1.4, 0, 1);
        const gHoriz = clamp((nx + 0.56) / 1.12, 0, 1);
        const sr = mix(16, 6, gHoriz);
        const sg = mix(210, 150, gShield);
        const sb = mix(145, 210, gHoriz);
        blendPixel(buf, size, x, y, sr, sg, sb, aOuter);
      }

      // Inner dark-emerald faceted core
      const sInner = pointInShield(nx * 1.19, (ny - 0.01) * 1.17);
      if (sInner > -0.02) {
        const aInner = clamp((sInner + 0.015) / 0.035, 0, 1);
        const gCore = clamp((ny + 0.58) / 1.16, 0, 1);
        let cr = mix(11, 5, gCore);
        let cg = mix(58, 30, gCore);
        let cb = mix(72, 46, gCore);
        // Subtle right-half highlight for crisp depth
        if (nx > 0) {
          cr += 10;
          cg += 26;
          cb += 22;
        }
        blendPixel(buf, size, x, y, cr, cg, cb, aInner);
      }

      // Crisp white checkmark inside shield
      const d1 = sdSegment(nx, ny, -0.22, 0.02, -0.05, 0.2);
      const d2 = sdSegment(nx, ny, -0.05, 0.2, 0.25, -0.17);
      const dCheck = Math.min(d1, d2);
      const stroke = size <= 24 ? 0.115 : 0.088;
      if (dCheck < stroke + aa) {
        const aCheck = clamp(1 - (dCheck - stroke) / (aa * 1.5), 0, 1);
        blendPixel(buf, size, x, y, 240, 255, 250, aCheck);
      }
    }
  }

  return buf;
}

// CRC32 table for PNG chunks
const CRC_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) {
      c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
    }
    table[n] = c >>> 0;
  }
  return table;
})();

function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    c = CRC_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

function pngChunk(type, data) {
  const typeBuf = Buffer.from(type, 'ascii');
  const len = Buffer.alloc(4);
  len.writeUInt32BE(data.length, 0);
  const crcInput = Buffer.concat([typeBuf, data]);
  const crc = Buffer.alloc(4);
  crc.writeUInt32BE(crc32(crcInput), 0);
  return Buffer.concat([len, typeBuf, data, crc]);
}

function encodePNG(width, height, rgba) {
  const signature = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(width, 0);
  ihdr.writeUInt32BE(height, 4);
  ihdr[8] = 8; // bit depth
  ihdr[9] = 6; // RGBA
  ihdr[10] = 0;
  ihdr[11] = 0;
  ihdr[12] = 0;

  const stride = width * 4;
  const raw = Buffer.alloc((stride + 1) * height);
  for (let y = 0; y < height; y++) {
    raw[y * (stride + 1)] = 0; // filter None
    rgba.copy(raw, y * (stride + 1) + 1, y * stride, (y + 1) * stride);
  }

  const idat = zlib.deflateSync(raw, { level: 9 });
  return Buffer.concat([
    signature,
    pngChunk('IHDR', ihdr),
    pngChunk('IDAT', idat),
    pngChunk('IEND', Buffer.alloc(0))
  ]);
}

function buildICO(frames) {
  // frames: [{ size, pngBuffer }]
  const header = Buffer.alloc(6);
  header.writeUInt16LE(0, 0); // reserved
  header.writeUInt16LE(1, 2); // type = icon
  header.writeUInt16LE(frames.length, 4);

  const dirEntries = [];
  let offset = 6 + frames.length * 16;

  for (const frame of frames) {
    const entry = Buffer.alloc(16);
    entry[0] = frame.size >= 256 ? 0 : frame.size;
    entry[1] = frame.size >= 256 ? 0 : frame.size;
    entry[2] = 0; // palette count
    entry[3] = 0; // reserved
    entry.writeUInt16LE(1, 4); // color planes
    entry.writeUInt16LE(32, 6); // bits per pixel
    entry.writeUInt32LE(frame.png.length, 8);
    entry.writeUInt32LE(offset, 12);
    dirEntries.push(entry);
    offset += frame.png.length;
  }

  return Buffer.concat([header, ...dirEntries, ...frames.map((f) => f.png)]);
}

function main() {
  fs.mkdirSync(ASSETS_DIR, { recursive: true });

  const sizes = [16, 32, 48, 64, 128, 256];
  const frames = sizes.map((size) => {
    const rgba = renderIcon(size);
    const png = encodePNG(size, size, rgba);
    return { size, png };
  });

  const png256 = frames.find((f) => f.size === 256).png;
  const png32 = frames.find((f) => f.size === 32).png;
  const ico = buildICO(frames);

  fs.writeFileSync(path.join(ASSETS_DIR, 'icon.png'), png256);
  fs.writeFileSync(path.join(ASSETS_DIR, 'tray-icon.png'), png32);
  fs.writeFileSync(path.join(ASSETS_DIR, 'icon.ico'), ico);

  console.log('Generated icons in', ASSETS_DIR);
  console.log('  icon.png     :', png256.length, 'bytes');
  console.log('  tray-icon.png:', png32.length, 'bytes');
  console.log('  icon.ico     :', ico.length, 'bytes');
}

main();
