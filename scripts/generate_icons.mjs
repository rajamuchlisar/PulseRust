import fs from "node:fs";
import path from "node:path";
import zlib from "node:zlib";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const outDir = path.join(root, "src-tauri", "icons");
fs.mkdirSync(outDir, { recursive: true });

function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    c ^= buf[i];
    for (let k = 0; k < 8; k++) c = (c >>> 1) ^ (0xedb88320 & -(c & 1));
  }
  return (c ^ 0xffffffff) >>> 0;
}

function pngChunk(type, data) {
  const len = Buffer.alloc(4);
  len.writeUInt32BE(data.length, 0);
  const t = Buffer.from(type, "ascii");
  const crcBuf = Buffer.alloc(4);
  crcBuf.writeUInt32BE(crc32(Buffer.concat([t, data])), 0);
  return Buffer.concat([len, t, data, crcBuf]);
}

function renderPixels(size) {
  const rgba = Buffer.alloc(size * size * 4);
  const cx = (size - 1) / 2;
  const cy = (size - 1) / 2;
  const rOuter = size * 0.44;
  const rInner = size * 0.34;
  for (let y = 0; y < size; y++) {
    for (let x = 0; x < size; x++) {
      const idx = (y * size + x) * 4;
      const dx = x - cx;
      const dy = y - cy;
      const dist = Math.hypot(dx, dy);
      // Rounded dark graphite square background (#15191F)
      const margin = size * 0.06;
      const corner = size * 0.18;
      const ax = Math.max(Math.abs(dx) - (cx - margin - corner), 0);
      const ay = Math.max(Math.abs(dy) - (cy - margin - corner), 0);
      const inBox = Math.hypot(ax, ay) <= corner;
      if (!inBox) {
        rgba[idx] = 0;
        rgba[idx + 1] = 0;
        rgba[idx + 2] = 0;
        rgba[idx + 3] = 0;
        continue;
      }
      // Base graphite #15191F
      let r = 0x15, g = 0x19, b = 0x1f, a = 0xff;
      // Subtle ring (#20262E -> cyan #22D3EE)
      if (dist <= rOuter && dist >= rInner) {
        r = 0x22; g = 0xd3; b = 0xee;
      }
      // Crisp heartbeat pulse line in center (cyan #22D3EE)
      const nx = (x / size);
      const ny = (y / size);
      let pulseY = 0.5;
      if (nx >= 0.25 && nx < 0.38) pulseY = 0.5;
      else if (nx >= 0.38 && nx < 0.45) pulseY = 0.5 - ((nx - 0.38) / 0.07) * 0.24;
      else if (nx >= 0.45 && nx < 0.54) pulseY = 0.26 + ((nx - 0.45) / 0.09) * 0.48;
      else if (nx >= 0.54 && nx < 0.62) pulseY = 0.74 - ((nx - 0.54) / 0.08) * 0.24;
      else if (nx >= 0.62 && nx <= 0.75) pulseY = 0.5;
      const thick = Math.max(1.2, size * 0.055) / size;
      if (nx >= 0.24 && nx <= 0.76 && Math.abs(ny - pulseY) <= thick) {
        r = 0x22; g = 0xd3; b = 0xee;
      }
      rgba[idx] = r;
      rgba[idx + 1] = g;
      rgba[idx + 2] = b;
      rgba[idx + 3] = a;
    }
  }
  return rgba;
}

function makePng(size) {
  const rgba = renderPixels(size);
  const raw = Buffer.alloc((size * 4 + 1) * size);
  for (let y = 0; y < size; y++) {
    raw[y * (size * 4 + 1)] = 0;
    rgba.copy(raw, y * (size * 4 + 1) + 1, y * size * 4, (y + 1) * size * 4);
  }
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(size, 0);
  ihdr.writeUInt32BE(size, 4);
  ihdr[8] = 8; // bit depth
  ihdr[9] = 6; // RGBA
  const sig = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);
  return Buffer.concat([
    sig,
    pngChunk("IHDR", ihdr),
    pngChunk("IDAT", zlib.deflateSync(raw)),
    pngChunk("IEND", Buffer.alloc(0)),
  ]);
}

function makeIco(pngBuffers, sizes) {
  const count = pngBuffers.length;
  const header = Buffer.alloc(6);
  header.writeUInt16LE(0, 0);
  header.writeUInt16LE(1, 2);
  header.writeUInt16LE(count, 4);
  const entries = [];
  let offset = 6 + count * 16;
  for (let i = 0; i < count; i++) {
    const e = Buffer.alloc(16);
    const s = sizes[i];
    e[0] = s >= 256 ? 0 : s;
    e[1] = s >= 256 ? 0 : s;
    e[2] = 0;
    e[3] = 0;
    e.writeUInt16LE(1, 4);
    e.writeUInt16LE(32, 6);
    e.writeUInt32LE(pngBuffers[i].length, 8);
    e.writeUInt32LE(offset, 12);
    offset += pngBuffers[i].length;
    entries.push(e);
  }
  return Buffer.concat([header, ...entries, ...pngBuffers]);
}

const p32 = makePng(32);
const p128 = makePng(128);
const p256 = makePng(256);
fs.writeFileSync(path.join(outDir, "32x32.png"), p32);
fs.writeFileSync(path.join(outDir, "128x128.png"), p128);
fs.writeFileSync(path.join(outDir, "128x128@2x.png"), p256);
fs.writeFileSync(path.join(outDir, "icon.png"), p256);
fs.writeFileSync(path.join(outDir, "icon.ico"), makeIco([p32, p128, p256], [32, 128, 256]));
console.log("Generated PulseRust icons in", outDir);
