// Draws the extension icon at build time, so no binary image has to be checked in.

import { crc32, deflateSync } from "node:zlib";

export const ICON_SIZES = [16, 32, 48, 128] as const;

const SAMPLES = 4;
const COLOR = [11, 87, 208] as const;

/** A ring with a dot, in coordinates from -1 to 1. */
function isInside(x: number, y: number): boolean {
  const radius = Math.hypot(x, y);
  return radius < 0.3 || (radius > 0.6 && radius < 0.95);
}

function chunk(type: string, data: Uint8Array): Buffer {
  const body = Buffer.concat([Buffer.from(type, "latin1"), data]);
  const frame = Buffer.alloc(body.length + 8);
  frame.writeUInt32BE(data.length, 0);
  body.copy(frame, 4);
  frame.writeUInt32BE(crc32(body), body.length + 4);
  return frame;
}

/** Encode a square RGBA icon as PNG. */
export function renderIcon(size: number): Buffer {
  const rowBytes = 1 + size * 4;
  const pixels = Buffer.alloc(rowBytes * size);
  for (let row = 0; row < size; row += 1) {
    for (let column = 0; column < size; column += 1) {
      let covered = 0;
      for (let sample = 0; sample < SAMPLES * SAMPLES; sample += 1) {
        const x = column + ((sample % SAMPLES) + 0.5) / SAMPLES;
        const y = row + (Math.floor(sample / SAMPLES) + 0.5) / SAMPLES;
        covered += isInside((2 * x) / size - 1, (2 * y) / size - 1) ? 1 : 0;
      }
      const alpha = Math.round((255 * covered) / (SAMPLES * SAMPLES));
      pixels.set([...COLOR, alpha], row * rowBytes + 1 + column * 4);
    }
  }
  const header = Buffer.alloc(13);
  header.writeUInt32BE(size, 0);
  header.writeUInt32BE(size, 4);
  // Bit depth 8, color type 6 (RGBA); the remaining fields stay at their only valid value, 0.
  header.set([8, 6], 8);
  return Buffer.concat([
    Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
    chunk("IHDR", header),
    chunk("IDAT", deflateSync(pixels, { level: 9 })),
    chunk("IEND", Buffer.alloc(0)),
  ]);
}
