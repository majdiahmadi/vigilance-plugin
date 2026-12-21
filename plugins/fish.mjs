import { deflateSync } from 'node:zlib';

const shape = {
  high: ['......ooo.....','.....ogyyo....','o...oyyyyyoo..','oo.oyybbyyyo..','ooyyyyybyyyyoo',
         'oo.oyyyyoyyo..','o...oyoyyoo...','.....oooo.....'],
  critical: ['.....rrrr.....','....rcccrr....','...rccccccr...','r..rcbbcbbcr..','rrrrccbcbbcrc.',
             'r.rcccccccrccr','..rcccrrrcrrr.','...rcccccrr...','....rrrrr.....'],
};
const colors = {o:'b76c33',y:'ffc16c',g:'ffe3aa',b:'241d29',r:'a94d54',c:'ff8a7c'};
function chunk(name, bytes) {
  const data = Buffer.concat([Buffer.from(name), bytes]);
  let crc = 0xffffffff;
  for (const byte of data) {
    crc ^= byte;
    for (let bit = 0; bit < 8; bit++) crc = (crc >>> 1) ^ (crc & 1 ? 0xedb88320 : 0);
  }
  const size = Buffer.alloc(4);
  size.writeUInt32BE(bytes.length);
  const checksum = Buffer.alloc(4);
  checksum.writeUInt32BE((crc ^ 0xffffffff) >>> 0);
  return Buffer.concat([size, data, checksum]);
}
function image(sprite, vertical) {
  const width = 64;
  const height = 42;
  const pixels = Buffer.alloc(height * (1 + width * 4));
  for (const [y, row] of sprite.entries()) {
    for (const [x, cell] of [...row].entries()) {
      const color = colors[cell];
      if (!color) continue;
      for (let sy = 0; sy < 4; sy++) {
        for (let sx = 0; sx < 4; sx++) {
          const offset = (y * 4 + vertical + sy) * (1 + width * 4) + 1 + (x * 4 + 4 + sx) * 4;
          Buffer.from(color + 'ff','hex').copy(pixels, offset);
        }
      }
    }
  }
  const header = Buffer.alloc(13);
  header.writeUInt32BE(width);
  header.writeUInt32BE(height, 4);
  header[8] = 8;
  header[9] = 6;
  return Buffer.concat([
    Buffer.from('89504e470d0a1a0a','hex'),
    chunk('IHDR', header),
    chunk('IDAT', deflateSync(pixels)),
    chunk('IEND', Buffer.alloc(0)),
  ]).toString('base64');
}
export function frameModule() {
  return Object.entries(shape).map(([name,sprite]) =>
    'export const '+name+'Frames = '+JSON.stringify([2,4,6,4].map(y => image(sprite,y)))+';'
  ).join('\n');
}
