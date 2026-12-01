/* Zero-dependency client-side QR Code SVG renderer (Byte mode, EC Level M, Versions 1..10) */
(function (global) {
  'use strict';

  const EXP = new Uint8Array(512);
  const LOG = new Uint8Array(256);
  (() => {
    let x = 1;
    for (let i = 0; i < 255; i++) {
      EXP[i] = x;
      LOG[x] = i;
      x <<= 1;
      if (x & 0x100) x ^= 0x11d;
    }
    for (let i = 255; i < 512; i++) EXP[i] = EXP[i - 255];
  })();

  const gfMul = (a, b) => (a === 0 || b === 0 ? 0 : EXP[LOG[a] + LOG[b]]);

  function rsGenerator(degree) {
    let poly = [1];
    for (let i = 0; i < degree; i++) {
      const next = new Array(poly.length + 1).fill(0);
      const factor = EXP[i];
      for (let j = 0; j < poly.length; j++) {
        next[j] ^= poly[j];
        next[j + 1] ^= gfMul(poly[j], factor);
      }
      poly = next;
    }
    return poly;
  }

  function rsRemainder(data, ecLen) {
    const gen = rsGenerator(ecLen);
    const buf = data.concat(new Array(ecLen).fill(0));
    for (let i = 0; i < data.length; i++) {
      const coef = buf[i];
      if (coef !== 0) {
        for (let j = 1; j < gen.length; j++) {
          buf[i + j] ^= gfMul(gen[j], coef);
        }
      }
    }
    return buf.slice(data.length);
  }

  // Version tables for EC Level M: [totalCodewords, ecPerBlock, g1Blocks, g1Data, g2Blocks, g2Data, alignCenters]
  const VERSIONS = {
    1:  [26,  10, 1, 16, 0, 0, []],
    2:  [44,  16, 1, 28, 0, 0, [6, 18]],
    3:  [70,  26, 1, 44, 0, 0, [6, 22]],
    4:  [100, 18, 2, 32, 0, 0, [6, 26]],
    5:  [134, 24, 2, 43, 0, 0, [6, 30]],
    6:  [172, 16, 4, 27, 0, 0, [6, 34]],
    7:  [196, 18, 4, 31, 0, 0, [6, 22, 38]],
    8:  [242, 22, 2, 38, 2, 39, [6, 24, 42]],
    9:  [292, 22, 3, 36, 2, 37, [6, 26, 46]],
    10: [346, 26, 4, 43, 1, 44, [6, 28, 50]]
  };

  function chooseVersion(byteLen) {
    for (let v = 1; v <= 10; v++) {
      const [, , g1b, g1d, g2b, g2d] = VERSIONS[v];
      const capBits = (g1b * g1d + g2b * g2d) * 8;
      const needed = 4 + (v >= 10 ? 16 : 8) + byteLen * 8;
      if (needed <= capBits) return v;
    }
    throw new Error('QR payload too long');
  }

  function encodeData(text) {
    const bytes = Array.from(new TextEncoder().encode(text));
    const version = chooseVersion(bytes.length);
    const [, ecPerBlock, g1b, g1d, g2b, g2d] = VERSIONS[version];
    const totalData = g1b * g1d + g2b * g2d;

    const bits = [];
    const pushBits = (val, len) => {
      for (let i = len - 1; i >= 0; i--) bits.push((val >>> i) & 1);
    };
    pushBits(0b0100, 4); // Byte mode
    pushBits(bytes.length, version >= 10 ? 16 : 8);
    bytes.forEach((b) => pushBits(b, 8));

    const maxBits = totalData * 8;
    const termLen = Math.min(4, maxBits - bits.length);
    pushBits(0, termLen);
    while (bits.length % 8 !== 0) bits.push(0);

    const dataBytes = [];
    for (let i = 0; i < bits.length; i += 8) {
      let b = 0;
      for (let j = 0; j < 8; j++) b = (b << 1) | bits[i + j];
      dataBytes.push(b);
    }
    const pads = [0xec, 0x11];
    let p = 0;
    while (dataBytes.length < totalData) {
      dataBytes.push(pads[p++ % 2]);
    }

    const dataBlocks = [];
    const ecBlocks = [];
    let offset = 0;
    for (let i = 0; i < g1b; i++) {
      const blk = dataBytes.slice(offset, offset + g1d);
      offset += g1d;
      dataBlocks.push(blk);
      ecBlocks.push(rsRemainder(blk, ecPerBlock));
    }
    for (let i = 0; i < g2b; i++) {
      const blk = dataBytes.slice(offset, offset + g2d);
      offset += g2d;
      dataBlocks.push(blk);
      ecBlocks.push(rsRemainder(blk, ecPerBlock));
    }

    const codewords = [];
    const maxD = Math.max(g1d, g2d);
    for (let i = 0; i < maxD; i++) {
      for (const blk of dataBlocks) if (i < blk.length) codewords.push(blk[i]);
    }
    for (let i = 0; i < ecPerBlock; i++) {
      for (const blk of ecBlocks) codewords.push(blk[i]);
    }
    return { version, codewords };
  }

  function buildMatrix(version, codewords) {
    const size = version * 4 + 17;
    const grid = Array.from({ length: size }, () => new Int8Array(size).fill(-1));
    const fixed = Array.from({ length: size }, () => new Uint8Array(size));

    const setMod = (r, c, val, isFixed = true) => {
      if (r < 0 || c < 0 || r >= size || c >= size) return;
      grid[r][c] = val ? 1 : 0;
      if (isFixed) fixed[r][c] = 1;
    };

    const drawFinder = (top, left) => {
      for (let r = -1; r <= 7; r++) {
        for (let c = -1; c <= 7; c++) {
          const rr = top + r, cc = left + c;
          if (rr < 0 || cc < 0 || rr >= size || cc >= size) continue;
          const inside = r >= 0 && r <= 6 && c >= 0 && c <= 6;
          const dark = inside && (r === 0 || r === 6 || c === 0 || c === 6 || (r >= 2 && r <= 4 && c >= 2 && c <= 4));
          setMod(rr, cc, dark ? 1 : 0, true);
        }
      }
    };

    drawFinder(0, 0);
    drawFinder(0, size - 7);
    drawFinder(size - 7, 0);

    for (let i = 8; i < size - 8; i++) {
      const v = i % 2 === 0 ? 1 : 0;
      if (!fixed[6][i]) setMod(6, i, v, true);
      if (!fixed[i][6]) setMod(i, 6, v, true);
    }

    const centers = VERSIONS[version][6];
    for (const r of centers) {
      for (const c of centers) {
        if (fixed[r][c]) continue;
        for (let dr = -2; dr <= 2; dr++) {
          for (let dc = -2; dc <= 2; dc++) {
            const dark = Math.max(Math.abs(dr), Math.abs(dc)) !== 1;
            setMod(r + dr, c + dc, dark ? 1 : 0, true);
          }
        }
      }
    }

    setMod(size - 8, 8, 1, true); // Dark module
    for (let i = 0; i < 9; i++) {
      if (!fixed[8][i]) fixed[8][i] = 1;
      if (!fixed[i][8]) fixed[i][8] = 1;
      if (i < 8) {
        fixed[8][size - 1 - i] = 1;
        fixed[size - 1 - i][8] = 1;
      }
    }

    if (version >= 7) {
      let rem = version;
      for (let i = 0; i < 6; i++) rem = (rem << 1) ^ ((rem >>> 11) * 0x1f25); // dummy placeholder, compute BCH
      const bch = (() => {
        let d = version << 12;
        for (let i = 17; i >= 12; i--) if ((d >>> i) & 1) d ^= 0x1f25 << (i - 12);
        return (version << 12) | d;
      })();
      for (let i = 0; i < 18; i++) {
        const bit = (bch >>> i) & 1;
        const a = Math.floor(i / 3), b = (i % 3) + size - 11;
        setMod(a, b, bit, true);
        setMod(b, a, bit, true);
      }
    }

    // Place data bits
    const bitStream = [];
    for (const cw of codewords) {
      for (let i = 7; i >= 0; i--) bitStream.push((cw >>> i) & 1);
    }
    let idx = 0;
    let upward = true;
    for (let right = size - 1; right >= 1; right -= 2) {
      if (right === 6) right = 5;
      for (let step = 0; step < size; step++) {
        const r = upward ? size - 1 - step : step;
        for (let dx = 0; dx < 2; dx++) {
          const c = right - dx;
          if (!fixed[r][c]) {
            grid[r][c] = idx < bitStream.length ? bitStream[idx++] : 0;
          }
        }
      }
      upward = !upward;
    }

    const masks = [
      (r, c) => (r + c) % 2 === 0,
      (r) => r % 2 === 0,
      (r, c) => c % 3 === 0,
      (r, c) => (r + c) % 3 === 0,
      (r, c) => (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0,
      (r, c) => ((r * c) % 2) + ((r * c) % 3) === 0,
      (r, c) => (((r * c) % 2) + ((r * c) % 3)) % 2 === 0,
      (r, c) => (((r + c) % 2) + ((r * c) % 3)) % 2 === 0
    ];

    const formatBits = (maskId) => {
      const data = (0b00 << 3) | maskId; // EC M = 00
      let d = data << 10;
      for (let i = 14; i >= 10; i--) if ((d >>> i) & 1) d ^= 0x537 << (i - 10);
      return ((data << 10) | d) ^ 0x5412;
    };

    let bestGrid = null;
    let bestScore = Infinity;

    for (let m = 0; m < 8; m++) {
      const candidate = grid.map((row) => Int8Array.from(row));
      const fn = masks[m];
      for (let r = 0; r < size; r++) {
        for (let c = 0; c < size; c++) {
          if (!fixed[r][c] && fn(r, c)) candidate[r][c] ^= 1;
        }
      }
      const fmt = formatBits(m);
      for (let i = 0; i < 15; i++) {
        const bit = (fmt >>> i) & 1;
        if (i < 6) candidate[8][i] = bit;
        else if (i < 8) candidate[8][i + 1] = bit;
        else candidate[8][size - 15 + i] = bit;

        if (i < 8) candidate[size - 1 - i][8] = bit;
        else if (i < 9) candidate[15 - i][8] = bit;
        else candidate[14 - i][8] = bit;
      }

      // Evaluate penalty
      let score = 0;
      for (let r = 0; r < size; r++) {
        let run = 1;
        for (let c = 1; c < size; c++) {
          if (candidate[r][c] === candidate[r][c - 1]) {
            run++;
            if (run === 5) score += 3;
            else if (run > 5) score += 1;
          } else run = 1;
        }
      }
      for (let c = 0; c < size; c++) {
        let run = 1;
        for (let r = 1; r < size; r++) {
          if (candidate[r][c] === candidate[r - 1][c]) {
            run++;
            if (run === 5) score += 3;
            else if (run > 5) score += 1;
          } else run = 1;
        }
      }
      if (score < bestScore) {
        bestScore = score;
        bestGrid = candidate;
      }
    }

    return bestGrid;
  }

  function renderSvg(text, px = 192) {
    const { version, codewords } = encodeData(text);
    const matrix = buildMatrix(version, codewords);
    const n = matrix.length;
    const quiet = 3;
    const total = n + quiet * 2;
    let paths = '';
    for (let r = 0; r < n; r++) {
      for (let c = 0; c < n; c++) {
        if (matrix[r][c]) {
          paths += `M${c + quiet},${r + quiet}h1v1h-1z`;
        }
      }
    }
    return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${total} ${total}" width="${px}" height="${px}" role="img" aria-label="Authenticator QR Code" shape-rendering="crispEdges"><rect width="${total}" height="${total}" fill="#ffffff"/><path d="${paths}" fill="#111b19"/></svg>`;
  }

  global.KeyNestQR = { renderSvg };
})(window);
