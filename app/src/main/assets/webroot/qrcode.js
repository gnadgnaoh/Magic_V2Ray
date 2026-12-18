// Minimal dependency-free QR Code generator (Byte mode, ECC Level L/M, versions 1-40)
// Lazy-loaded on demand by main.js when "Show QR" or "Import QR" is used.
(function (global) {
    'use strict';

    var EXP = new Uint8Array(512), LOG = new Uint8Array(256);
    for (var i = 0, v = 1; i < 255; i++) {
        EXP[i] = v; EXP[i + 255] = v; LOG[v] = i;
        v = (v << 1) ^ (v & 0x80 ? 0x11d : 0);
    }
    function gfMul(a, b) { return (a === 0 || b === 0) ? 0 : EXP[LOG[a] + LOG[b]]; }
    function polyMul(a, b) {
        var out = new Uint8Array(a.length + b.length - 1);
        for (var i = 0; i < a.length; i++)
            for (var j = 0; j < b.length; j++) out[i + j] ^= gfMul(a[i], b[j]);
        return out;
    }
    function rsGen(deg) {
        var g = new Uint8Array([1]);
        for (var i = 0; i < deg; i++) g = polyMul(g, new Uint8Array([1, EXP[i]]));
        return g;
    }
    function rsRem(data, ecLen) {
        var gen = rsGen(ecLen);
        var buf = new Uint8Array(data.length + ecLen);
        buf.set(data);
        for (var i = 0; i < data.length; i++) {
            var coef = buf[i];
            if (coef !== 0) for (var j = 0; j < gen.length; j++) buf[i + j] ^= gfMul(gen[j], coef);
        }
        return buf.slice(data.length);
    }

    // ECC Level L capacity & block table for versions 1..40: [totalCodewords, ecPerBlock, g1Blocks, g1Data, g2Blocks, g2Data]
    var VER_L = [
        null,
        [26,7,1,19,0,0],[44,10,1,34,0,0],[70,15,1,55,0,0],[100,20,1,80,0,0],
        [134,26,1,108,0,0],[172,18,2,68,0,0],[196,20,2,78,0,0],[242,24,2,97,0,0],
        [292,30,2,116,0,0],[346,18,2,68,2,69],[404,20,4,81,0,0],[466,24,2,92,2,93],
        [532,26,4,107,0,0],[581,30,3,115,1,116],[655,22,5,87,1,88],[733,24,5,98,1,99],
        [815,28,1,107,5,108],[901,30,5,120,1,121],[991,28,3,113,4,114],[1085,28,3,107,5,108],
        [1156,28,4,116,4,117],[1258,28,2,111,7,112],[1364,30,4,121,5,122],[1474,30,6,117,4,118],
        [1588,26,8,106,4,107],[1706,28,10,114,2,115],[1828,30,8,122,4,123],[1921,30,3,117,10,118],
        [2051,30,7,116,7,117],[2185,30,5,115,10,116],[2323,30,13,115,3,116],[2465,30,17,115,0,0],
        [2611,30,17,115,1,116],[2761,30,13,115,6,116],[2915,30,12,121,7,122],[3073,30,6,121,14,122],
        [3235,30,17,122,4,123],[3401,30,4,122,18,123],[3571,30,20,117,4,118],[3745,30,19,118,6,119]
    ];

    var ALIGN_POS = [
        null, [], [6,18],[6,22],[6,26],[6,30],[6,34],[6,22,38],[6,24,42],[6,26,46],[6,28,50],
        [6,30,54],[6,32,58],[6,34,62],[6,26,46,66],[6,26,48,70],[6,26,50,74],[6,30,54,78],
        [6,30,56,82],[6,30,58,86],[6,34,62,90],[6,28,50,72,94],[6,26,50,74,98],
        [6,30,54,78,102],[6,28,54,80,106],[6,32,58,84,110],[6,30,58,86,114],[6,34,62,90,118],
        [6,26,50,74,98,122],[6,30,54,78,102,126],[6,26,52,78,104,130],[6,30,56,82,108,134],
        [6,34,60,86,112,138],[6,30,58,86,114,142],[6,34,62,90,118,146],[6,30,54,78,102,126,150],
        [6,24,50,76,102,128,154],[6,28,54,80,106,132,158],[6,32,58,84,110,136,162],
        [6,26,54,82,110,138,166],[6,30,58,86,114,142,170]
    ];

    function bch15(d) {
        var c = d << 10;
        for (var i = 4; i >= 0; i--) if (c & (1 << (i + 10))) c ^= (0x537 << i);
        return ((d << 10) | c) ^ 0x5412;
    }
    function bch18(d) {
        var c = d << 12;
        for (var i = 5; i >= 0; i--) if (c & (1 << (i + 12))) c ^= (0x1f25 << i);
        return (d << 12) | c;
    }

    function utf8Bytes(str) {
        if (typeof TextEncoder !== 'undefined') return new TextEncoder().encode(str);
        var s = unescape(encodeURIComponent(str));
        var a = new Uint8Array(s.length);
        for (var i = 0; i < s.length; i++) a[i] = s.charCodeAt(i);
        return a;
    }

    function encodeMatrix(text) {
        var bytes = utf8Bytes(text);
        var ver = 1;
        for (; ver <= 40; ver++) {
            var row = VER_L[ver];
            var dataBytes = row[2] * row[3] + row[4] * row[5];
            var overheadBits = 4 + (ver <= 9 ? 8 : 16);
            if (bytes.length * 8 + overheadBits <= dataBytes * 8) break;
        }
        if (ver > 40) throw new Error('Text too long for QR code');

        var spec = VER_L[ver];
        var totalData = spec[2] * spec[3] + spec[4] * spec[5];
        var bits = [];
        var pushBits = function (val, len) {
            for (var i = len - 1; i >= 0; i--) bits.push((val >>> i) & 1);
        };
        pushBits(4, 4); // Byte mode
        pushBits(bytes.length, ver <= 9 ? 8 : 16);
        for (var i = 0; i < bytes.length; i++) pushBits(bytes[i], 8);
        var rem = totalData * 8 - bits.length;
        pushBits(0, Math.min(4, rem));
        while (bits.length % 8 !== 0) bits.push(0);
        var pad = [0xec, 0x11], pi = 0;
        while (bits.length < totalData * 8) { pushBits(pad[pi], 8); pi ^= 1; }

        var codewords = new Uint8Array(totalData);
        for (var i = 0; i < totalData; i++) {
            var b = 0;
            for (var j = 0; j < 8; j++) b = (b << 1) | bits[i * 8 + j];
            codewords[i] = b;
        }

        var blocks = [], ecs = [], off = 0;
        for (var g = 0; g < 2; g++) {
            var cnt = g === 0 ? spec[2] : spec[4];
            var dlen = g === 0 ? spec[3] : spec[5];
            for (var k = 0; k < cnt; k++) {
                var blk = codewords.slice(off, off + dlen);
                off += dlen;
                blocks.push(blk);
                ecs.push(rsRem(blk, spec[1]));
            }
        }
        var interleaved = [];
        var maxD = Math.max(spec[3], spec[5]);
        for (var i = 0; i < maxD; i++)
            for (var b = 0; b < blocks.length; b++) if (i < blocks[b].length) interleaved.push(blocks[b][i]);
        for (var i = 0; i < spec[1]; i++)
            for (var b = 0; b < ecs.length; b++) interleaved.push(ecs[b][i]);

        var size = ver * 4 + 17;
        var grid = [], isFunc = [];
        for (var r = 0; r < size; r++) {
            grid.push(new Uint8Array(size));
            isFunc.push(new Uint8Array(size));
        }
        var setFn = function (r, c, v) { grid[r][c] = v ? 1 : 0; isFunc[r][c] = 1; };
        var drawFinder = function (tr, tc) {
            for (var dr = -1; dr <= 7; dr++) {
                for (var dc = -1; dc <= 7; dc++) {
                    var rr = tr + dr, cc = tc + dc;
                    if (rr < 0 || rr >= size || cc < 0 || cc >= size) continue;
                    var on = (dr >= 0 && dr <= 6 && (dc === 0 || dc === 6)) ||
                             (dc >= 0 && dc <= 6 && (dr === 0 || dr === 6)) ||
                             (dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4);
                    setFn(rr, cc, on ? 1 : 0);
                }
            }
        };
        drawFinder(0, 0);
        drawFinder(0, size - 7);
        drawFinder(size - 7, 0);

        for (var i = 8; i < size - 8; i++) {
            if (!isFunc[6][i]) setFn(6, i, i % 2 === 0 ? 1 : 0);
            if (!isFunc[i][6]) setFn(i, 6, i % 2 === 0 ? 1 : 0);
        }
        setFn(size - 8, 8, 1);

        var ap = ALIGN_POS[ver];
        for (var i = 0; i < ap.length; i++) {
            for (var j = 0; j < ap.length; j++) {
                var cr = ap[i], cc = ap[j];
                if (isFunc[cr][cc]) continue;
                for (var dr = -2; dr <= 2; dr++) {
                    for (var dc = -2; dc <= 2; dc++) {
                        var on = Math.abs(dr) === 2 || Math.abs(dc) === 2 || (dr === 0 && dc === 0);
                        setFn(cr + dr, cc + dc, on ? 1 : 0);
                    }
                }
            }
        }

        // Reserve format + version info cells
        for (var i = 0; i <= 8; i++) {
            if (!isFunc[8][i]) isFunc[8][i] = 1;
            if (!isFunc[i][8]) isFunc[i][8] = 1;
        }
        for (var i = size - 8; i < size; i++) { isFunc[8][i] = 1; isFunc[i][8] = 1; }
        if (ver >= 7) {
            var vb = bch18(ver);
            for (var i = 0; i < 18; i++) {
                var bit = (vb >>> i) & 1;
                var a = Math.floor(i / 3), b = i % 3;
                setFn(size - 11 + b, a, bit);
                setFn(a, size - 11 + b, bit);
            }
        }

        // Place data bits
        var bitIdx = 0, totalBits = interleaved.length * 8;
        var dir = -1, col = size - 1;
        while (col > 0) {
            if (col === 6) col--;
            for (var r = (dir < 0 ? size - 1 : 0); dir < 0 ? r >= 0 : r < size; r += dir) {
                for (var dx = 0; dx < 2; dx++) {
                    var c = col - dx;
                    if (!isFunc[r][c]) {
                        var bit = bitIdx < totalBits ? ((interleaved[bitIdx >>> 3] >>> (7 - (bitIdx & 7))) & 1) : 0;
                        grid[r][c] = bit;
                        bitIdx++;
                    }
                }
            }
            dir = -dir;
            col -= 2;
        }

        // Pick best mask (0..7)
        var maskFn = [
            function (r, c) { return (r + c) % 2 === 0; },
            function (r) { return r % 2 === 0; },
            function (r, c) { return c % 3 === 0; },
            function (r, c) { return (r + c) % 3 === 0; },
            function (r, c) { return (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0; },
            function (r, c) { return ((r * c) % 2) + ((r * c) % 3) === 0; },
            function (r, c) { return (((r * c) % 2) + ((r * c) % 3)) % 2 === 0; },
            function (r, c) { return (((r + c) % 2) + ((r * c) % 3)) % 2 === 0; }
        ];
        var bestMask = 0, bestScore = 1e9;
        for (var m = 0; m < 8; m++) {
            var fn = maskFn[m];
            var score = 0;
            for (var r = 0; r < size; r++) {
                var run = 1, prev = -1;
                for (var c = 0; c < size; c++) {
                    var val = grid[r][c] ^ (!isFunc[r][c] && fn(r, c) ? 1 : 0);
                    if (val === prev) { run++; if (run === 5) score += 3; else if (run > 5) score++; }
                    else { prev = val; run = 1; }
                }
            }
            for (var c = 0; c < size; c++) {
                var run = 1, prev = -1;
                for (var r = 0; r < size; r++) {
                    var val = grid[r][c] ^ (!isFunc[r][c] && fn(r, c) ? 1 : 0);
                    if (val === prev) { run++; if (run === 5) score += 3; else if (run > 5) score++; }
                    else { prev = val; run = 1; }
                }
            }
            if (score < bestScore) { bestScore = score; bestMask = m; }
        }

        var bfn = maskFn[bestMask];
        for (var r = 0; r < size; r++)
            for (var c = 0; c < size; c++)
                if (!isFunc[r][c] && bfn(r, c)) grid[r][c] ^= 1;

        var fmt = bch15((1 << 3) | bestMask); // ECC L = 01
        for (var i = 0; i <= 5; i++) setFn(8, i, (fmt >>> i) & 1);
        setFn(8, 7, (fmt >>> 6) & 1);
        setFn(8, 8, (fmt >>> 7) & 1);
        setFn(7, 8, (fmt >>> 8) & 1);
        for (var i = 9; i < 15; i++) setFn(14 - i, 8, (fmt >>> i) & 1);
        for (var i = 0; i < 8; i++) setFn(size - 1 - i, 8, (fmt >>> i) & 1);
        for (var i = 8; i < 15; i++) setFn(8, size - 15 + i, (fmt >>> i) & 1);

        return grid;
    }

    function toSvg(text, pxSize) {
        var grid = encodeMatrix(text);
        var n = grid.length, q = 2, total = n + q * 2;
        var d = '';
        for (var r = 0; r < n; r++) {
            for (var c = 0; c < n; c++) {
                if (grid[r][c]) d += 'M' + (c + q) + ',' + (r + q) + 'h1v1h-1z';
            }
        }
        var sz = pxSize || 240;
        return '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ' + total + ' ' + total +
            '" width="' + sz + '" height="' + sz + '" shape-rendering="crispEdges">' +
            '<rect width="' + total + '" height="' + total + '" fill="#fff"/>' +
            '<path d="' + d + '" fill="#000"/></svg>';
    }

    global.MVQr = { encodeMatrix: encodeMatrix, toSvg: toSvg };
})(typeof window !== 'undefined' ? window : globalThis);
