#!/usr/bin/env node
'use strict';

// Smoke-tests helper.js generated configs directly against a compiled Xray binary
// using `xray run -test -c <file>`. Catches breaking schema removals (e.g. vnext/servers)
// before any release is published.

const fs = require('fs');
const os = require('os');
const path = require('path');
const vm = require('vm');
const { execFileSync } = require('child_process');

const xrayBin = process.argv[2];
if (!xrayBin || !fs.existsSync(xrayBin)) {
    console.error('Usage: node .github/scripts/test-helper-xray.js <xray-binary>');
    process.exit(1);
}

const webrootDir = path.resolve(__dirname, '../../app/src/main/assets/webroot');
const varsCode = fs.readFileSync(path.join(webrootDir, 'vars.js'), 'utf8');
const code = fs.readFileSync(path.join(webrootDir, 'helper.js'), 'utf8');

const { webcrypto } = require('crypto');

const sandbox = {
    console,
    window: {},
    crypto: webcrypto,
    URL,
    URLSearchParams,
    TextEncoder,
    TextDecoder,
    atob: (s) => Buffer.from(String(s), 'base64').toString('binary'),
    btoa: (s) => Buffer.from(String(s), 'binary').toString('base64'),
    setTimeout,
    clearTimeout,
};
vm.createContext(sandbox);
vm.runInContext(code, sandbox, { filename: 'helper.js' });
vm.runInContext(varsCode, sandbox, { filename: 'vars.js' });

if (typeof sandbox.convert_uri_to_xray_json !== 'function') {
    console.error('convert_uri_to_xray_json not found in helper.js');
    process.exit(1);
}

const vmessObj = {
    v: '2', ps: 'smoke', add: 'example.com', port: '443',
    id: '00000000-0000-0000-0000-000000000001', aid: '0', scy: 'auto',
    net: 'ws', type: 'none', host: 'example.com', path: '/ws', tls: 'tls', sni: 'example.com'
};
const vmessUri = 'vmess://' + Buffer.from(JSON.stringify(vmessObj)).toString('base64');
const ssUser = Buffer.from('aes-256-gcm:secretpass123456').toString('base64');

const cases = [
    {
        name: 'VLESS+TLS+Vision (tproxy)',
        uri: 'vless://00000000-0000-0000-0000-000000000001@example.com:443?encryption=none&security=tls&type=tcp&flow=xtls-rprx-vision&sni=example.com#smoke',
        settings: { rootEngine: 'tproxy', mux: true, sniffing: true }
    },
    {
        name: 'VLESS+XHTTP (tproxy)',
        uri: 'vless://00000000-0000-0000-0000-000000000001@example.com:443?encryption=none&security=tls&type=xhttp&path=/xh&host=example.com&sni=example.com#smoke',
        settings: { rootEngine: 'tproxy', sniffing: true }
    },
    {
        name: 'VMess+WS+TLS (tproxy)',
        uri: vmessUri,
        settings: { rootEngine: 'tproxy', mux: true, sniffing: true }
    },
    {
        name: 'Trojan+TLS (tproxy)',
        uri: 'trojan://secretpass@example.com:443?security=tls&type=tcp&sni=example.com#smoke',
        settings: { rootEngine: 'tproxy', sniffing: true }
    },
    {
        name: 'Shadowsocks (tproxy)',
        uri: `ss://${ssUser}@example.com:8388#smoke`,
        settings: { rootEngine: 'tproxy', sniffing: true }
    },
    {
        name: 'VLESS (bpf2socks)',
        uri: 'vless://00000000-0000-0000-0000-000000000001@example.com:443?encryption=none&security=tls&type=tcp&sni=example.com#smoke',
        settings: { rootEngine: 'bpf2socks', sniffing: true }
    },
    {
        name: 'SOCKS5 (tproxy)',
        uri: 'socks5://user:pass@127.0.0.1:1080#smoke',
        settings: { rootEngine: 'tproxy', sniffing: false }
    },
    {
        name: 'VLESS+TLS (tun schema)',
        uri: 'vless://00000000-0000-0000-0000-000000000001@example.com:443?encryption=none&security=tls&type=tcp&sni=example.com#smoke',
        settings: { rootEngine: 'tun', sniffing: true },
        replaceTun: true
    }
];

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'mv2r-xray-smoke-'));
let failed = 0;

try {
    for (const tc of cases) {
        const rawRes = sandbox.convert_uri_to_xray_json(tc.uri, tc.settings);
        if (!rawRes) {
            console.error(`[FAIL] ${tc.name}: helper.js returned empty`);
            failed++;
            continue;
        }
        let res;
        try {
            res = typeof rawRes === 'string' ? JSON.parse(rawRes) : rawRes;
        } catch (e) {
            console.error(`[FAIL] ${tc.name}: invalid JSON from helper.js: ${e.message}`);
            failed++;
            continue;
        }
        if (!res || res.error) {
            console.error(`[FAIL] ${tc.name}: helper.js error: ${res ? res.error : 'null'}`);
            failed++;
            continue;
        }
        if (tc.replaceTun && Array.isArray(res.inbounds)) {
            const tunIn = res.inbounds.find((i) => i && i.protocol === 'tun');
            if (!tunIn || !tunIn.settings || tunIn.settings.name !== 'xraytun0') {
                console.error(`[FAIL] ${tc.name}: missing valid tun inbound`);
                failed++;
                continue;
            }
            // xray run -test on CI runners has no /dev/net/tun fd; validate rest of config.
            res.inbounds = res.inbounds.filter((i) => i !== tunIn);
        }
        const cfgFile = path.join(tmpDir, tc.name.replace(/[^A-Za-z0-9_-]/g, '_') + '.json');
        fs.writeFileSync(cfgFile, JSON.stringify(res, null, 2));
        try {
            execFileSync(xrayBin, ['run', '-test', '-c', cfgFile], {
                stdio: ['ignore', 'pipe', 'pipe'],
                timeout: 15000,
                env: { ...process.env, XRAY_LOCATION_ASSET: path.resolve(__dirname, '../../module/bin') }
            });
            console.log(`[PASS] ${tc.name}`);
        } catch (err) {
            console.error(`[FAIL] ${tc.name}:`);
            if (err.stdout) console.error(String(err.stdout));
            if (err.stderr) console.error(String(err.stderr));
            failed++;
        }
    }
} finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
}

if (failed > 0) {
    console.error(`\nSmoke test failed: ${failed}/${cases.length} case(s) failed.`);
    process.exit(1);
}
console.log(`\nAll ${cases.length} Xray config smoke tests passed.`);
