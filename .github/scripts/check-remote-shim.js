'use strict';
const fs = require('fs');
const path = require('path');
const vm = require('vm');
const assert = require('assert');

const shimPath = path.join(__dirname, '..', '..', 'app', 'src', 'main', 'assets', 'webroot', 'remote-shim.js');
const shimCode = fs.readFileSync(shimPath, 'utf8');

const DATA = '/data/adb/magicv2ray';
const MOD = '/data/adb/modules/magicv2ray';

class MockXHR {
    constructor() {
        this.status = 200;
        this.responseText = '{}';
        this.headers = {};
        this.timeout = 0;
    }
    open(method, url, asyncFlag) {
        this.method = method;
        this.url = url;
        this.async = !!asyncFlag;
    }
    setRequestHeader(k, v) { this.headers[k] = v; }
    send() {
        if (this.url === '/api/session') {
            this.responseText = JSON.stringify({ csrf: 'test-csrf' });
        } else if (this.url === '/api/info') {
            this.responseText = JSON.stringify({
                ok: true, datadir: DATA, moddir: MOD, mode: 'root',
                stubdir: DATA + '/stubs', socks: '127.0.0.1:1080', version: '7.1.2', platform: 'android'
            });
        } else if (this.url === '/api/apps') {
            this.responseText = JSON.stringify({ ok: true, apps: [] });
        } else if (this.url.startsWith('/api/files/')) {
            this.responseText = JSON.stringify({ ok: true, exists: true, content: 'dummy' });
        } else if (this.url.startsWith('/api/log')) {
            this.responseText = JSON.stringify({ ok: true, text: 'line1\n' });
        } else if (this.url.startsWith('/api/proxy/status')) {
            this.responseText = JSON.stringify({ ok: true, code: 0, out: 'running\n' });
        } else {
            this.responseText = JSON.stringify({ ok: true, code: 0, out: '' });
        }
        if (this.async && typeof this.onload === 'function') {
            setImmediate(() => this.onload());
        }
    }
}

const sandbox = {
    window: {},
    document: {
        addEventListener: () => {},
        createElement: () => ({ style: {}, appendChild: () => {}, addEventListener: () => {} }),
        body: { appendChild: () => {} },
        querySelector: () => null
    },
    navigator: { language: 'en', clipboard: { writeText: async () => {}, readText: async () => '' } },
    location: { replace: () => {} },
    sessionStorage: { getItem: () => 'test-csrf', setItem: () => {}, removeItem: () => {} },
    localStorage: { getItem: () => '', setItem: () => {} },
    HTMLImageElement: function () {},
    XMLHttpRequest: MockXHR,
    setTimeout,
    setImmediate
};
sandbox.window = sandbox;

vm.runInNewContext(shimCode, sandbox);
assert(sandbox.window.ksu && typeof sandbox.window.ksu.exec === 'function', 'ksu.exec missing');

const commands = [
    `${MOD}/bin/xhuskydg_helper proxy_control log_read 200`,
    `${MOD}/bin/xhuskydg_helper proxy_control log_read_since 1:10 200`,
    `${MOD}/bin/xhuskydg_helper proxy_control log_flush`,
    `${MOD}/bin/xhuskydg_helper proxy_control status`,
    `${MOD}/bin/xhuskydg_helper proxy_control start`,
    `cat '${DATA}/profiles.base64' 2>/dev/null || echo ''`,
    `cat '${DATA}/autocheck_meta.tsv' 2>/dev/null || echo ''`,
    `rm -f '${DATA}/autocheck_sublist.txt' '${DATA}/autocheck_meta.tsv'`,
    `[ -f '${DATA}/pending_sublist.txt' ] && mv -f '${DATA}/pending_sublist.txt' '${DATA}/pending_sublist.txt.processing' && cat '${DATA}/pending_sublist.txt.processing'`,
    `[ -f '${DATA}/pending_userinfo.txt' ] && mv -f '${DATA}/pending_userinfo.txt' '${DATA}/pending_userinfo.txt.processing' && cat '${DATA}/pending_userinfo.txt.processing'`,
    `rm -f '${DATA}/pending_userinfo.txt.processing'`,
    `timeout 5 '${MOD}/bin/xhuskydg_helper' tcping '1.1.1.1' 443 1500 2>/dev/null`,
    `ip -o addr show 2>/dev/null`
];

let pending = commands.length;
commands.forEach((cmd, idx) => {
    const cbName = '__cb_' + idx;
    sandbox.window[cbName] = (code, out, err) => {
        assert.notStrictEqual(code, 126, `Command hit NOPE (126): ${cmd} (err=${err})`);
        if (--pending === 0) {
            console.log(`check-remote-shim: ${commands.length} command shapes OK`);
        }
    };
    sandbox.window.ksu.exec(cmd, '{}', cbName);
});
