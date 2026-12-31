const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const sandbox = {
    window: { __TAURI__: { event: {}, tauri: {} } },
    document: { addEventListener() {} },
};
vm.runInNewContext(fs.readFileSync(path.join(__dirname, '../src/overlayWindow.js'), 'utf8'), sandbox);
const { formatAppName, vpnBrowserWarning, vpnRemovalOffer } = sandbox;

test('the VPN extension warning names the browser', () => {
    for (const [exe, name] of [['chrome.exe', 'Google Chrome'], ['msedge.exe', 'Microsoft Edge'], ['brave.exe', 'Brave']]) {
        const browser = formatAppName(name, exe);
        assert.equal(browser, name);
        assert.equal(formatAppName('', exe), name);
        assert.equal(vpnBrowserWarning(browser),
            `We noticed ${name} running with a VPN extension. For your safety, please close ${name} to allow this overlay to close automatically.`);
        assert.equal(vpnRemovalOffer(browser), ` Or remove the VPN extensions from ${name}, which also closes it.`);
    }
});
