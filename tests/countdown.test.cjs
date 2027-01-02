const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const sandbox = {};
vm.runInNewContext(fs.readFileSync(path.join(__dirname, '../src/countdown.js'), 'utf8'), sandbox);
const { countdownText } = sandbox;

const MINUTE = 60000;
const HOUR = 60 * MINUTE;
const DAY = 24 * HOUR;

test('only the units that are not zero are shown', () => {
    assert.equal(countdownText(2 * DAY + 3 * HOUR + 5 * MINUTE), '2d 3h 5m');
    assert.equal(countdownText(7 * DAY), '7d');
    assert.equal(countdownText(DAY + 5 * MINUTE), '1d 5m');
    assert.equal(countdownText(3 * HOUR), '3h');
    assert.equal(countdownText(3 * MINUTE), '3m');
});

test('a part minute counts as a whole one and the last minute counts in seconds', () => {
    assert.equal(countdownText(MINUTE + 1000), '2m');
    assert.equal(countdownText(HOUR - 1000), '1h');
    assert.equal(countdownText(MINUTE), '1m');
    assert.equal(countdownText(59000), '59s');
    assert.equal(countdownText(0), '0s');
});

test('every page with a delay countdown loads the formatter first', () => {
    for (const [page, script] of [['delaySettings', 'delaySettings.js'], ['dashboard', 'dashboard.js'], ['confirmDialog', 'confirmModal.js']]) {
        const html = fs.readFileSync(path.join(__dirname, `../src/${page}.html`), 'utf8');
        const formatter = html.indexOf('countdown.js');
        assert.ok(formatter > -1 && formatter < html.indexOf(script), page);
    }
});
