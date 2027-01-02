const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const read = name => fs.readFileSync(path.join(__dirname, '../src', name), 'utf8');

test('every dialog window is filled with its own colour, with no white edge', () => {
    for (const page of ['confirmDialog.html', 'closeNotice.html']) {
        const rule = read(page).match(/(?:^|\n)\s*body\s*\{([^}]*)\}/);
        assert.ok(rule, `${page} has no body rule`);
        assert.match(rule[1], /margin:\s*0;/, page);
        assert.match(rule[1], /background-color:\s*#0047AB;/, page);
    }
});
