const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const calls = [];
const ids = {};
const element = id => ids[id] || (ids[id] = { hidden: false, addEventListener() {} });
const document = { hidden: false, getElementById: element, querySelectorAll: () => [], addEventListener() {} };
const sandbox = vm.createContext({
    URLSearchParams,
    window: {
        location: { search: '' },
        __TAURI__: {
            tauri: { invoke: async (command, args) => { if (command === 'watch_mentee') calls.push(args.uid); } },
            event: { listen() {} },
        },
    },
    document,
});
for (const file of ['settingKeys.js', 'dashboard.js']) {
    vm.runInContext(fs.readFileSync(path.join(__dirname, '../src', file), 'utf8'), sandbox);
}
const run = code => vm.runInContext(code, sandbox);

test('a mentee is listened to only while their screen can be seen', async () => {
    run("openMentee = 'sam'; watchOpenMentee(); watchOpenMentee();");
    document.hidden = true;
    run('watchOpenMentee();');
    document.hidden = false;
    run('watchOpenMentee();');
    element('view-mentees').hidden = true;
    run('watchOpenMentee();');
    element('view-mentees').hidden = false;
    run('watchOpenMentee(); closeMentee();');
    await new Promise(resolve => setImmediate(resolve));

    assert.deepEqual(calls, ['sam', null, 'sam', null, 'sam', null]);
});
