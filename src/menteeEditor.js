const MENTEE_WAIT_MS = 10000;
const menteeDelays = [0, 180000, 3600000, 21600000, 43200000, 86400000];
const menteeOverlayTimes = [0, 7000, 30000, 60000, 300000];
const menteeDays = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];

function editKey(edit) {
    if (edit.type === 'switch') return `switch:${edit.key}`;
    if (edit.type === 'website') return `website:${edit.allowed}:${edit.site}`;
    if (edit.type === 'app') return `app:${edit.processName.toLowerCase()}`;
    if (edit.type === 'limit' || edit.type === 'removeLimit') return `limit:${edit.processName.toLowerCase()}`;
    return edit.type;
}

function tidySite(text) {
    const host = text.trim().toLowerCase().replace(/^https?:\/\//, '').split(/[/?#:]/)[0];
    return host.replace(/^www\./, '').replace(/\.$/, '');
}

function entryName(entry) {
    return String(typeof entry === 'string' ? entry : entry.processName || '').toLowerCase();
}

function preview(account, edits) {
    const settings = { ...(account.settings || {}) };
    const lists = account.lists || {};
    const next = {
        blockedWebsites: [...(lists.blockedWebsites || [])],
        whitelistedWebsites: [...(lists.whitelistedWebsites || [])],
        blockedApps: [...(lists.blockedApps || [])],
        appUsageLimits: [...(lists.appUsageLimits || [])],
    };
    const change = (key, name, added) => {
        next[key] = next[key].filter(entry => entryName(entry) !== name.toLowerCase());
        if (added !== undefined) next[key].push(added);
    };
    edits.forEach(edit => {
        if (edit.type === 'switch') settings[edit.key] = edit.on;
        if (edit.type === 'strictDns') settings.dnsStrict = edit.strict;
        if (edit.type === 'delay') settings.delayTimeOut = edit.ms;
        if (edit.type === 'overlayTimeout') settings.overlayTimeout = edit.ms;
        if (edit.type === 'overlayMessage') settings.overlayMessage = edit.message;
        if (edit.type === 'website') {
            change(edit.allowed ? 'whitelistedWebsites' : 'blockedWebsites', edit.site, edit.add ? edit.site : undefined);
        }
        if (edit.type === 'app') {
            const { processName, displayName, path } = edit;
            change('blockedApps', processName, edit.add ? { processName, displayName, path } : undefined);
        }
        if (edit.type === 'limit') {
            const { processName, displayName, minutes, days } = edit;
            change('appUsageLimits', processName, { processName, displayName, minutes, days });
        }
        if (edit.type === 'removeLimit') change('appUsageLimits', edit.processName);
    });
    return { settings, lists: next };
}

function comparable(view) {
    const lists = Object.fromEntries(Object.entries(view.lists)
        .map(([key, entries]) => [key, entries.map(entry => JSON.stringify(entry)).sort()]));
    const settings = Object.fromEntries(Object.entries(view.settings).sort());
    return JSON.stringify({ settings, lists });
}

function withEdit(account, edits, edit) {
    const others = edits.filter(other => editKey(other) !== editKey(edit));
    const changes = comparable(preview(account, [...others, edit])) !== comparable(preview(account, others));
    return changes ? [...others, edit] : others;
}

function currentValue(settings, edit) {
    const onOff = value => (value ? 'On' : 'Off');
    if (edit.type === 'switch') return onOff(settings[edit.key]);
    if (edit.type === 'strictDns') return settings.dnsStrict === true ? 'Strict' : 'Standard';
    if (edit.type === 'delay') return duration(settings.delayTimeOut ?? 180000);
    if (edit.type === 'overlayTimeout') return duration(settings.overlayTimeout ?? 7000);
    return settings.overlayMessage || 'the default message';
}

function createMenteeEditor({ root, person, invoke, say, current = () => true }) {
    let account = null;
    let seen = null;
    let seenLine = null;
    let draft = [];
    const open = { Settings: true };

    function waiting() {
        return (account && account.pending) || [];
    }

    function latest() {
        return preview(account, waiting().map(item => item.edit));
    }

    function make(tag, text, className) {
        const node = document.createElement(tag);
        if (text !== undefined) node.textContent = text;
        if (className) node.className = className;
        return node;
    }

    function within(parent, ...children) {
        children.forEach(child => parent.appendChild(child));
        return parent;
    }

    function press(label, action, className) {
        const node = make('button', label, className);
        node.addEventListener('click', action);
        return node;
    }

    function shown() {
        return preview(latest(), draft);
    }

    function edit(next) {
        draft = withEdit(latest(), draft, next);
        render();
    }

    async function cancel(id) {
        try {
            await invoke('cancel_mentee_change', { uid: person.uid, id });
            await refresh();
        } catch (error) {
            say(String(error));
        }
    }

    function cancelButton(item) {
        return press('Cancel', () => cancel(item.id));
    }

    function status(key) {
        const line = make('div', undefined, 'menteeStatus');
        const item = waiting().find(found => editKey(found.edit) === key);
        const failed = (account.failed || []).find(found => found.edit && editKey(found.edit) === key);
        if (draft.some(found => editKey(found) === key)) {
            line.appendChild(make('span', 'Not saved yet', 'menteePending'));
        } else if (item) {
            const was = ['website', 'app', 'limit', 'removeLimit'].includes(item.edit.type)
                ? '' : ` (now ${currentValue(account.settings || {}, item.edit)})`;
            within(line, make('span', `Pending${was}`, 'menteePending'), cancelButton(item));
        } else if (failed) {
            line.appendChild(make('span', `Could not apply. ${failed.message}`, 'menteeFailed'));
        }
        return line;
    }

    function removals(box, matches, label) {
        waiting()
            .filter(item => matches(item.edit) && !draft.some(found => editKey(found) === editKey(item.edit)))
            .forEach(item => box.appendChild(within(make('div', undefined, 'menteeRow'),
                make('span', label(item.edit), 'menteeRemoved'),
                make('span', 'Pending removal', 'menteePending'),
                cancelButton(item))));
    }

    function banner() {
        const box = make('div');
        const count = waiting().length;
        if (count) {
            box.appendChild(make('p', `${count} change${count === 1 ? '' : 's'} waiting for their computer.`, 'menteePending'));
        }
        (account.failed || []).forEach(found => box.appendChild(make('p', `Could not apply. ${found.message}`, 'menteeFailed')));
        return box;
    }

    function section(title) {
        const details = make('details');
        details.open = Boolean(open[title]);
        details.addEventListener('toggle', () => { open[title] = details.open; });
        details.appendChild(make('summary', title));
        return details;
    }

    function row(label, control) {
        return within(make('div', undefined, 'menteeRow'), make('span', label), control);
    }

    function toggle(label, checked, disabled, change) {
        const box = make('input');
        box.type = 'checkbox';
        box.checked = checked;
        box.disabled = disabled;
        box.addEventListener('change', () => change(box.checked));
        return row(label, box);
    }

    function select(options, value, change) {
        const node = make('select');
        options.forEach(([optionValue, label]) => {
            const option = make('option', label);
            option.value = String(optionValue);
            node.appendChild(option);
        });
        node.value = String(value);
        node.addEventListener('change', () => change(node.value));
        return node;
    }

    function field(type, placeholder) {
        const node = make('input');
        node.type = type;
        node.placeholder = placeholder;
        return node;
    }

    async function askForService() {
        try {
            await invoke('turn_on_for_mentee', { uid: person.uid, settingId: SERVICE_KEY });
            say('Asked. They will see it in their notifications.');
        } catch (error) {
            say(String(error));
        }
    }

    function settingsSection(view) {
        const settings = view.settings;
        const box = section('Settings');
        const onOff = value => make('span', value ? 'On' : 'Off');
        const add = (key, node) => within(box, node, status(key));
        const service = row('Protective Service (turned on at their computer)', onOff(settings[SERVICE_KEY]));
        if (!settings[SERVICE_KEY]) service.appendChild(press('Ask them to turn it on', askForService));
        box.appendChild(service);
        const switchRow = (label, key, disabled) => add(`switch:${key}`, toggle(label, Boolean(settings[key]), disabled,
            on => edit({ type: 'switch', key, on })));
        switchRow('Settings and App Protection', WATCHDOG_KEY, Boolean(settings[WATCHDOG_KEY] && settings[CONTENT_KEY]));
        switchRow('Content Protection', CONTENT_KEY, !settings[CONTENT_KEY] && !settings[WATCHDOG_KEY]);
        switchRow('Protection via screen capture', SCREEN_KEY, false);
        switchRow('Block new installations', NEW_INSTALLS_KEY, false);
        if (settings[CONTENT_KEY]) {
            add('strictDns', row('DNS filtering', select([['true', 'Strict'], ['false', 'Standard']],
                settings.dnsStrict === true, value => edit({ type: 'strictDns', strict: value === 'true' }))));
        }
        const delay = settings.delayTimeOut ?? 180000;
        const delays = [...new Set([...menteeDelays, delay])].sort((a, b) => a - b);
        add('delay', row('Delay', select(delays.map(ms => [ms, ms ? duration(ms) : '0 seconds']), delay,
            value => edit({ type: 'delay', ms: Number(value) }))));
        const custom = field('number', 'Minutes');
        custom.min = '1';
        box.appendChild(within(row('Other delay', custom), press('Set', () => {
            const minutes = Number(custom.value);
            if (Number.isInteger(minutes) && minutes > 0) edit({ type: 'delay', ms: minutes * 60000 });
            else say('Enter a whole number of minutes.');
        })));
        add('overlayTimeout', row('Block screen time', select(
            menteeOverlayTimes.map(ms => [ms, ms ? duration(ms) : '0 seconds']), settings.overlayTimeout ?? 7000,
            value => edit({ type: 'overlayTimeout', ms: Number(value) }))));
        const message = make('textarea');
        message.maxLength = 250;
        message.value = settings.overlayMessage || '';
        message.addEventListener('change', () => {
            if (message.value.trim()) edit({ type: 'overlayMessage', message: message.value.trim() });
        });
        add('overlayMessage', row('Block screen message', message));
        return box;
    }

    function installed() {
        return account.apps || [];
    }

    function listRow(label, note, app, remove, key) {
        const item = make('div', undefined, 'menteeRow');
        if (app) item.appendChild(createAppIcon(app));
        const text = make('span', note ? `${label}: ${note}` : label);
        return within(make('div'), within(item, text, press('Remove', remove, 'danger')), status(key));
    }

    function appFor(name) {
        return installed().find(app => entryName(app) === name.toLowerCase());
    }

    function appPicker(excluded) {
        const choices = installed().filter(app => !excluded.includes(entryName(app)))
            .sort((a, b) => a.displayName.localeCompare(b.displayName));
        return select([['', choices.length ? 'Choose an app' : 'No apps shared yet'],
            ...choices.map(app => [app.processName, app.displayName])], '', () => {});
    }

    function siteAdder(allowed) {
        const input = field('text', 'example.com');
        const add = press('Add website', () => {
            const site = tidySite(input.value);
            if (site.includes('.')) edit({ type: 'website', site, allowed, add: true });
            else say('Enter a website such as example.com.');
        });
        return within(make('div', undefined, 'menteeRow'), input, add);
    }

    function blockedSection(view) {
        const box = section('Blocked websites and apps');
        box.appendChild(siteAdder(false));
        const picker = appPicker(view.lists.blockedApps.map(entryName));
        box.appendChild(within(make('div', undefined, 'menteeRow'), picker, press('Block app', () => {
            const app = appFor(picker.value);
            if (app) edit({ type: 'app', processName: app.processName, displayName: app.displayName, path: app.path, add: true });
        })));
        view.lists.blockedWebsites.forEach(site => box.appendChild(listRow(site, '', null,
            () => edit({ type: 'website', site, allowed: false, add: false }), `website:false:${site}`)));
        view.lists.blockedApps.forEach(entry => {
            const processName = typeof entry === 'string' ? entry : entry.processName;
            const app = appFor(processName) || { processName, displayName: entry.displayName };
            box.appendChild(listRow(entry.displayName || processName, '', app, () => edit(
                { type: 'app', processName, displayName: entry.displayName || processName, path: '', add: false }),
                `app:${processName.toLowerCase()}`));
        });
        removals(box, item => item.type === 'website' && !item.allowed && !item.add, item => item.site);
        removals(box, item => item.type === 'app' && !item.add, item => item.displayName);
        return box;
    }

    function allowedSection(view) {
        const box = section('Allowed websites');
        box.appendChild(siteAdder(true));
        view.lists.whitelistedWebsites.forEach(site => box.appendChild(listRow(site, '', null,
            () => edit({ type: 'website', site, allowed: true, add: false }), `website:true:${site}`)));
        removals(box, item => item.type === 'website' && item.allowed && !item.add, item => item.site);
        return box;
    }

    function limitsSection(view) {
        const box = section('App limits');
        const picker = appPicker([]);
        const hours = field('number', 'Hours a day');
        hours.min = '0.25';
        hours.max = '24';
        hours.step = '0.25';
        const days = menteeDays.map(() => {
            const day = make('input');
            day.type = 'checkbox';
            day.checked = true;
            return day;
        });
        const dayRow = make('div', undefined, 'menteeDays');
        days.forEach((day, index) => dayRow.appendChild(within(make('label', menteeDays[index]), day)));
        box.appendChild(within(make('div', undefined, 'menteeRow'), picker, hours));
        box.appendChild(dayRow);
        box.appendChild(press('Set limit', () => {
            const app = appFor(picker.value);
            const minutes = Math.round(Number(hours.value) * 60);
            const chosen = days.map(day => (day.checked ? 'T' : 'F')).join('');
            if (!app || minutes < 1 || minutes > 1440 || !chosen.includes('T')) {
                say('Choose an app, up to 24 hours, and at least one day.');
                return;
            }
            edit({ type: 'limit', processName: app.processName, displayName: app.displayName, minutes, days: chosen });
        }));
        view.lists.appUsageLimits.forEach(limit => {
            const note = `${limit.minutes / 60} h a day, ${dayNames(limit.days)}`;
            box.appendChild(listRow(limit.displayName || limit.processName, note, appFor(limit.processName),
                () => edit({ type: 'removeLimit', processName: limit.processName }),
                `limit:${limit.processName.toLowerCase()}`));
        });
        removals(box, item => item.type === 'removeLimit', item => item.processName);
        return box;
    }

    function saveBar() {
        const bar = make('div', undefined, 'menteeSave');
        if (!draft.length) return bar;
        bar.appendChild(make('p', `${draft.length} unsaved change${draft.length === 1 ? '' : 's'}`));
        bar.appendChild(press('Save changes', save));
        bar.appendChild(press('Discard', () => {
            draft = [];
            render();
        }, 'danger'));
        return bar;
    }

    function lastSeen() {
        return `Last seen: ${new Date(account.lastSeenAt).toLocaleString()}`;
    }

    function render() {
        if (!current()) return;
        root.textContent = '';
        if (!account) {
            root.appendChild(make('p', 'Their computer has not shared anything yet.'));
            return;
        }
        const view = shown();
        seenLine = make('p', lastSeen());
        within(root,
            seenLine,
            banner(),
            settingsSection(view),
            blockedSection(view),
            allowedSection(view),
            limitsSection(view),
            saveBar());
    }

    async function save() {
        const edits = draft;
        if (!edits.length) return;
        draft = [];
        try {
            await invoke('change_for_mentee', { uid: person.uid, edits });
        } catch (error) {
            draft = edits;
            say(String(error));
            render();
            return;
        }
        say('Sent. It stays marked Pending until their computer has applied it.');
        render();
        try {
            await refresh();
        } catch (error) {
            say(String(error));
        }
    }

    async function refresh() {
        show(await invoke('mentee_account', { uid: person.uid }));
    }

    function show(found) {
        const text = JSON.stringify(found && { ...found, lastSeenAt: 0 });
        account = found;
        if (text === seen) {
            if (account && seenLine) seenLine.textContent = lastSeen();
            return;
        }
        const first = seen === null;
        seen = text;
        if (first || !draft.length) render();
    }

    async function reopen() {
        seen = null;
        const last = await invoke('saved_mentee', { uid: person.uid });
        if (last) return show(last);
        setTimeout(fetchIfStillEmpty, MENTEE_WAIT_MS);
    }

    async function fetchIfStillEmpty() {
        if (seen !== null || !current()) return;
        try {
            await refresh();
        } catch (error) {
            say(String(error));
        }
    }

    return { refresh, reopen, save, edit, draft: () => draft };
}
