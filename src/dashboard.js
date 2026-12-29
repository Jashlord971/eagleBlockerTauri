const { invoke } = window.__TAURI__.tauri;

const settingNames = {
    blockSettingsSwitch: 'Content Protection',
    enableProtectiveDNS: 'Protective DNS',
    dnsStrict: 'strict DNS',
    dnsLenient: 'strict DNS',
    enforceSafeSearch: 'Safe Search',
    watchdogService: 'Settings and App Protection',
    screenCaptureProtection: 'screen protection',
};

function element(tag, text, className) {
    const node = document.createElement(tag);
    node.textContent = text;
    if (className) node.className = className;
    return node;
}

function button(label, action, className) {
    const node = element('button', label, className);
    node.addEventListener('click', async () => {
        node.disabled = true;
        await run(action);
        node.disabled = false;
    });
    return node;
}

function say(text) {
    document.getElementById('message').textContent = text;
}

async function run(action) {
    try {
        say('');
        await action();
    } catch (error) {
        say(String(error));
    }
}

function duration(ms) {
    const units = [[86400000, 'day'], [3600000, 'hour'], [60000, 'minute'], [1000, 'second']];
    const [size, name] = units.find(([size]) => ms >= size) || units[3];
    const count = Math.round((ms / size) * 10) / 10;
    return `${count} ${name}${count === 1 ? '' : 's'}`;
}

function describeChange(note) {
    return note.summary || 'make a change this version does not recognise';
}

function describe(note) {
    const who = note.fromEmail;
    const outcome = note.response ? 'accepted' : 'declined';
    if (note.action === 'add_partner') {
        return note.isRequest
            ? `${who} asks you to be their accountability partner.`
            : `${who} ${outcome} your partner request.`;
    }
    if (note.action === 'remove_partner') {
        return note.isRequest
            ? `${who} asks to remove you as their accountability partner.`
            : `${who} ${outcome} your request to remove them as your partner.`;
    }
    if (note.action === 'change') {
        return note.isRequest
            ? `${who} asks you to let them ${describeChange(note)}.`
            : `${who} ${outcome} your request to ${describeChange(note)}.`;
    }
    if (note.action === 'turn_on') return `${who} turned on ${settingNames[note.settingId] || note.settingId}.`;
    if (note.action === 'partner_left') return `${who} is no longer your accountability partner.`;
    return `Message from ${who}.`;
}

function notificationRow(note) {
    const row = element('li', '', note.read ? '' : 'unread');
    row.appendChild(element('span', describe(note)));
    if (note.at) row.appendChild(element('div', new Date(note.at).toLocaleString()));
    const answer = approve => async () => {
        await invoke('answer_request', { id: note.id, approve });
        await load();
    };
    if (note.isRequest && !note.handled) {
        row.appendChild(button('Approve', answer(true)));
        row.appendChild(button('Decline', answer(false), 'danger'));
    } else if (!note.read) {
        row.appendChild(button('Mark as read', async () => {
            await invoke('read_notification', { id: note.id });
            await load();
        }));
    }
    row.appendChild(button('Delete', async () => {
        await invoke('delete_notification', { id: note.id });
        await load();
    }, 'danger'));
    return row;
}

function listBlock(title, items) {
    const block = document.createElement('div');
    block.appendChild(element('h3', title));
    const list = document.createElement('ul');
    const shown = items && items.length ? items : ['None'];
    shown.forEach(item => list.appendChild(element('li', item)));
    block.appendChild(list);
    return block;
}

function showMentee(person, account) {
    document.getElementById('menteeSection').hidden = false;
    document.getElementById('menteeTitle').textContent = person.email;
    const details = document.getElementById('menteeDetails');
    details.textContent = '';
    if (!account) {
        details.appendChild(element('p', 'Their computer has not shared anything yet.'));
        return;
    }
    const settings = account.settings || {};
    const lists = account.lists || {};
    const onOff = value => (value ? 'On' : 'Off');
    details.appendChild(element('p', `Last seen: ${new Date(account.lastSeenAt).toLocaleString()}`));
    details.appendChild(listBlock('Protection', [
        `Content Protection: ${onOff(settings.blockSettingsSwitch)}`,
        `Protective DNS: ${onOff(settings.enableProtectiveDNS)}`,
        `Safe Search: ${onOff(settings.enforceSafeSearch)}`,
        `Settings and App Protection: ${onOff(settings.watchdogService)}`,
        `Screen protection: ${onOff(settings.screenCaptureProtection)}`,
        `Delay: ${duration(settings.delayTimeOut ?? 180000)}`,
    ]));
    ['blockSettingsSwitch', 'screenCaptureProtection']
        .filter(key => !settings[key] && (key !== 'blockSettingsSwitch' || settings.watchdogService))
        .forEach(key => {
        details.appendChild(button(`Turn on ${settingNames[key]}`, async () => {
            await invoke('turn_on_for_mentee', { uid: person.uid, settingId: key });
            say('Sent. It turns on when their computer next checks, usually within a minute.');
        }));
    });
    details.appendChild(listBlock('Blocked websites', lists.blockedWebsites));
    details.appendChild(listBlock('Blocked apps', lists.blockedApps));
    details.appendChild(listBlock('Whitelisted websites', lists.whitelistedWebsites));
    details.appendChild(listBlock('App limits', (lists.appUsageLimits || [])
        .map(limit => `${limit.displayName || limit.processName}: ${limit.minutes / 60} h a day, ${dayNames(limit.days)}`)));
}

function dayNames(days) {
    const names = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];
    if (!days || days === 'TTTTTTT') return 'every day';
    return names.filter((name, index) => days[index] === 'T').join(', ');
}

function menteeRow(person) {
    const row = element('li', '');
    row.appendChild(element('span', person.email));
    row.appendChild(document.createElement('br'));
    row.appendChild(button('View account', async () => {
        showMentee(person, await invoke('mentee_account', { uid: person.uid }));
    }));
    row.appendChild(button('Stop being their partner', async () => {
        await invoke('stop_mentoring', { uid: person.uid });
        document.getElementById('menteeSection').hidden = true;
        await load();
    }, 'danger'));
    return row;
}

function fill(id, rows, empty) {
    const list = document.getElementById(id);
    list.textContent = '';
    if (!rows.length) list.appendChild(element('li', empty));
    rows.forEach(row => list.appendChild(row));
}

const supportAddress = 'techyg971@gmail.com';

const viewTitles = {
    pending: 'Pending changes',
    partner: 'My accountability partner',
    mentees: 'People I hold accountable',
    notifications: 'Notifications',
    support: 'Request support',
};

const signedInViews = ['partner', 'mentees', 'notifications'];

let signedIn = false;

function byId(id) {
    return document.getElementById(id);
}

async function showView(name) {
    const needsSignIn = signedInViews.includes(name) && !signedIn;
    byId('options').hidden = Boolean(name);
    byId('back').hidden = !name;
    byId('title').textContent = viewTitles[name] || 'Dashboard';
    Object.keys(viewTitles).forEach(key => {
        byId(`view-${key}`).hidden = key !== name || needsSignIn;
    });
    byId('signInButton').hidden = !needsSignIn;
    say(needsSignIn ? 'Sign in with Google to use this.' : '');
    if (needsSignIn || !name || name === 'support') return;
    say('Loading...');
    await (name === 'pending' ? loadPending() : load());
    say('');
}

function capitalised(text) {
    return text.charAt(0).toUpperCase() + text.slice(1);
}

function pendingRow(change) {
    const row = document.createElement('li');
    row.appendChild(element('span', capitalised(change.summary)));
    const waiting = change.awaitingPartner
        ? 'Waiting for your accountability partner.'
        : change.timeRemaining > 0
            ? `${duration(change.timeRemaining)} left on the delay.`
            : 'The delay is over. It applies shortly.';
    row.appendChild(element('div', waiting));
    row.appendChild(button('View details', () => openDelayedAction(change.settingId, 'Delay Status')));
    return row;
}

async function loadPending() {
    const rows = (await invoke('pending_changes')).map(pendingRow);
    if (signedIn) {
        const overview = await invoke('accountability_overview');
        if (overview.invited) {
            rows.push(element('li', `Waiting for ${overview.invited} to accept your accountability partner request.`));
        }
        overview.notifications
            .filter(note => note.action === 'add_partner' && note.isRequest && !note.handled)
            .forEach(note => rows.push(notificationRow(note)));
    }
    fill('pendingList', rows, 'Nothing is waiting.');
}

function openDelayedAction(key, title) {
    return invoke('open_dialog', { kind: 'confirm', key, displayName: '', title });
}

async function load() {
    const overview = await invoke('accountability_overview');
    fill('notifications', overview.notifications.map(notificationRow), 'Nothing yet.');
    fill('mentees', overview.mentees.map(menteeRow), 'Nobody yet.');
    const status = document.getElementById('partnerStatus');
    if (overview.partner) status.textContent = overview.partner.email;
    else if (overview.invited) status.textContent = `Waiting for ${overview.invited} to accept.`;
    else status.textContent = 'You do not have one yet.';
    document.getElementById('inviteForm').hidden = Boolean(overview.partner);
    document.getElementById('removeButton').hidden = !overview.partner;
    if (!byId('view-pending').hidden) await loadPending();
}

function wire(id, action) {
    const node = document.getElementById(id);
    node.addEventListener('click', async () => {
        node.disabled = true;
        await run(action);
        node.disabled = false;
    });
}

async function init() {
    wire('signInButton', async () => window.location.replace('signIn.html?upgrade=1'));
    wire('inviteButton', async () => {
        await invoke('invite_partner', { email: document.getElementById('partnerEmail').value });
        await load();
        say('Request sent. Ask them to open Notifications on their Dashboard.');
    });
    wire('removeButton', async () => {
        await invoke('ask_to_remove_partner');
        say('Your partner has been asked to approve this.');
    });
    wire('logoutButton', () => openDelayedAction('logout', 'Log out'));
    window.__TAURI__.event.listen('accountability-updated', () => {
        if (signedIn && signedInViews.some(name => !byId(`view-${name}`).hidden)) void run(load);
        else if (!byId('view-pending').hidden) void run(loadPending);
    });
    window.__TAURI__.event.listen('logout-failed', event => say(`Still signed in: ${event.payload}`));
    wire('deleteButton', async () => say('Deleting your account is not available yet.'));
    wire('supportButton', () => window.__TAURI__.shell.open(`mailto:${supportAddress}?subject=Eagle%20Blocker%20support`));
    byId('supportAddress').textContent = supportAddress;
    byId('back').addEventListener('click', () => run(() => showView(null)));
    document.querySelectorAll('[data-view]').forEach(node => {
        node.addEventListener('click', () => run(() => showView(node.dataset.view)));
    });

    const account = await invoke('get_account');
    signedIn = Boolean(account && account.uid);
    const view = new URLSearchParams(window.location.search).get('view');
    if (viewTitles[view]) await run(() => showView(view));
}

init();
