const { invoke } = window.__TAURI__.tauri;

const settingNames = {
    [CONTENT_KEY]: 'Content Protection',
    [PROTECTIVE_DNS_KEY]: 'Protective DNS',
    dnsStrict: 'strict DNS',
    dnsLenient: 'strict DNS',
    enforceSafeSearch: 'Safe Search',
    [WATCHDOG_KEY]: 'Settings and App Protection',
    [SCREEN_KEY]: 'screen protection',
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
    if (note.action === 'not_seen') {
        return `${who}'s computer has not been seen for 3 days. It may be off or offline, or Eagle Blocker may have been removed.`;
    }
    if (note.action === 'seen_again') return `${who}'s computer has been seen again.`;
    if (note.action === 'app_removed') return `An uninstall of Eagle Blocker was started on ${who}'s computer.`;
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
        `Content Protection: ${onOff(settings[CONTENT_KEY])}`,
        `Protective DNS: ${onOff(settings[PROTECTIVE_DNS_KEY])}`,
        ...('enforceSafeSearch' in settings ? [`Safe Search: ${onOff(settings.enforceSafeSearch)}`] : []),
        `Settings and App Protection: ${onOff(settings[WATCHDOG_KEY])}`,
        `Screen protection: ${onOff(settings[SCREEN_KEY])}`,
        `Delay: ${duration(settings.delayTimeOut ?? 180000)}`,
    ]));
    [CONTENT_KEY, SCREEN_KEY]
        .filter(key => !settings[key] && (key !== CONTENT_KEY || settings[WATCHDOG_KEY]))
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
    account: 'Account',
    pending: 'Pending changes',
    partner: 'My accountability partner',
    mentees: 'People I hold accountable',
    notifications: 'Notifications',
    guardian: 'Uninstall protection',
    support: 'Request support',
    override: 'Override code',
};

const signedInViews = ['partner', 'mentees', 'notifications'];

let signedIn = false;

function byId(id) {
    return document.getElementById(id);
}

async function showView(name) {
    if (name !== 'pending') stopPendingClock();
    const needsSignIn = signedInViews.includes(name) && !signedIn;
    byId('options').hidden = Boolean(name);
    byId('back').hidden = !name;
    byId('title').textContent = viewTitles[name] || 'Dashboard';
    Object.keys(viewTitles).forEach(key => {
        byId(`view-${key}`).hidden = key !== name || needsSignIn;
    });
    say(needsSignIn ? 'To use this, log out and sign in with Google.' : '');
    if (name === 'override') return showOverrideAttempts();
    if (needsSignIn || !name || name === 'support' || name === 'account') return;
    say('Loading...');
    const loaders = { pending: loadPending, guardian: loadGuardian };
    await (loaders[name] || load)();
    say('');
}

async function showOverrideAttempts() {
    byId('overrideAttempts').textContent = `Attempts remaining: ${await invoke('override_attempts_left')}`;
}

async function useOverrideCode() {
    const input = byId('overrideCode');
    say('Checking...');
    try {
        await invoke('use_override_code', { code: input.value });
        input.value = '';
        say('The delay is now 0 seconds.');
    } finally {
        await showOverrideAttempts();
    }
}

const DELETE_NOTICE_DAYS = 15;

function openDeleteDialog(heading, text, { settings, confirm, logout }) {
    byId('deleteHeading').textContent = heading;
    byId('deleteText').textContent = text;
    byId('deleteSettingsButton').hidden = !settings;
    byId('deleteConfirmButton').hidden = !confirm;
    byId('logoutConfirmButton').hidden = !logout;
    byId('deleteDialog').hidden = false;
}

async function startLogout() {
    if (await invoke('get_delay_time_out') !== 0) return openDelayedAction('logout', 'Log out');
    openDeleteDialog(
        'Log out?',
        'You will be signed out now, and nothing is enforced until you sign in again. Your main protection settings are kept. ' + (signedIn
            ? 'Everything else is removed from this PC and stays saved in your account.'
            : 'Everything else, including your block lists, allowed websites, app limits and delay, will be discarded.'),
        { logout: true },
    );
}

async function confirmLogout() {
    closeDeleteDialog();
    if (!await invoke('log_out_without_delay')) await openDelayedAction('logout', 'Log out');
}

async function startUninstall() {
    if (await invoke('get_delay_time_out') !== 0) return openDelayedAction('uninstallPermit', 'Uninstall');
    say('You can uninstall Eagle Blocker from Windows Settings now.');
}

function closeDeleteDialog() {
    byId('deleteDialog').hidden = true;
}

async function startDeletion() {
    if (!signedIn) {
        say('You are not signed in, so nothing is stored online to delete.');
        return;
    }
    const delay = await invoke('get_delay_time_out');
    if (delay !== 0) {
        openDeleteDialog(
            'Set the time delay to 0 first',
            'To delete your account, the time delay must be 0 seconds. Open Settings, change the delay to 0 seconds, then come back and try again.',
            { settings: true, confirm: false },
        );
        return;
    }
    openDeleteDialog(
        'Delete your account and data?',
        `You will be signed out now. Your account and everything saved online will be permanently deleted ${DELETE_NOTICE_DAYS} days from today.`,
        { settings: false, confirm: true },
    );
}

function capitalised(text) {
    return text.charAt(0).toUpperCase() + text.slice(1);
}

let pendingClock = null;

function stopPendingClock() {
    if (pendingClock) {
        clearInterval(pendingClock);
        pendingClock = null;
    }
}

function clock(ms) {
    const seconds = Math.ceil(ms / 1000);
    const days = Math.floor(seconds / 86400);
    const two = value => String(value).padStart(2, '0');
    const time = `${two(Math.floor((seconds % 86400) / 3600))}:${two(Math.floor((seconds % 3600) / 60))}:${two(seconds % 60)}`;
    return days > 0 ? `${days}d ${time}` : time;
}

function percentDone(remaining, total) {
    if (!total) return 0;
    return Math.min(100, Math.max(0, 100 - Math.floor((remaining / total) * 100)));
}

function updatePendingBars() {
    let finished = false;
    document.querySelectorAll('#pendingList li[data-end]').forEach(row => {
        const remaining = Math.max(Number(row.dataset.end) - Date.now(), 0);
        row.querySelector('.time-left').textContent = remaining > 0 ? clock(remaining) : 'applying now';
        row.querySelector('.bar > div').style.width = `${percentDone(remaining, Number(row.dataset.total))}%`;
        if (remaining <= 0) finished = true;
    });
    if (finished) {
        stopPendingClock();
        setTimeout(() => void run(loadPending), 2000);
    }
}

function pendingRow(change) {
    const row = document.createElement('li');
    row.appendChild(element('span', capitalised(change.summary)));
    const cancel = button('Cancel change', async () => {
        await invoke(change.awaitingPartner ? 'cancel_request' : 'cancel_countdown_timer', { settingId: change.settingId });
        await loadPending();
    }, 'danger');
    if (change.awaitingPartner) {
        row.appendChild(element('div', 'Waiting for your accountability partner.'));
    } else if (change.timeRemaining > 0) {
        row.dataset.end = String(Date.now() + change.timeRemaining);
        row.dataset.total = String(change.totalDelay || change.timeRemaining);
        const label = element('div', 'Time remaining: ');
        label.appendChild(element('span', clock(change.timeRemaining), 'time-left'));
        row.appendChild(label);
        const bar = document.createElement('div');
        bar.className = 'bar';
        bar.appendChild(document.createElement('div'));
        row.appendChild(bar);
    } else {
        row.appendChild(element('div', 'The delay is over. It applies shortly.'));
    }
    row.appendChild(cancel);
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
    stopPendingClock();
    if (document.querySelector('#pendingList li[data-end]')) {
        updatePendingBars();
        pendingClock = setInterval(updatePendingBars, 1000);
    }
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
    wire('inviteButton', async () => {
        await invoke('invite_partner', { email: document.getElementById('partnerEmail').value });
        await load();
        say('Request sent. Ask them to open Notifications on their Dashboard.');
    });
    wire('removeButton', async () => {
        await invoke('ask_to_remove_partner');
        say('Your partner has been asked to approve this.');
    });
    wire('overrideButton', useOverrideCode);
    wire('logoutButton', startLogout);
    wire('logoutConfirmButton', confirmLogout);
    wire('uninstallButton', startUninstall);
    window.__TAURI__.event.listen('accountability-updated', () => {
        if (signedIn && signedInViews.some(name => !byId(`view-${name}`).hidden)) void run(load);
        else if (!byId('view-pending').hidden) void run(loadPending);
    });
    window.__TAURI__.event.listen('timer-updated', () => {
        if (!byId('view-pending').hidden) void run(loadPending);
    });
    window.__TAURI__.event.listen('logout-failed', event => say(`Still signed in: ${event.payload}`));
    wire('deleteButton', startDeletion);
    byId('deleteCancelButton').addEventListener('click', closeDeleteDialog);
    byId('deleteSettingsButton').addEventListener('click', () => window.location.assign('delaySettings.html'));
    wire('deleteConfirmButton', async () => {
        const deadline = await invoke('delete_account');
        closeDeleteDialog();
        say(`Signed out. Your account will be deleted on ${new Date(deadline).toLocaleDateString()}.`);
    });
    wire('supportButton', () => window.__TAURI__.shell.open(`mailto:${supportAddress}?subject=Eagle%20Blocker%20support`));
    byId('supportAddress').textContent = supportAddress;
    byId('back').addEventListener('click', () => run(() => showView(null)));
    document.querySelectorAll('[data-view]').forEach(node => {
        node.addEventListener('click', () => run(() => showView(node.dataset.view)));
    });

    const account = await invoke('get_account');
    signedIn = Boolean(account && account.uid);
    if (account && account.email) {
        byId('accountEmail').textContent = account.email;
        byId('overrideEmail').textContent = account.email;
        byId('accountOption').hidden = false;
        byId('overrideOption').hidden = !signedIn;
    }
    byId('guardianOption').hidden = !(account && account.method === 'google' && account.uid);
    const view = new URLSearchParams(window.location.search).get('view');
    if (viewTitles[view]) await run(() => showView(view));
}

init();
