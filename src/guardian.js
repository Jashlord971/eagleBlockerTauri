const guardianErase = 'I understand I will lose administrator rights and be signed out.';
const GUARDIAN_SAVED = 'guardianOverview';
let guardianTimer = null;
let guardianReady = guardianSaved();
let guardianShown = '';

function guardianSaved() {
    try {
        const saved = JSON.parse(localStorage.getItem(GUARDIAN_SAVED));
        return saved && saved.overview && saved.overview.server && saved.overview.computer ? saved : null;
    } catch (error) {
        return null;
    }
}

function guardianForget() {
    guardianReady = null;
    if (typeof localStorage !== 'undefined') localStorage.removeItem(GUARDIAN_SAVED);
}

function guardianTime(ms) {
    const minutes = Math.ceil(ms / 60000);
    if (minutes < 60) return `${minutes} min`;
    const hours = Math.ceil(minutes / 60);
    return hours < 48 ? `${hours} hours` : `${Math.ceil(hours / 24)} days`;
}

function guardianClock(ms) {
    const seconds = Math.ceil(ms / 1000);
    if (seconds >= 3600) return guardianTime(ms);
    return `${Math.floor(seconds / 60)}:${String(seconds % 60).padStart(2, '0')}`;
}

function guardianTick(ms, show, done) {
    clearInterval(guardianTimer);
    const endsAt = Date.now() + ms;
    const tick = () => {
        const left = Math.max(0, endsAt - Date.now());
        show(left);
        if (left > 0) return;
        clearInterval(guardianTimer);
        done();
    };
    guardianTimer = setInterval(tick, 1000);
    tick();
}

const guardianWarnings = [
    'Creates a second administrator, EagleGuardian, and makes your account a standard one.',
    'Its password is given back only after your delay or your partner\u2019s approval.',
    'Protective Service stays on.',
    'Windows signs you out 60 seconds later. Save your work first.',
];
const guardianPrompt = 'Protective Service is off, so Windows will first ask your permission to turn it on.';

function guardianScreen({ server, computer }) {
    if (computer.serviceOff) {
        if (server.locked) return { notes: [guardianPrompt], actions: guardianRelease(server) };
        return { notes: [...guardianWarnings, guardianPrompt], actions: ['setup'] };
    }
    if (computer.problem) {
        const notes = [computer.problem];
        if (!server.locked) return { notes, actions: [] };
        return { notes, actions: guardianRelease(server) };
    }
    if (computer.admin) {
        const notes = [
            'Right now Eagle Blocker can be removed at any time.',
            ...guardianWarnings,
        ];
        if (computer.other_admins.length) {
            notes.push(`These administrators can still remove the app: ${computer.other_admins.join(', ')}.`);
        }
        return { notes, actions: ['setup'] };
    }
    if (!computer.locked) {
        return { notes: ['Your Windows account is already not an administrator, so there is nothing to lock here.'], actions: [] };
    }
    return {
        notes: ['Uninstall protection is on.', 'Removing Eagle Blocker needs the EagleGuardian password.'],
        actions: guardianRelease(server),
    };
}

function guardianRelease(server) {
    const request = server.request;
    if (!request) return server.hasPartner ? ['ask-delay', 'ask-partner'] : ['ask-delay'];
    if (!request.ready) return ['cancel'];
    return ['reveal', 'restore', 'renew', 'cancel'];
}

function guardianWaiting(request) {
    if (!request || request.ready) return '';
    if (request.method === 'partner') return 'Waiting for your accountability partner to approve.';
    return `The password is released in ${guardianClock(request.remainingMs)}.`;
}

const guardianButtons = {
    setup: ['Turn on uninstall protection', turnOnGuardian],
    cancel: ['Cancel this request', () => invoke('guardian_server', { step: 'cancel' })],
    reveal: ['Show the password', showGuardianPasswords],
    restore: ['Make me an administrator again', async () => {
        await invoke('guardian_computer', { step: 'restore' });
        guardianForget();
        await closeGuardian();
        return false;
    }],
    renew: ['Lock again with a new password', () => invoke('guardian_computer', { step: 'renew' })],
};

async function turnOnGuardian() {
    const signOutInMs = await invoke('guardian_computer', { step: 'setup' });
    if (!signOutInMs) return true;
    guardianForget();
    guardianShown = '';
    const body = guardianById('guardianBody');
    body.textContent = '';
    guardianById('guardianActions').textContent = '';
    const notice = guardianElement('p', '');
    body.appendChild(notice);
    guardianTick(signOutInMs, left => {
        notice.textContent = `Uninstall protection is on. Windows signs you out in ${guardianClock(left)}. Save your work now.`;
    }, () => {});
    return false;
}

async function showGuardianPasswords() {
    const { passwords } = await invoke('guardian_reveal');
    if (!guardianIsOpen()) return false;
    const list = guardianById('guardianPasswords');
    list.textContent = '';
    if (passwords.length > 1) {
        list.appendChild(guardianElement('li', 'An earlier change did not finish, so try these in order:'));
    }
    passwords.forEach(password => list.appendChild(guardianElement('li', password, 'password')));
    return false;
}

function guardianById(id) {
    return document.getElementById(id);
}

function guardianElement(tag, text, className) {
    const node = document.createElement(tag);
    node.textContent = text;
    if (className) node.className = className;
    return node;
}

function guardianSay(text, warning) {
    const message = guardianById('guardianMessage');
    message.textContent = text;
    message.className = warning ? 'warning' : '';
}

async function guardianRun(action) {
    try {
        guardianSay('');
        await action();
    } catch (error) {
        guardianSay(String(error), true);
    }
}

function guardianIsOpen() {
    return !guardianById('guardianModal').hidden;
}

function guardianClear() {
    clearInterval(guardianTimer);
    guardianShown = '';
    guardianById('guardianBody').textContent = '';
    guardianById('guardianActions').textContent = '';
    guardianById('guardianPasswords').textContent = '';
}

function openGuardian() {
    guardianClear();
    guardianById('guardianModal').hidden = false;
    if (guardianReady) guardianShow(guardianKept());
    return guardianRun(loadGuardian);
}

async function closeGuardian() {
    guardianById('guardianModal').hidden = true;
    guardianClear();
    guardianSay('');
    const on = await invoke('guardian_switch').catch(() => null);
    if (on !== null) guardianById('uninstallProtection').checked = on;
    await prefetchGuardian();
}

function guardianActionButton(name) {
    const [label, action] = guardianButtons[name];
    const node = guardianElement('button', label);
    node.addEventListener('click', async () => {
        node.disabled = true;
        await guardianRun(async () => {
            if (name === 'setup' && !guardianById('guardianAgree').checked) {
                guardianSay('Tick the box first.', true);
                return;
            }
            guardianSay('Working...');
            const reload = await action();
            guardianSay('');
            if (reload !== false) {
                guardianShown = '';
                await loadGuardian();
            }
        });
        node.disabled = false;
    });
    return node;
}

const guardianMethods = { delay: 'Wait for the time delay', partner: 'Ask my accountability partner' };

function guardianAsk(hasPartner) {
    const confirm = guardianElement('button', 'Confirm');
    let method = hasPartner ? null : 'delay';
    confirm.disabled = !method;
    if (hasPartner) {
        Object.entries(guardianMethods).forEach(([value, text]) => {
            const label = guardianElement('label', ` ${text}`);
            const radio = document.createElement('input');
            radio.type = 'radio';
            radio.name = 'guardianMethod';
            radio.style.width = 'auto';
            radio.addEventListener('change', () => {
                method = value;
                confirm.disabled = false;
            });
            label.prepend(radio);
            guardianById('guardianBody').appendChild(label);
        });
    }
    confirm.addEventListener('click', async () => {
        confirm.disabled = true;
        await guardianRun(async () => {
            await invoke('guardian_server', { step: 'ask', method });
            guardianShown = '';
            await loadGuardian();
        });
        confirm.disabled = false;
    });
    return confirm;
}

async function turnOffGuardian() {
    const choice = await invoke('get_change_approval').catch(() => 'ask');
    if (choice !== 'delay' && choice !== 'partner') return openGuardian();
    const overview = await invoke('guardian_overview').catch(() => null);
    const server = overview && overview.eligible ? overview.server : null;
    if (!server || !server.locked || server.request || (choice === 'partner' && !server.hasPartner)) {
        return openGuardian();
    }
    try {
        await invoke('guardian_server', { step: 'ask', method: choice });
    } catch (error) {
        await openGuardian();
        return guardianSay(String(error), true);
    }
    guardianForget();
    return choice === 'partner' ? openGuardian() : prefetchGuardian();
}

function guardianBar(request) {
    const track = guardianElement('div', '', 'guardianTrack');
    const bar = guardianElement('div', '', 'guardianBar');
    track.appendChild(bar);
    const fill = left => {
        bar.style.width = `${Math.round(100 * (1 - Math.min(left, request.totalMs) / request.totalMs))}%`;
    };
    return { track, fill };
}

function guardianNotes(notes) {
    const list = guardianElement('ul', '');
    notes.forEach(note => list.appendChild(guardianElement('li', note)));
    return list;
}

async function guardianFetch(early) {
    const computer = await invoke('guardian_local');
    if (computer && !computer.problem) {
        const known = { server: { request: null }, computer };
        if (computer.admin) return { eligible: true, ...known };
        if (early) early(known);
    }
    return invoke('guardian_overview');
}

function guardianKeep(overview) {
    guardianReady = { overview, at: Date.now() };
    if (typeof localStorage !== 'undefined') localStorage.setItem(GUARDIAN_SAVED, JSON.stringify(guardianReady));
}

function guardianKept() {
    const { overview, at } = guardianReady;
    const request = overview.server && overview.server.request;
    if (!request || request.remainingMs === undefined) return overview;
    const remainingMs = Math.max(0, request.remainingMs - (Date.now() - at));
    return { ...overview, server: { ...overview.server, request: { ...request, remainingMs } } };
}

async function prefetchGuardian() {
    await guardianFetch().then(guardianKeep).catch(() => {});
}

function guardianShow(overview) {
    const key = JSON.stringify(overview);
    if (key === guardianShown) return;
    guardianShown = key;
    guardianRender(overview);
}

async function loadGuardian() {
    const overview = await guardianFetch(known => {
        if (guardianReady || !guardianIsOpen()) return;
        const body = guardianById('guardianBody');
        body.textContent = '';
        body.appendChild(guardianNotes(guardianScreen(known).notes));
    });
    guardianKeep(overview);
    if (guardianIsOpen()) guardianShow(overview);
}

function guardianRender(overview) {
    const body = guardianById('guardianBody');
    const actions = guardianById('guardianActions');
    clearInterval(guardianTimer);
    body.textContent = '';
    actions.textContent = '';
    guardianById('guardianPasswords').textContent = '';
    if (!overview.eligible) {
        body.appendChild(guardianElement('p', 'Sign in with Google to use this.'));
        return;
    }
    const screen = guardianScreen(overview);
    const notes = guardianNotes(screen.notes);
    const { problem, serviceOff } = overview.computer;
    if (problem && !serviceOff) notes.children[0].className = 'warning';
    body.appendChild(notes);
    const request = overview.server.request;
    const waiting = guardianWaiting(request);
    if (waiting) {
        const line = guardianElement('p', waiting);
        body.appendChild(line);
        if (request.method !== 'partner') {
            const progress = request.totalMs > 0 ? guardianBar(request) : null;
            if (progress) body.appendChild(progress.track);
            guardianTick(Math.max(request.remainingMs, 3000), left => {
                line.textContent = guardianWaiting({ ...request, remainingMs: left });
                if (progress) progress.fill(left);
            }, () => {
                guardianShown = '';
                loadGuardian().catch(() => {});
            });
        }
    }
    if (screen.actions.includes('setup')) {
        const label = guardianElement('label', ` ${guardianErase}`);
        const box = document.createElement('input');
        box.type = 'checkbox';
        box.id = 'guardianAgree';
        box.style.width = 'auto';
        label.prepend(box);
        body.appendChild(label);
    }
    if (screen.actions.some(name => name.startsWith('ask-'))) {
        actions.appendChild(guardianAsk(screen.actions.includes('ask-partner')));
    }
    screen.actions.filter(name => !name.startsWith('ask-'))
        .forEach(name => actions.appendChild(guardianActionButton(name)));
}

if (typeof module !== 'undefined') {
    module.exports = { guardianScreen, guardianWaiting, guardianTime, guardianClock, guardianTick, openGuardian, closeGuardian, prefetchGuardian, turnOffGuardian };
}
