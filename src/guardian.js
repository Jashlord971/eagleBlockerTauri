const guardianErase = 'I understand I will lose administrator rights and be signed out.';
let guardianTimer = null;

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
    'ask-delay': ['Get the password after my time delay', () => invoke('guardian_server', { step: 'ask', method: 'delay' })],
    'ask-partner': ['Ask my accountability partner', () => invoke('guardian_server', { step: 'ask', method: 'partner' })],
    cancel: ['Cancel this request', () => invoke('guardian_server', { step: 'cancel' })],
    reveal: ['Show the password', showGuardianPasswords],
    restore: ['Make me an administrator again', () => invoke('guardian_computer', { step: 'restore' })],
    renew: ['Lock again with a new password', () => invoke('guardian_computer', { step: 'renew' })],
};

async function turnOnGuardian() {
    const signOutInMs = await invoke('guardian_computer', { step: 'setup' });
    if (!signOutInMs) return true;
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

function guardianSay(text) {
    guardianById('guardianMessage').textContent = text;
}

async function guardianRun(action) {
    try {
        guardianSay('');
        await action();
    } catch (error) {
        guardianSay(String(error));
    }
}

function guardianIsOpen() {
    return !guardianById('guardianModal').hidden;
}

function guardianClear() {
    clearInterval(guardianTimer);
    guardianById('guardianBody').textContent = '';
    guardianById('guardianActions').textContent = '';
    guardianById('guardianPasswords').textContent = '';
}

function openGuardian() {
    guardianClear();
    guardianById('guardianModal').hidden = false;
    return guardianRun(async () => {
        guardianSay('Loading...');
        await loadGuardian();
        guardianSay('');
    });
}

async function closeGuardian() {
    guardianById('guardianModal').hidden = true;
    guardianClear();
    guardianSay('');
    const on = await invoke('guardian_switch').catch(() => null);
    if (on !== null) guardianById('uninstallProtection').checked = on;
}

function guardianActionButton(name) {
    const [label, action] = guardianButtons[name];
    const node = guardianElement('button', label);
    node.addEventListener('click', async () => {
        node.disabled = true;
        await guardianRun(async () => {
            if (name === 'setup' && !guardianById('guardianAgree').checked) {
                guardianSay('Tick the box first.');
                return;
            }
            guardianSay('Working...');
            const reload = await action();
            guardianSay('');
            if (reload !== false) await loadGuardian();
        });
        node.disabled = false;
    });
    return node;
}

function guardianNotes(notes) {
    const list = guardianElement('ul', '');
    notes.forEach(note => list.appendChild(guardianElement('li', note)));
    return list;
}

async function loadGuardian() {
    clearInterval(guardianTimer);
    const computer = await invoke('guardian_local');
    if (!guardianIsOpen()) return;
    if (computer && !computer.problem) {
        const early = { server: { request: null }, computer };
        if (computer.admin) {
            guardianRender({ eligible: true, ...early });
            return;
        }
        const body = guardianById('guardianBody');
        body.textContent = '';
        body.appendChild(guardianNotes(guardianScreen(early).notes));
    }
    const overview = await invoke('guardian_overview');
    if (!guardianIsOpen()) return;
    guardianRender(overview);
}

function guardianRender(overview) {
    const body = guardianById('guardianBody');
    const actions = guardianById('guardianActions');
    body.textContent = '';
    actions.textContent = '';
    guardianById('guardianPasswords').textContent = '';
    if (!overview.eligible) {
        body.appendChild(guardianElement('p', 'Sign in with Google to use this.'));
        return;
    }
    const screen = guardianScreen(overview);
    body.appendChild(guardianNotes(screen.notes));
    const request = overview.server.request;
    const waiting = guardianWaiting(request);
    if (waiting) {
        const line = guardianElement('p', waiting);
        body.appendChild(line);
        if (request.method !== 'partner') {
            guardianTick(Math.max(request.remainingMs, 3000), left => {
                line.textContent = guardianWaiting({ ...request, remainingMs: left });
            }, () => loadGuardian().catch(() => {}));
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
    screen.actions.forEach(name => actions.appendChild(guardianActionButton(name)));
}

if (typeof module !== 'undefined') {
    module.exports = { guardianScreen, guardianWaiting, guardianTime, guardianClock, guardianTick, openGuardian, closeGuardian };
}
