const guardianErase = 'I understand that my Windows account will no longer be an administrator, and that Windows will sign me out.';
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
    'Turning this on creates a second administrator called EagleGuardian and makes your account a standard one. Its password is kept encrypted on the server and given back only after your delay or your partner\u2019s approval.',
    'Protective Service stays on, because it makes the change and gives your account back later.',
    'Windows signs you out 60 seconds after you turn this on, and anything not saved is lost. Save your work first.',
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
            'Your Windows account is an administrator, so Eagle Blocker can be removed at any time.',
            ...guardianWarnings,
        ];
        if (computer.other_admins.length) {
            notes.push(`These other accounts are administrators and can still remove the app: ${computer.other_admins.join(', ')}.`);
        }
        return { notes, actions: ['setup'] };
    }
    if (!computer.locked) {
        return { notes: ['Your Windows account is already not an administrator, so there is nothing to lock here.'], actions: [] };
    }
    return {
        notes: ['Uninstall protection is on. Removing Eagle Blocker needs the EagleGuardian password.'],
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
    const body = byId('guardianBody');
    body.textContent = '';
    const notice = element('p', '');
    body.appendChild(notice);
    guardianTick(signOutInMs, left => {
        notice.textContent = `Uninstall protection is on. Windows signs you out in ${guardianClock(left)}. Save your work now.`;
    }, () => {});
    return false;
}

async function showGuardianPasswords() {
    const { passwords } = await invoke('guardian_reveal');
    const list = byId('guardianPasswords');
    list.textContent = '';
    if (passwords.length > 1) {
        list.appendChild(element('li', 'An earlier change did not finish, so try these in order:'));
    }
    passwords.forEach(password => list.appendChild(element('li', password, 'password')));
    return false;
}

function guardianActionButton(name) {
    const [label, action] = guardianButtons[name];
    const node = button(label, async () => {
        if (name === 'setup' && !byId('guardianAgree').checked) {
            say('Tick the box first.');
            return;
        }
        say('Working...');
        const reload = await action();
        say('');
        if (reload !== false) await loadGuardian();
    }, name === 'setup' || name === 'restore' ? 'danger' : undefined);
    return node;
}

async function loadGuardian() {
    clearInterval(guardianTimer);
    const overview = await invoke('guardian_overview');
    const body = byId('guardianBody');
    body.textContent = '';
    byId('guardianPasswords').textContent = '';
    if (!overview.eligible) {
        body.appendChild(element('p', 'Sign in with Google to use this.'));
        return;
    }
    const screen = guardianScreen(overview);
    screen.notes.forEach(note => body.appendChild(element('p', note)));
    const request = overview.server.request;
    const waiting = guardianWaiting(request);
    if (waiting) {
        const line = element('p', waiting);
        body.appendChild(line);
        if (request.method !== 'partner') {
            guardianTick(Math.max(request.remainingMs, 3000), left => {
                line.textContent = guardianWaiting({ ...request, remainingMs: left });
            }, () => loadGuardian().catch(() => {}));
        }
    }
    if (screen.actions.includes('setup')) {
        const label = element('label', ` ${guardianErase}`);
        const box = document.createElement('input');
        box.type = 'checkbox';
        box.id = 'guardianAgree';
        box.style.width = 'auto';
        label.prepend(box);
        body.appendChild(label);
        body.appendChild(document.createElement('br'));
    }
    screen.actions.forEach(name => body.appendChild(guardianActionButton(name)));
}

if (typeof module !== 'undefined') {
    module.exports = { guardianScreen, guardianWaiting, guardianTime, guardianClock, guardianTick };
}
