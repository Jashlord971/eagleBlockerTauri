function releaseTime(ms) {
    const seconds = Math.ceil(ms / 1000);
    if (seconds < 60) return `${seconds} s`;
    const minutes = Math.ceil(seconds / 60);
    if (minutes < 60) return `${minutes} min`;
    const hours = Math.ceil(minutes / 60);
    return hours < 48 ? `${hours} hours` : `${Math.ceil(hours / 24)} days`;
}

function releaseScreen({ held, hasPartner, request }, waitedMs = 0) {
    if (!held) return { text: '', progress: null, buttons: [] };
    if (!request) {
        return { text: '', progress: null, buttons: hasPartner ? ['free', 'partner'] : ['free'] };
    }
    const remaining = request.method === 'delay' ? Math.max(request.remainingMs - waitedMs, 0) : null;
    if (request.ready || remaining === 0) {
        return { text: 'Your account is free. Press Continue with Google.', progress: null, buttons: [] };
    }
    if (request.method === 'partner') {
        return { text: 'Waiting for your accountability partner to approve.', progress: null, buttons: ['cancel'] };
    }
    return {
        text: `Your account is free in ${releaseTime(remaining)}.`,
        progress: (request.totalMs - remaining) / request.totalMs,
        buttons: ['cancel'],
    };
}

const releaseButtons = {
    free: ['Free this account', { step: 'ask', method: 'delay' }],
    partner: ['Ask my accountability partner', { step: 'ask', method: 'partner' }],
    cancel: ['Cancel', { step: 'cancel' }],
};

let releaseTimer = null;

function stopRelease() {
    clearInterval(releaseTimer);
    releaseTimer = null;
}

const NOTHING_TO_FREE = 'Press Continue with Google first';

function showReleaseProblem(panel, problem) {
    const text = String(problem);
    if (text === NOTHING_TO_FREE) return;
    panel.textContent = '';
    const note = document.createElement('p');
    note.className = 'error';
    note.textContent = `Could not check whether this account can be freed: ${text}`;
    panel.appendChild(note);
}

function showRelease(invoke, panel, message, status) {
    stopRelease();
    const since = Date.now();
    const draw = () => {
        const screen = releaseScreen(status, Date.now() - since);
        panel.textContent = '';
        if (screen.text) {
            const note = document.createElement('p');
            note.textContent = screen.text;
            panel.appendChild(note);
        }
        if (screen.progress !== null) {
            const bar = document.createElement('progress');
            bar.value = screen.progress;
            panel.appendChild(bar);
        }
        screen.buttons.forEach(name => {
            const [label, args] = releaseButtons[name];
            const button = document.createElement('button');
            button.type = 'button';
            button.textContent = label;
            button.addEventListener('click', () => {
                stopRelease();
                button.disabled = true;
                invoke('account_release', args)
                    .then(next => showRelease(invoke, panel, message, next))
                    .catch(error => {
                        message.textContent = String(error);
                        showRelease(invoke, panel, message, status);
                    });
            });
            panel.appendChild(button);
        });
        return screen;
    };
    const first = draw();
    if (first.progress !== null) {
        releaseTimer = setInterval(() => {
            if (draw().progress === null) stopRelease();
        }, 1000);
    } else if (status.request && status.request.method === 'partner' && !status.request.ready) {
        releaseTimer = setInterval(() => {
            invoke('account_release', { step: 'status' })
                .then(next => showRelease(invoke, panel, message, next))
                .catch(() => stopRelease());
        }, 30000);
    }
}

if (typeof module !== 'undefined') {
    module.exports = { releaseScreen, releaseTime, showReleaseProblem };
}
