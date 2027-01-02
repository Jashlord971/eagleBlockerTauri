const { invoke } = window.__TAURI__.tauri;
const settingId = 'delayTimeOut';
const DAY_MS = 24 * 60 * 60 * 1000;
const MAX_CUSTOM_DAYS = 1000;

function customDelayProblem(text){
    const days = parseFloat(text);
    if(isNaN(days) || days <= 0){
        return 'Please enter a valid custom delay in days.';
    }
    if(days > MAX_CUSTOM_DAYS){
        return 'The longest custom delay is ' + MAX_CUSTOM_DAYS + ' days.';
    }
    return null;
}

function showDelayError(text){
    const element = document.getElementById('delayError');
    if(!element){
        return;
    }
    element.textContent = text || '';
    element.hidden = !text;
}

function errorText(error){
    return error && error.message ? error.message : String(error);
}

async function validateForm() {
    return shouldDisableConfirmButton()
        .then(result => {
            const confirmBtn = document.getElementById('confirmBtn');
            confirmBtn.disabled = result;
        })
        .catch(() => {});
}

function getDelayTimeout(){
    return invoke('get_delay_time_out');
}

async function getCurrentDelayTimeout(){
    const defaultDelay = 180000;
    return getDelayTimeout()
            .then(delayTimeout => delayTimeout)
            .catch(error => {
                console.error("Encountered an error when getting the current delayTimeOut: " + error.message);
                return defaultDelay;
            });
}

function shouldDisableConfirmButton() {
    showDelayError('');
    const selected = document.querySelector('input[name="delay"]:checked');
    if (!selected) {
        return Promise.resolve(true);
    }

    return getCurrentDelayTimeout()
        .then(delayTimeoutValue => {
            const value = selected['value'];

            if (value !== 'custom') {
                try {
                    const currentValue = eval(value);
                    return currentValue === delayTimeoutValue;
                } catch {
                    return false;
                }
            }

            const typed = document.getElementById('customDays')['value'];
            const problem = customDelayProblem(typed);
            if (problem) {
                showDelayError(typed.trim() === '' ? '' : problem);
                return true;
            }
            return Math.round(parseFloat(typed) * DAY_MS) === delayTimeoutValue;
        })
        .catch(() => {
            return false;
        });
}


function getSelectedValue(selectedValues){
    if(!selectedValues){
        return null;
    }
    if(selectedValues['value'] === 'custom'){
        const typed = document.getElementById('customDays')['value'];
        const problem = customDelayProblem(typed);
        if(problem){
            throw new Error(problem);
        }
        return Math.round(parseFloat(typed) * DAY_MS);
    }
    return parseInt(eval(selectedValues['value']));
}

function initializeConfirmButton(confirmBtn){
    if(!confirmBtn){
        return;
    }

    confirmBtn.addEventListener('click', async () => {
        showDelayError('');
        try{
            const selectedValue = getSelectedValue(document.querySelector('input[name="delay"]:checked'));
            if(selectedValue === null){
                return;
            }
            const delayTimeoutValue = await getCurrentDelayTimeout();
            if(selectedValue === delayTimeoutValue){
                return;
            }
            if(selectedValue > delayTimeoutValue){
                await setDelayTimeOut(selectedValue);
                confirmBtn.disabled = true;
                await refreshScreen();
            }
            else{
                await openDelayDialog(selectedValue);
            }
        }
        catch(error){
            showDelayError(errorText(error));
        }
    });
}

function openDelayDialog(target){
    return invoke('open_dialog', {kind: 'confirm', key: settingId, displayName: '', title: 'Shorten the delay', target});
}

function setDelayTimeOut(selectedValue){
    return invoke('save_preference', {key: settingId, value: selectedValue});
}

function initializeCancelButton(confirmBtn, progressContainer, delayTimesDialog){
    const cancelButton = document.getElementById("cancelBtn");
    cancelButton.addEventListener('click', () => {
        confirmBtn.disabled = true;
        progressContainer.style.display = 'none';
        delayTimesDialog.style.display = 'block';
        invoke('cancel_countdown_timer', {settingId});
    });
}

const refreshers = [];
const pendingCards = {};
let progressTimer = null;

function keepCurrent(refresh){
    refreshers.push(refresh);
    return refresh();
}

function refreshScreen(){
    return Promise.allSettled(refreshers.map(refresh => refresh()));
}

function hideProgressBar(){
    clearInterval(progressTimer);
    document.getElementById('progressContainer').style.display = 'none';
    document.getElementById('delayTimes').style.display = 'block';
}

function showProgressBar(timeRemaining, currentTimeout){
    const delayTimesDialog = document.getElementById("delayTimes");
    const progressContainer = document.getElementById('progressContainer');

    delayTimesDialog.style.display = 'none';
    progressContainer.style.display = 'block';

    const endTime = Date.now() + timeRemaining;
    const total = Number(currentTimeout) || Number(timeRemaining) || 1;

    const updateProgress = () => {
        const remaining = Math.max(endTime - Date.now(), 0);
        const percent = Math.min(100, Math.max(0, 100 - Math.floor((remaining / total) * 100)));

        document.getElementById('timeRemaining').innerText = `${Math.ceil(remaining / 1000)}s`;
        document.getElementById('progressBar').style.width = `${percent}%`;

        if (remaining <= 0) {
            hideProgressBar();

            const confirmBtn = document.getElementById('confirmBtn');
            confirmBtn.disabled = true;
        }
    };

    clearInterval(progressTimer);
    progressTimer = setInterval(updateProgress, 1000);
    updateProgress();
}

async function showPendingChange(key, controlId){
    const control = document.getElementById(controlId);
    const card = control && control.closest('.modal-content');
    if(!card){
        return;
    }
    const status = await invoke('get_change_status', {settingId: key}).catch(() => null);
    const shown = pendingCards[controlId];
    if(shown){
        clearInterval(shown.timer);
        shown.box.remove();
        delete pendingCards[controlId];
        card.querySelectorAll('.radio-group, .button-group').forEach(node => { node.style.display = ''; });
    }
    if(!status || !status.isChanging){
        return;
    }

    card.querySelectorAll('.radio-group, .button-group').forEach(node => { node.style.display = 'none'; });

    const box = document.createElement('div');
    box.className = 'pending-change';
    const label = document.createElement('p');
    const cancel = document.createElement('button');
    cancel.className = 'pending-cancel';
    cancel.addEventListener('click', async () => {
        cancel.disabled = true;
        await invoke(status.awaitingPartner ? 'cancel_request' : 'cancel_countdown_timer', {settingId: key});
        await refreshScreen();
    });
    box.appendChild(label);
    const entry = {box, timer: null};
    pendingCards[controlId] = entry;

    if(status.awaitingPartner){
        label.textContent = 'Waiting for your accountability partner to approve this change.';
        cancel.textContent = 'Cancel request';
        box.appendChild(cancel);
        card.appendChild(box);
        return;
    }

    const track = document.createElement('div');
    track.className = 'pending-track';
    const bar = document.createElement('div');
    bar.className = 'pending-bar';
    track.appendChild(bar);
    cancel.textContent = 'Cancel';
    box.appendChild(track);
    box.appendChild(cancel);
    card.appendChild(box);

    const endTime = Date.now() + status.timeRemaining;
    const total = Number(status.delayTimeOutAtTimeOfChange) || Number(status.timeRemaining) || 1;
    const update = () => {
        const remaining = Math.max(endTime - Date.now(), 0);
        label.textContent = `Change in progress. Time remaining: ${Math.ceil(remaining / 1000)}s`;
        bar.style.width = `${Math.min(100, Math.max(0, 100 - Math.floor((remaining / total) * 100)))}%`;
        if(remaining <= 0){
            clearInterval(entry.timer);
            setTimeout(refreshScreen, 1500);
        }
    };
    entry.timer = setInterval(update, 1000);
    update();
}

async function initializeOverlayTimeout(){
    const key = 'overlayTimeout';
    const radios = Array.from(document.querySelectorAll('input[name="overlayTimeoutChoice"]'));
    const confirm = document.getElementById('overlayTimeoutConfirm');
    const notice = document.getElementById('overlayTimeoutNotice');
    if(radios.length === 0 || !confirm){
        return;
    }

    let current = await invoke('get_overlay_timeout');

    const say = text => {
        notice.textContent = text || '';
        notice.hidden = !text;
    };

    const chosen = () => radios.find(radio => radio.checked);

    const select = value => {
        radios.forEach(radio => {
            radio.checked = radio.value === String(value);
        });
    };

    const updateConfirm = () => {
        const picked = chosen();
        confirm.disabled = !picked || Number(picked.value) === current;
    };

    const refresh = async () => {
        current = await invoke('get_overlay_timeout');
        select(current);
        updateConfirm();
    };

    const openStatus = () => invoke('open_dialog', {kind: 'confirm', key, displayName: '', title: 'Delay Status'})
        .catch(error => console.error('open status failed', error));

    await keepCurrent(refresh);
    window.__TAURI__.event.listen('preferences-updated', refresh);

    radios.forEach(radio => radio.addEventListener('change', () => {
        say('');
        updateConfirm();
    }));

    confirm.addEventListener('click', async () => {
        const picked = chosen();
        if(!picked){
            return;
        }
        const target = Number(picked.value);
        say('');
        if(target === current){
            return;
        }
        const status = await invoke('get_change_status', {settingId: key}).catch(() => null);
        if(status && status.isChanging){
            select(current);
            updateConfirm();
            openStatus();
            return;
        }
        if(target > current){
            try{
                await invoke('save_preference', {key, value: target});
                current = target;
                updateConfirm();
            }
            catch(error){
                select(current);
                updateConfirm();
                say('That change could not be saved.');
            }
            return;
        }
        select(current);
        updateConfirm();
        try{
            await invoke('open_dialog', {kind: 'confirm', key, displayName: '', title: 'Shorten the overlay timeout', target});
        }
        catch(error){
            say('That change could not be started.');
        }
    });
}

async function initializeChangeApproval(){
    const key = 'changeApproval';
    const codes = {ask: 0, delay: 1, partner: 2};
    const radios = Array.from(document.querySelectorAll('input[name="changeApprovalChoice"]'));
    const confirm = document.getElementById('changeApprovalConfirm');
    const notice = document.getElementById('changeApprovalNotice');
    const partnerRadio = document.getElementById('changeApprovalPartner');
    if(radios.length === 0 || !confirm){
        return;
    }

    const account = await invoke('get_account').catch(() => null);
    partnerRadio.disabled = !(account && account.uid);
    let current = await invoke('get_change_approval');

    const say = text => {
        notice.textContent = text || '';
        notice.hidden = !text;
    };
    const chosen = () => radios.find(radio => radio.checked);
    const select = value => radios.forEach(radio => {
        radio.checked = radio.value === value;
    });
    const updateConfirm = () => {
        const picked = chosen();
        confirm.disabled = !picked || picked.value === current;
    };
    const refresh = async () => {
        current = await invoke('get_change_approval');
        select(current);
        updateConfirm();
    };

    await keepCurrent(refresh);
    if(partnerRadio.disabled){
        say('Sign in with Google to choose your accountability partner.');
    }
    window.__TAURI__.event.listen('preferences-updated', refresh);
    radios.forEach(radio => radio.addEventListener('change', () => {
        say(partnerRadio.disabled ? 'Sign in with Google to choose your accountability partner.' : '');
        updateConfirm();
    }));

    confirm.addEventListener('click', async () => {
        const picked = chosen();
        if(!picked || picked.value === current){
            return;
        }
        say('');
        if(current === 'partner'){
            const status = await invoke('get_change_status', {settingId: key}).catch(() => null);
            select(current);
            updateConfirm();
            const title = status && status.isChanging ? 'Delay Status' : 'Change how changes are approved';
            const target = status && status.isChanging ? undefined : codes[picked.value];
            await invoke('open_dialog', {kind: 'confirm', key, displayName: '', title, target})
                .catch(error => say(String(error)));
            return;
        }
        try{
            await invoke('set_change_approval', {value: picked.value});
            current = picked.value;
            updateConfirm();
        }
        catch(error){
            select(current);
            updateConfirm();
            say(String(error));
        }
    });
}

async function initializeDnsLevel(){
    const choices = Array.from(document.querySelectorAll('input[name="dnsLevel"]'));
    const notice = document.getElementById('dnsLevelNotice');
    const confirm = document.getElementById('dnsLevelConfirm');
    if(!choices.length || !notice || !confirm){
        return;
    }
    let current = 'lenient';
    const chosen = () => choices.find(choice => choice.checked);
    const updateConfirm = () => {
        const picked = chosen();
        confirm.disabled = !picked || picked.value === current;
    };

    const say = text => {
        notice.textContent = text;
        notice.hidden = !text;
    };

    const refresh = async () => {
        const isStrict = await invoke('is_dns_strict').catch(() => false);
        current = isStrict ? 'strict' : 'lenient';
        choices.forEach(choice => { choice.checked = choice.value === current; });
        updateConfirm();
        if(!isStrict){
            say('');
            return;
        }
        if(await invoke('read_preference', {key: 'dnsLenientUnlocked'})){
            say('The delay has passed. Choose Less strict to switch.');
            return;
        }
        const status = await invoke('get_change_status', {settingId: 'dnsLenient'});
        say(status.isChanging ? 'Less strict is waiting for the delay.' : '');
    };

    await keepCurrent(refresh);
    window.__TAURI__.event.listen('preferences-updated', refresh);

    choices.forEach(choice => choice.addEventListener('change', updateConfirm));
    confirm.addEventListener('click', async () => {
        const picked = chosen();
        if(!picked || picked.value === current){
            return;
        }
        confirm.disabled = true;
        try{
            const changed = await invoke('set_dns_level', {isStrict: picked.value === 'strict'});
            await refresh();
            if(!changed){
                await invoke('open_dialog', {kind: 'confirm', key: 'dnsLenient', displayName: '', title: 'Delay Status'});
            }
        }
        catch(error){
            await refresh();
            say(String(error));
        }
    });
}

async function initializeBlockSwitch(key){
    const toggle = document.getElementById(key);
    if(!toggle){
        return;
    }

    const refresh = async () => {
        toggle.checked = await invoke('read_preference', {key});
    };

    await keepCurrent(refresh);
    window.__TAURI__.event.listen('preferences-updated', refresh);

    toggle.addEventListener('change', async () => {
        if(await invoke('read_preference', {key})){
            toggle.checked = true;
            invoke('turn_off_without_delay', {settingId: key})
                .then(turnedOff => turnedOff
                    ? refresh()
                    : invoke('open_dialog', {kind: 'confirm', key, displayName: '', title: 'Delay Status'}))
                .catch(error => console.error('turning off failed', error));
            return;
        }
        try{
            await invoke('save_preference', {key, value: true});
        }
        catch(error){
            toggle.checked = false;
        }
    });
}

async function initializeOverlayMessage(){
    const box = document.getElementById('overlayMessage');
    const count = document.getElementById('overlayMessageCount');
    const notice = document.getElementById('overlayMessageNotice');
    const save = document.getElementById('overlayMessageSave');
    if(!box || !save){
        return;
    }

    const MAX = 250;
    const say = (text, isError) => {
        notice.textContent = text || '';
        notice.style.color = isError ? '#FFA500' : '#7CFC00';
        notice.hidden = !text;
    };
    const refreshCount = () => {
        count.textContent = Array.from(box.value).length + ' / ' + MAX;
    };

    let saved = box.value;
    await keepCurrent(async () => {
        const message = await invoke('get_overlay_message');
        if(box.value === saved){
            box.value = message;
            refreshCount();
        }
        saved = message;
    });
    box.addEventListener('input', () => {
        say('');
        refreshCount();
    });

    const store = async (text) => {
        say('');
        try{
            box.value = await invoke('set_overlay_message', {message: text});
            saved = box.value;
            refreshCount();
        }
        catch(error){
            say(String(error), true);
        }
    };

    save.addEventListener('click', () => store(box.value));
}

const SETTINGS_MEMORY = [
    ['input[type="radio"]', ['checked']],
    ['input[type="checkbox"]', ['checked']],
    ['#customInput', ['display']],
    ['#customDays', ['value']],
    ['#overlayMessage', ['value']],
    ['#overlayMessageCount', ['textContent']],
];

function showPendingChanges(){
    return Promise.all([
        ['overlayTimeout', 'overlayTimeout'],
        ['changeApproval', 'changeApprovalConfirm'],
        ['dnsLenient', 'dnsLevelConfirm'],
        [NEW_INSTALLS_KEY, NEW_INSTALLS_KEY],
        [BLOCK_VMS_KEY, BLOCK_VMS_KEY],
    ].map(([key, controlId]) => showPendingChange(key, controlId)));
}

function init(){
    const confirmBtn = document.getElementById('confirmBtn');
    const delayTimesDialog = document.getElementById("delayTimes");
    const progressContainer = document.getElementById('progressContainer');
    const waiting = document.getElementById('waitingButton');

    initializeConfirmButton(confirmBtn);
    initializeCancelButton(confirmBtn, progressContainer, delayTimesDialog);
    waiting.addEventListener('click', () => openDelayDialog(null));
    window.__TAURI__.event.listen('timer-updated', refreshScreen);

    return openRemembered(screenMemory('settings', SETTINGS_MEMORY), () => Promise.allSettled([
        initializeOverlayTimeout(),
        initializeDnsLevel(),
        initializeBlockSwitch(NEW_INSTALLS_KEY),
        initializeBlockSwitch(BLOCK_VMS_KEY),
        initializeChangeApproval(),
        initializeOverlayMessage(),
        keepCurrent(showPendingChanges),
        initializeDelayChoice(),
    ]));
}

async function initializeDelayChoice(){
    const customRadio = document.getElementById('customRadio');
    const customInput = document.getElementById('customInput');
    const waiting = document.getElementById('waitingButton');

    const customDays = document.getElementById('customDays');
    customDays.addEventListener('input', validateForm);

    document.querySelectorAll('input[name="delay"]').forEach(radio => {
        radio.addEventListener('change', () => {
            customInput.style.display = customRadio['checked'] ? 'block' : 'none';
            void validateForm();
        });
    });

    await keepCurrent(async () => {
        await setCurrentDelayTimeout(customInput, customDays, customRadio);
        const status = await invoke('get_delay_change_status').catch(() => null);
        waiting.hidden = !(status && status.awaitingPartner);
        if (status && !status.awaitingPartner && status.isChanging) {
            showProgressBar(status.timeRemaining, status.delayTimeOutAtTimeOfChange);
        }
        else {
            hideProgressBar();
        }
        await validateForm();
    });
}

function setCurrentDelayTimeout(customInput, customDays, customRadio){
    return getCurrentDelayTimeout()
        .then(delayTimeoutValue => {
            if (isNaN(delayTimeoutValue)){
                return;
            }

            const radioButtons = document.querySelectorAll('input[name="delay"]');

            const matched = Array.from(radioButtons)
                .filter(radio => radio && radio['value'] && radio['value'] !== 'custom')
                .find(radio => {
                    try{
                        const value = eval(radio['value']);
                        return value === delayTimeoutValue;
                    } catch(error){
                        return false;
                    }
                });

            if(matched){
                matched.checked = true;
                customInput.style.display = 'none';
            } else {
                customRadio.checked = true;
                customInput.style.display = 'block';
                const days = delayTimeoutValue / (24 * 60 * 60 * 1000);
                customDays.value = days.toFixed(2);
            }
        })
        .catch(() => {});
}

void init();