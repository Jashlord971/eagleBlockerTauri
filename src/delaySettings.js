const { invoke } = window.__TAURI__.tauri;
const settingId = 'delayTimeOut';

async function validateForm() {
    return shouldDisableConfirmButton()
        .then(result => {
            const confirmBtn = document.getElementById('confirmBtn');
            confirmBtn.disabled = result;
        })
        .catch(error => console.log(error));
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

            const customDays = parseFloat(document.getElementById('customDays')['value']);
            if (isNaN(customDays) || customDays <= 0) {
                return true;
            }
            const millis = customDays * 24 * 60 * 60 * 1000;
            return millis === delayTimeoutValue;
        })
        .catch(error => {
            console.log("Encountered error while disabling confirmation button");
            console.log(error);
            return false;
        });
}


function getSelectedValue(selectedValues){
    if(!selectedValues){
        return null;
    }
    const selectedValue = eval(selectedValues['value']);
    if (selectedValue === 'custom') {
        const customDays = document.getElementById('customDays');
        const days = parseFloat(customDays['value']);
        if (isNaN(days) || days <= 0) {
            alert("Please enter a valid custom delay in days.");
            return;
        }
        return days * 24 * 60 * 60 * 1000;
    }
    else {
        return parseInt(selectedValue);
    }
}

function initializeConfirmButton(confirmBtn){
    if(!confirmBtn){
        return;
    }

    confirmBtn.addEventListener('click', async () => {
        const selector = 'input[name="delay"]:checked';
        const selectedValues = document.querySelector(selector);
        const selectedValue = getSelectedValue(selectedValues);

        return getCurrentDelayTimeout()
            .then(delayTimeoutValue => {
                if(selectedValue === delayTimeoutValue){
                    return;
                }
                if (selectedValue > delayTimeoutValue) {
                    setDelayTimeOut(selectedValue)
                        .then(() => {
                            confirmBtn.disabled = true;
                            location.reload();
                        });
                }
                else {
                    const payload = {
                        settingId,
                        targetTimeout: selectedValue
                    };
                    invoke('start_countdown_timer', payload)
                        .then(() => showProgressBar(delayTimeoutValue, delayTimeoutValue))
                        .catch(error => alert(String(error)));
                }
            })
            .catch(error => {
                console.log("Encountered error while disabling confirmation button");
                console.log(error);
            });
    });
}

async function initializePartnerButton(confirmBtn){
    if(!confirmBtn || !(await invoke('partner_email').catch(() => null))){
        return;
    }
    const partnerBtn = document.createElement('button');
    partnerBtn.textContent = 'Ask my partner';
    partnerBtn.className = confirmBtn.className;
    confirmBtn.after(partnerBtn);
    partnerBtn.addEventListener('click', async () => {
        const target = getSelectedValue(document.querySelector('input[name="delay"]:checked'));
        if(!target || target >= await getCurrentDelayTimeout()){
            alert('Choose a shorter delay to ask your partner about.');
            return;
        }
        invoke('ask_partner', {settingId, target: Math.round(target)})
            .then(() => alert('Request sent. The delay changes if your partner approves it.'))
            .catch(error => alert(String(error)));
    });
}

async function initializeApprovalMode(){
    const message = document.getElementById('approvalMessage');
    const options = document.querySelectorAll('input[name="approval"]');
    const show = async () => {
        const mode = await invoke('approval_mode');
        options.forEach(option => option.checked = option.value === mode);
    };
    options.forEach(option => option.addEventListener('change', async () => {
        message.textContent = '';
        try {
            if (option.value === 'partner') {
                await invoke('use_partner_approval');
            } else if (await invoke('approval_mode') === 'partner') {
                await invoke('open_dialog', {kind: 'confirm', key: 'approvalMode', displayName: '', title: 'Go back to a time delay'});
            }
        } catch (error) {
            message.textContent = String(error);
        }
        await show();
    }));
    window.__TAURI__.event.listen('preferences-updated', show);
    await show();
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

function showProgressBar(timeRemaining, currentTimeout){
    const delayTimesDialog = document.getElementById("delayTimes");
    const progressContainer = document.getElementById('progressContainer');

    delayTimesDialog.style.display = 'none';
    progressContainer.style.display = 'block';

    const endTime = Date.now() + timeRemaining;

    const updateProgress = () => {
        const remaining = Math.max(endTime - Date.now(), 0);
        const percent = 100 - Math.floor((remaining / currentTimeout) * 100);

        document.getElementById('timeRemaining').innerText = `${Math.ceil(remaining / 1000)}s`;
        document.getElementById('progressBar').style.width = `${percent}%`;

        if (remaining <= 0) {
            clearInterval(interval);
            progressContainer.style.display = 'none';
            delayTimesDialog.style.display = 'block';

            const confirmBtn = document.getElementById('confirmBtn');
            confirmBtn.disabled = true;
        }
    };

    updateProgress();
    const interval = setInterval(updateProgress, 1000);
}

async function initializeOverlayTimeout(){
    const key = 'overlayTimeout';
    const select = document.getElementById(key);
    const notice = document.getElementById('overlayTimeoutNotice');
    if(!select){
        return;
    }

    let current = await invoke('get_overlay_timeout');
    select.value = String(current);

    const say = text => {
        notice.textContent = text || '';
        notice.hidden = !text;
    };

    const refresh = async () => {
        current = await invoke('get_overlay_timeout');
        select.value = String(current);
        const status = await invoke('get_change_status', {settingId: key}).catch(() => null);
        if(status && status.isChanging){
            say('A change to this setting is waiting on its delay or approval. Pick a value to see its status.');
        }
    };

    const openStatus = () => invoke('open_dialog', {kind: 'confirm', key, displayName: '', title: 'Delay Status'})
        .catch(error => console.error('open status failed', error));

    await refresh();
    window.__TAURI__.event.listen('preferences-updated', refresh);

    select.addEventListener('change', async () => {
        const target = Number(select.value);
        say('');
        if(target === current){
            return;
        }
        const status = await invoke('get_change_status', {settingId: key}).catch(() => null);
        if(status && status.isChanging){
            select.value = String(current);
            openStatus();
            return;
        }
        if(target > current){
            try{
                await invoke('save_preference', {key, value: target});
                current = target;
            }
            catch(error){
                console.log(error);
                select.value = String(current);
                say('That change could not be saved.');
            }
            return;
        }
        select.value = String(current);
        try{
            const mode = await invoke('approval_mode').catch(() => 'delay');
            if(mode === 'partner'){
                await invoke('ask_partner', {settingId: key, target});
                say('Request sent. The timeout changes if your partner approves it.');
                return;
            }
            await invoke('start_countdown_timer', {settingId: key, targetTimeout: target});
            openStatus();
        }
        catch(error){
            console.log(error);
            say('That change could not be started.');
        }
    });
}

async function initializeOverlayMessage(){
    const box = document.getElementById('overlayMessage');
    const count = document.getElementById('overlayMessageCount');
    const notice = document.getElementById('overlayMessageNotice');
    const save = document.getElementById('overlayMessageSave');
    const reset = document.getElementById('overlayMessageReset');
    if(!box || !save || !reset){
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

    box.value = await invoke('get_overlay_message');
    refreshCount();
    box.addEventListener('input', () => {
        say('');
        refreshCount();
    });

    const store = async (text) => {
        say('');
        try{
            box.value = await invoke('set_overlay_message', {message: text});
            refreshCount();
            say('Saved.', false);
        }
        catch(error){
            say(String(error), true);
        }
    };

    save.addEventListener('click', () => store(box.value));
    reset.addEventListener('click', async () => {
        const defaultText = await invoke('default_overlay_message');
        await store(defaultText);
    });
}

async function init(){
    const customRadio = document.getElementById('customRadio');
    const customInput = document.getElementById('customInput');

    const confirmBtn = document.getElementById('confirmBtn');
    const delayTimesDialog = document.getElementById("delayTimes");
    const progressContainer = document.getElementById('progressContainer');

    initializeConfirmButton(confirmBtn);
    void initializePartnerButton(confirmBtn);
    void initializeApprovalMode();
    void initializeOverlayTimeout();
    void initializeOverlayMessage();
    initializeCancelButton(confirmBtn, progressContainer, delayTimesDialog);

    const customDays = document.getElementById('customDays');
    customDays.addEventListener('input', validateForm);

    document.querySelectorAll('input[name="delay"]').forEach(radio => {
        radio.addEventListener('change', () => {
            customInput.style.display = customRadio['checked'] ? 'block' : 'none';
            void validateForm();
        });
    });

    setCurrentDelayTimeout(customInput, customDays, customRadio)
        .then(() => console.log("Successfully set current delay timeout"))
        .catch(error => console.log(error));

    invoke('get_delay_change_status')
        .then(status => {
            if (status && status.isChanging) {
                showProgressBar(status.timeRemaining, status.delayTimeOutAtTimeOfChange);
            }
        })
        .catch(error => {
            console.log("Encountered error while getting delay change status");
            console.log(error);
        });

    void validateForm();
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
        .catch(error => console.log(error));
}

void init();