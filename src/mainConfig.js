const { invoke } = window.__TAURI__.tauri;
const { listen, emit } = window.__TAURI__.event;

let overlayWindow = null;

let tooltipsInitialized = false;

const KEYS = [
    'overlayRestrictedContent',
    "enableProtectiveDNS",
    'blockSettingsSwitch',
    "enforceSafeSearch",
    'watchdogService',
    'screenCaptureProtection'
];

function initTooltips() {
    if (tooltipsInitialized) {
        return;
    }
    tooltipsInitialized = true;

    let tip = document.querySelector('.tooltip-box');
    if (!tip) {
        tip = document.createElement('div');
        tip.className = 'tooltip-box';
        document.body.appendChild(tip);
    }

    const show = (el, e) => {
        const text = el.getAttribute('data-description');
        if (!text) return;
        tip.textContent = text;
        tip.style.display = 'block';
        position(e);
    };

    const hide = () => {
        tip.style.display = 'none';
    };

    const position = (e) => {
        const pad = 12;
        const vw = window.innerWidth;
        const vh = window.innerHeight;
        const rect = tip.getBoundingClientRect();
        let x = e.clientX + pad;
        let y = e.clientY + pad;
        if (x + rect.width > vw) x = Math.max(0, vw - rect.width - pad);
        if (y + rect.height > vh) y = Math.max(0, vh - rect.height - pad);
        tip.style.left = `${x + window.scrollX}px`;
        tip.style.top = `${y + window.scrollY}px`;
        tip.style.position = 'absolute';
    };

    const bind = (el) => {
        el.addEventListener('mouseenter', (e) => show(el, e));
        el.addEventListener('mousemove', position);
        el.addEventListener('mouseleave', hide);
    };

    document.querySelectorAll('.info-icon, .timer-icon').forEach(bind);
}

window.addEventListener('DOMContentLoaded', () => init());

function init(){
    initializeOverlaySwitch();
    initializeEnableProtectiveDns();
    initializeSettingsAndAppProtection();
    initializeSafeSearchProtection();
    initializeWatchdog();
    initializeScreenCaptureProtection();
    initializeOverlayTimeout();
    initializeOverlayMessage();
    listenForRefresh();
    listenForTimerUpdate();
    initTooltips();

    listen("block-data-updated", () => window.location.reload());

    Array.from(KEYS).map(key => showTimerIcon(key));
}

function showTimerIcon(key){
    return invoke('get_change_status', {settingId: key})
        .then(status => {
            if(status && status.isChanging){
                const timerIconKey = "timer-" + key;
                showElement(timerIconKey);
            }
        });
}

function getPreference(key){
    return invoke("read_preference", {key});
}

function saveSharedPreference(key, value = true){
    const args = { key, value };
    return invoke("save_preference", args).then(() => console.log("Preference saved"));
}

function openConfirmationDialog(key){
    if (!key) return;

    invoke('open_dialog', { kind: 'confirm', key, displayName: '', title: 'Delay Status' })
        .catch(error => console.error('openConfirmationDialog failed', error));
}

function openDnsStrictnessLevelDialog(){
    invoke('open_dialog', { kind: 'dns', title: 'DNS strictness level' })
        .catch(error => console.error('openDnsStrictnessLevelDialog failed', error));
}

async function initializeOverlaySwitch() {
    const key = 'overlayRestrictedContent';
    const overlaySwitch = document.getElementById(key);
    if (!overlaySwitch){
        return;
    }

    const isChecked = await getPreference(key);
    overlaySwitch.checked = isChecked;
  
    overlaySwitch.addEventListener('change', async () => {
        const value = await getPreference(key);
        if (value) {
            overlaySwitch.checked = true;
            openConfirmationDialog(key);
        }
        else {
            saveSharedPreference(key);
        } 
    });
}

function showElement(id) {
    const el = document.getElementById(id);
    if (el) {
        el.classList.remove('is-hidden');
    }
}

async function isProtectiveDnsOn(key){
    const valueInDb = await getPreference(key);
    const isDnsMadeSafe = await invoke("is_dns_made_safe");
    return valueInDb && isDnsMadeSafe;
}

async function initializeEnableProtectiveDns(){
    const key = "enableProtectiveDNS";
    const protectiveDnsSwitch = document.getElementById(key);

    if(!protectiveDnsSwitch){
        return;
    }

    const isProtectiveDnsActive = await isProtectiveDnsOn(key);
    protectiveDnsSwitch.checked = isProtectiveDnsActive;

    if(isProtectiveDnsActive){
        void watchLocalDnsNotice();
    }

    const turnOffDns = () => invoke('turn_off_dns')
        .then(() => window.location.reload())
        .catch(error => console.log(error));

    if(await getPreference('dnsUnlocked')){
        protectiveDnsSwitch.checked = true;
        showRowButton('dnsButton', 'Remove lock', turnOffDns);
    }
    else if(isProtectiveDnsActive){
        void initializeDnsLevelButton();
    }

    protectiveDnsSwitch.addEventListener('change', async () => {
        if(await getPreference('dnsUnlocked')){
            protectiveDnsSwitch.checked = true;
            void turnOffDns();
            return;
        }

        const isProtectiveDnsActiveNow = await isProtectiveDnsOn(key);
        if(isProtectiveDnsActiveNow){
            protectiveDnsSwitch.checked = true;
            openConfirmationDialog(key);
        }
        else{
            protectiveDnsSwitch.checked = false;
            openDnsStrictnessLevelDialog();
        }
    });
}

async function watchLocalDnsNotice(){
    const notice = document.getElementById('dnsOffNotice');
    if(!notice){
        return;
    }
    const refresh = async () => {
        const isOff = await invoke('is_local_dns_off').catch(() => false);
        notice.classList.toggle('is-hidden', !isOff);
    };
    await refresh();
    setInterval(refresh, 3000);
}

function showRowButton(id, label, onClick){
    const button = document.getElementById(id);
    button.textContent = label;
    button.onclick = onClick;
    showElement(id);
}

async function initializeDnsLevelButton(){
    const isStrict = await invoke('is_dns_strict');
    const isUnlocked = await getPreference('dnsLenientUnlocked');
    const status = await invoke('get_change_status', {settingId: 'dnsLenient'});

    const switchLevel = strict => invoke('turn_on_dns', {isStrict: strict})
        .then(() => window.location.reload())
        .catch(error => console.log(error));

    if(!isStrict){
        showRowButton('dnsButton', 'Switch to strict', () => switchLevel(true));
    }
    else if(isUnlocked){
        showRowButton('dnsButton', 'Switch to less strict', () => switchLevel(false));
    }
    else{
        showRowButton('dnsButton', status.isChanging ? 'Less strict pending' : 'Request less strict',
            () => openConfirmationDialog('dnsLenient'));
    }
}

async function initializeSettingsAndAppProtection(){
    const key = 'blockSettingsSwitch';
    const settingsAndAppProtectionSwitch = document.getElementById(key);

    if(!settingsAndAppProtectionSwitch){
        return;
    }

    const isChecked = await getPreference(key);
    invoke('turn_on_settings_and_app_protection');

    settingsAndAppProtectionSwitch.checked = isChecked;

    const turnOffSettingsProtection = () => invoke('stop_settings_and_app_protection')
        .then(() => window.location.reload())
        .catch(error => console.log(error));

    if(await getPreference('settingsUnlocked')){
        showRowButton('settingsButton', 'Remove lock', turnOffSettingsProtection);
    }

    settingsAndAppProtectionSwitch.addEventListener('change', async () => {
        if(await getPreference('settingsUnlocked')){
            settingsAndAppProtectionSwitch.checked = true;
            void turnOffSettingsProtection();
            return;
        }

        const isSettingsProtectionActive = await getPreference(key);
        if(isSettingsProtectionActive){
            settingsAndAppProtectionSwitch.checked = true;
            openConfirmationDialog(key);
        }
        else{
            const notice = document.getElementById('contentNotice');
            if(notice) notice.classList.add('is-hidden');
            invoke('activate_app_and_settings_protection')
                .then(() => saveSharedPreference(key))
                .catch(error => {
                    console.log(error);
                    settingsAndAppProtectionSwitch.checked = false;
                    if(notice && String(error).includes('Settings and App Protection first')){
                        notice.classList.remove('is-hidden');
                    }
                });
        }
    });
}

async function initializeSafeSearchProtection(){
    const key = "enforceSafeSearch";
    const safeSearchSwitch = document.getElementById(key);
    if(!safeSearchSwitch){
        return;
    }

    const isChecked = await getPreference(key) && isSafeSearchEnabled();
    safeSearchSwitch.checked = isChecked;

    const turnOffSafeSearch = () => invoke('turn_off_safe_search')
        .then(() => window.location.reload())
        .catch(error => console.log(error));

    if(await getPreference('safeSearchUnlocked')){
        showRowButton('safeSearchButton', 'Remove lock', turnOffSafeSearch);
    }

    safeSearchSwitch.addEventListener('change', async () => {
        if(await getPreference('safeSearchUnlocked')){
            safeSearchSwitch.checked = true;
            void turnOffSafeSearch();
            return;
        }

        const isSafeSearchEnabledLocally = await isSafeSearchEnabled();
        const isSafeSearchEnabledValue = await getPreference(key) && isSafeSearchEnabledLocally;
        if(isSafeSearchEnabledValue){
            safeSearchSwitch.checked = true;
            openConfirmationDialog(key);
        }
        else if(isSafeSearchEnabledLocally){
            saveSharedPreference(key);
        }
        else{
            invoke('enable_safe_search');
        }
    });
}

async function initializeWatchdog(){
    const key = 'watchdogService';
    const watchdogSwitch = document.getElementById(key);
    if(!watchdogSwitch){
        return;
    }

    watchdogSwitch.checked = await getPreference(key);

    const turnOffWatchdog = () => invoke('stop_watchdog')
        .then(() => window.location.reload())
        .catch(error => {
            console.log(error);
            const notice = document.getElementById('watchdogNotice');
            if(notice && String(error).includes('Content Protection first')){
                notice.classList.remove('is-hidden');
            }
        });

    if(await getPreference('watchdogUnlocked')){
        showRowButton('watchdogButton', 'Remove lock', turnOffWatchdog);
    }

    watchdogSwitch.addEventListener('change', async () => {
        if(await getPreference('watchdogUnlocked')){
            watchdogSwitch.checked = true;
            void turnOffWatchdog();
            return;
        }

        if(await getPreference(key)){
            watchdogSwitch.checked = true;
            openConfirmationDialog(key);
        }
        else{
            invoke('start_watchdog')
                .then(() => window.location.reload())
                .catch(error => {
                    console.log(error);
                    watchdogSwitch.checked = false;
                });
        }
    });
}

async function initializeScreenCaptureProtection(){
    const key = 'screenCaptureProtection';
    const screenSwitch = document.getElementById(key);
    if(!screenSwitch){
        return;
    }

    screenSwitch.checked = await getPreference(key);

    const turnOffScreenProtection = () => invoke('turn_off_screen_protection')
        .then(() => window.location.reload())
        .catch(error => console.log(error));

    if(await getPreference('screenCaptureUnlocked')){
        showRowButton('screenCaptureButton', 'Remove lock', turnOffScreenProtection);
    }

    screenSwitch.addEventListener('change', async () => {
        if(await getPreference('screenCaptureUnlocked')){
            screenSwitch.checked = true;
            void turnOffScreenProtection();
            return;
        }

        if(await getPreference(key)){
            screenSwitch.checked = true;
            openConfirmationDialog(key);
        }
        else{
            saveSharedPreference(key);
        }
    });
}

function isSafeSearchEnabled(){
    return invoke('is_safe_search_enabled');
}

function listenForRefresh(){
    return listen('preferences-updated', () => {
        invoke('close_confirmation_dialog');
        window.location.reload();
    });
}

function listenForTimerUpdate(){
    return listen("timer-updated", () => window.location.reload());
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
        if(!notice) return;
        notice.textContent = text || '';
        notice.classList.toggle('is-hidden', !text);
    };

    showTimerIcon(key);

    select.addEventListener('change', async () => {
        const target = Number(select.value);
        say('');
        if(target === current){
            return;
        }
        const status = await invoke('get_change_status', {settingId: key}).catch(() => null);
        if(status && status.isChanging){
            select.value = String(current);
            openConfirmationDialog(key);
            return;
        }
        if(target > current){
            try{
                await saveSharedPreference(key, target);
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
            showElement('timer-' + key);
            openConfirmationDialog(key);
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
        if(!notice) return;
        notice.textContent = text || '';
        notice.style.color = isError ? '#FFA500' : '#7CFC00';
        notice.classList.toggle('is-hidden', !text);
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
