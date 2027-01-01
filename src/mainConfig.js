const { invoke } = window.__TAURI__.tauri;
const { listen, emit } = window.__TAURI__.event;

let overlayWindow = null;

let tooltipsInitialized = false;

const KEYS = [
    SERVICE_KEY,
    OVERLAY_KEY,
    PROTECTIVE_DNS_KEY,
    CONTENT_KEY,
    WATCHDOG_KEY,
    SCREEN_KEY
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

function showServiceNotice(message){
    const notice = document.getElementById('serviceNotice');
    if(notice){
        notice.textContent = message;
        notice.classList.remove('is-hidden');
    }
}

function withProtectiveService(input, turnOn){
    return invoke('check_protective_service')
        .then(turnOn)
        .catch(error => {
            input.checked = false;
            if(String(error).includes('Protective Service first')){
                showServiceNotice('Turn on Protective Service first.');
            }
        });
}

async function initializeProtectiveService(){
    const key = SERVICE_KEY;
    const serviceSwitch = document.getElementById(key);
    if(!serviceSwitch){
        return;
    }

    serviceSwitch.checked = await getPreference(key);

    const stillOn = error => {
        if(String(error).includes('other protections first')){
            showServiceNotice('Turn off the other protections first.');
        }
    };

    serviceSwitch.addEventListener('change', async () => {
        if(await getPreference(key)){
            serviceSwitch.checked = true;
            void turnOffOrAsk(key, stillOn);
            return;
        }
        invoke('start_protective_service')
            .then(() => window.location.reload())
            .catch(error => {
                serviceSwitch.checked = false;
                if(String(error).includes('installed copy')){
                    showServiceNotice('Only available in an installed copy of the app.');
                }
            });
    });
}

async function initializeUninstallProtection(){
    const input = document.getElementById('uninstallProtection');
    if(!input){
        return;
    }

    const on = await invoke('guardian_switch').catch(() => null);
    if(on === null){
        return;
    }

    showElement('uninstallProtectionRow');
    input.checked = on;
    input.addEventListener('change', () => {
        input.checked = on;
        window.location.assign('dashboard.html?view=guardian');
    });
}

function init(){
    initializeUninstallProtection();
    initializeProtectiveService();
    initializeOverlaySwitch();
    initializeEnableProtectiveDns();
    initializeSettingsAndAppProtection();
    initializeWatchdog();
    initializeScreenCaptureProtection();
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
    return invoke("save_preference", args);
}

function openConfirmationDialog(key){
    if (!key) return;

    invoke('open_dialog', { kind: 'confirm', key, displayName: '', title: 'Delay Status' })
        .catch(error => console.error('openConfirmationDialog failed', error));
}

function turnOffOrAsk(key, onError = () => {}){
    return invoke('turn_off_without_delay', {settingId: key})
        .then(turnedOff => turnedOff ? window.location.reload() : openConfirmationDialog(key))
        .catch(onError);
}

function openDnsStrictnessLevelDialog(){
    invoke('open_dialog', { kind: 'dns', title: 'DNS strictness level' })
        .catch(error => console.error('openDnsStrictnessLevelDialog failed', error));
}

async function initializeOverlaySwitch() {
    const key = OVERLAY_KEY;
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
            void turnOffOrAsk(key);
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
    const key = PROTECTIVE_DNS_KEY;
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
        .catch(() => {});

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
            void turnOffOrAsk(key);
        }
        else{
            protectiveDnsSwitch.checked = false;
            void withProtectiveService(protectiveDnsSwitch, openDnsStrictnessLevelDialog);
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
    const hasNoDelay = (Number(await invoke('get_delay_time_out')) || 0) <= 0;

    const switchLevel = strict => invoke('turn_on_dns', {isStrict: strict})
        .then(() => window.location.reload())
        .catch(() => {});

    if(!isStrict){
        showRowButton('dnsButton', 'Switch to strict', () => switchLevel(true));
    }
    else if(isUnlocked || hasNoDelay){
        showRowButton('dnsButton', 'Switch to less strict', () => switchLevel(false));
    }
    else{
        showRowButton('dnsButton', status.isChanging ? 'Less strict pending' : 'Request less strict',
            () => openConfirmationDialog('dnsLenient'));
    }
}

async function initializeSettingsAndAppProtection(){
    const key = CONTENT_KEY;
    const settingsAndAppProtectionSwitch = document.getElementById(key);

    if(!settingsAndAppProtectionSwitch){
        return;
    }

    const isChecked = await getPreference(key);
    invoke('turn_on_settings_and_app_protection');

    settingsAndAppProtectionSwitch.checked = isChecked;

    const turnOffSettingsProtection = () => invoke('stop_settings_and_app_protection')
        .then(() => window.location.reload())
        .catch(() => {});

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
            void turnOffOrAsk(key);
        }
        else{
            const notice = document.getElementById('contentNotice');
            if(notice) notice.classList.add('is-hidden');
            void withProtectiveService(settingsAndAppProtectionSwitch, () => invoke('activate_app_and_settings_protection')
                .then(() => saveSharedPreference(key))
                .catch(error => {
                    settingsAndAppProtectionSwitch.checked = false;
                    if(notice && String(error).includes('Settings and App Protection first')){
                        notice.classList.remove('is-hidden');
                    }
                }));
        }
    });
}

async function initializeWatchdog(){
    const key = WATCHDOG_KEY;
    const watchdogSwitch = document.getElementById(key);
    if(!watchdogSwitch){
        return;
    }

    watchdogSwitch.checked = await getPreference(key);

    const turnOffWatchdog = () => invoke('stop_watchdog')
        .then(() => window.location.reload())
        .catch(error => {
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
            void turnOffOrAsk(key, error => {
                const notice = document.getElementById('watchdogNotice');
                if(notice && String(error).includes('Content Protection first')){
                    notice.classList.remove('is-hidden');
                }
            });
        }
        else{
            void withProtectiveService(watchdogSwitch, () => invoke('start_watchdog')
                .then(() => window.location.reload())
                .catch(() => {
                    watchdogSwitch.checked = false;
                }));
        }
    });
}

async function initializeScreenCaptureProtection(){
    const key = SCREEN_KEY;
    const screenSwitch = document.getElementById(key);
    if(!screenSwitch){
        return;
    }

    screenSwitch.checked = await getPreference(key);

    const turnOffScreenProtection = () => invoke('turn_off_screen_protection')
        .then(() => window.location.reload())
        .catch(() => {});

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
            void turnOffOrAsk(key);
        }
        else{
            void withProtectiveService(screenSwitch, () => saveSharedPreference(key));
        }
    });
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
