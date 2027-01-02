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

    await keepCurrent(async () => {
        serviceSwitch.checked = await getPreference(key);
        setShown('serviceNotice', false);
    });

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
            .then(refreshScreen)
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

    const on = await keepCurrent(async () => {
        const found = await invoke('guardian_switch').catch(() => null);
        setShown('uninstallProtectionRow', found !== null);
        if(found !== null){
            input.checked = found;
        }
        return found;
    });
    if(on === null){
        return;
    }

    input.addEventListener('change', () => {
        const turningOff = !input.checked;
        input.checked = !input.checked;
        turningOff ? turnOffGuardian() : openGuardian();
    });
    document.getElementById('guardianClose').addEventListener('click', () => closeGuardian());
    prefetchGuardian();
}

const refreshers = [];

function keepCurrent(refresh){
    refreshers.push(refresh);
    return refresh();
}

function refreshScreen(){
    return Promise.allSettled(refreshers.map(refresh => refresh()));
}

const HOME_MEMORY = [
    ['.pref-row input', ['checked']],
    ['.pref-row', ['isHidden']],
    ['.timer-icon', ['isHidden']],
    ['.row-button', ['isHidden', 'textContent']],
    ['.row-notice', ['isHidden', 'textContent']],
];

function init(){
    listenForRefresh();
    listenForTimerUpdate();
    initTooltips();
    listen("block-data-updated", refreshScreen);

    return openRemembered(screenMemory('home', HOME_MEMORY), () => Promise.allSettled([
        initializeUninstallProtection(),
        initializeProtectiveService(),
        initializeOverlaySwitch(),
        initializeContentProtection(),
        initializeWatchdog(),
        initializeScreenCaptureProtection(),
        keepCurrent(refreshTimerIcons),
    ]));
}

async function refreshTimerIcons(){
    const waits = [...KEYS, 'dnsLenient'].map(async key => {
        const row = key === PROTECTIVE_DNS_KEY || key === 'dnsLenient' ? CONTENT_KEY : key;
        const status = await invoke('get_change_status', {settingId: key}).catch(() => null);
        return [row, Boolean(status && status.isChanging)];
    });
    const found = await Promise.all(waits);
    new Set(found.map(([row]) => row)).forEach(row => {
        setShown(`timer-${row}`, found.some(([name, changing]) => name === row && changing));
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
        .then(turnedOff => turnedOff ? refreshScreen() : openConfirmationDialog(key))
        .catch(onError);
}

function turnOnContentProtection(){
    return invoke('turn_on_content_protection')
        .then(refreshScreen)
        .catch(error => alert(String(error)));
}

async function initializeOverlaySwitch() {
    const key = OVERLAY_KEY;
    const overlaySwitch = document.getElementById(key);
    if (!overlaySwitch){
        return;
    }

    await keepCurrent(async () => {
        overlaySwitch.checked = await getPreference(key);
    });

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

function setShown(id, shown) {
    const el = document.getElementById(id);
    if (el) {
        el.classList[shown ? 'remove' : 'add']('is-hidden');
    }
}

function showElement(id) {
    setShown(id, true);
}

async function isProtectiveDnsOn(key){
    const valueInDb = await getPreference(key);
    const isDnsMadeSafe = await invoke("is_dns_made_safe");
    return valueInDb && isDnsMadeSafe;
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

async function initializeContentProtection(){
    const key = CONTENT_KEY;
    const contentSwitch = document.getElementById(key);

    if(!contentSwitch){
        return;
    }

    const turnOffDns = () => invoke('turn_off_dns')
        .then(refreshScreen)
        .catch(() => {});

    const turnOffContent = () => invoke('stop_settings_and_app_protection')
        .then(refreshScreen)
        .catch(() => {});

    let watchingDns = false;
    await keepCurrent(async () => {
        const isContentOn = await getPreference(key);
        const isDnsOn = await isProtectiveDnsOn(PROTECTIVE_DNS_KEY);
        invoke('turn_on_settings_and_app_protection');

        contentSwitch.checked = Boolean(isContentOn || isDnsOn);
        setShown('contentNotice', false);

        if(isDnsOn && !watchingDns){
            watchingDns = true;
            void watchLocalDnsNotice();
        }

        const isContentUnlocked = await getPreference('settingsUnlocked');
        const isDnsUnlocked = await getPreference('dnsUnlocked');

        setShown('settingsButton', false);
        setShown('dnsButton', false);
        if(isContentUnlocked){
            showRowButton('settingsButton', 'Remove lock', turnOffContent);
        }
        else if(isDnsUnlocked){
            contentSwitch.checked = true;
            showRowButton('dnsButton', 'Remove lock', turnOffDns);
        }
    });

    contentSwitch.addEventListener('change', async () => {
        const remove = await getPreference('settingsUnlocked') ? turnOffContent
            : await getPreference('dnsUnlocked') ? turnOffDns
            : null;
        if(remove){
            contentSwitch.checked = true;
            void remove();
            return;
        }

        const onKey = await getPreference(key) ? key
            : await isProtectiveDnsOn(PROTECTIVE_DNS_KEY) ? PROTECTIVE_DNS_KEY
            : null;
        if(onKey){
            contentSwitch.checked = true;
            void turnOffOrAsk(onKey);
            return;
        }

        contentSwitch.checked = false;
        document.getElementById('contentNotice')?.classList.add('is-hidden');
        if(!await invoke('may_turn_on_content_protection')){
            showElement('contentNotice');
            return;
        }
        void withProtectiveService(contentSwitch, turnOnContentProtection);
    });
}

async function initializeWatchdog(){
    const key = WATCHDOG_KEY;
    const watchdogSwitch = document.getElementById(key);
    if(!watchdogSwitch){
        return;
    }

    const turnOffWatchdog = () => invoke('stop_watchdog')
        .then(refreshScreen)
        .catch(error => {
            const notice = document.getElementById('watchdogNotice');
            if(notice && String(error).includes('Content Protection first')){
                notice.classList.remove('is-hidden');
            }
        });

    await keepCurrent(async () => {
        watchdogSwitch.checked = await getPreference(key);
        setShown('watchdogNotice', false);
        setShown('watchdogButton', false);
        if(await getPreference('watchdogUnlocked')){
            showRowButton('watchdogButton', 'Remove lock', turnOffWatchdog);
        }
    });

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
            void invoke('start_watchdog')
                .then(refreshScreen)
                .catch(() => {
                    watchdogSwitch.checked = false;
                });
        }
    });
}

async function initializeScreenCaptureProtection(){
    const key = SCREEN_KEY;
    const screenSwitch = document.getElementById(key);
    if(!screenSwitch){
        return;
    }

    const turnOffScreenProtection = () => invoke('turn_off_screen_protection')
        .then(refreshScreen)
        .catch(() => {});

    await keepCurrent(async () => {
        screenSwitch.checked = await getPreference(key);
        setShown('screenCaptureButton', false);
        if(await getPreference('screenCaptureUnlocked')){
            showRowButton('screenCaptureButton', 'Remove lock', turnOffScreenProtection);
        }
    });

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
        void refreshScreen();
    });
}

function listenForTimerUpdate(){
    return listen("timer-updated", refreshScreen);
}
