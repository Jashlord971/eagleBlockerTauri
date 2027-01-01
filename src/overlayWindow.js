const { listen, emit } = window.__TAURI__.event;
const { invoke } = window.__TAURI__.tauri;
let appInfo;

document.addEventListener('DOMContentLoaded', async () => {
    initializeCloseButton();
    setUpAppInfo();
    initializeParachute();
    showOverlayMessage();
    showFlaggedPicture();
    hideElement('hidden');
    await initializeRemoveExtensionsButton();
    await startActionCountdown();
});

async function showOverlayMessage(){
    const element = document.getElementById('overlayMessage');
    if(!element){
        return;
    }
    try{
        element.textContent = await invoke('get_overlay_message');
    }
    catch(error){
        element.textContent = '';
    }
}

function hasVisibleAction(){
    return ['closeBtn', 'removeExtBtn', 'altButton'].some(id => {
        const el = document.getElementById(id);
        return el && el.style.display !== 'none';
    });
}

function formatWait(ms){
    const seconds = Math.ceil(ms / 1000);
    if(seconds < 60) return seconds + 's';
    const minutes = Math.floor(seconds / 60);
    const rest = seconds % 60;
    return rest ? minutes + 'm ' + rest + 's' : minutes + 'm';
}

async function startActionCountdown(){
    const notice = document.getElementById('waitNotice');
    const reveal = () => document.body.classList.remove('overlay-waiting');
    if(!notice || !hasVisibleAction() || appInfo.code === 'service-down'){
        reveal();
        return;
    }

    let left = 0;
    try{
        left = await invoke('overlay_wait_left');
    }
    catch(error){
        left = 0;
    }
    if(!left){
        reveal();
        return;
    }

    const finishAt = Date.now() + left;
    const tick = async () => {
        const remaining = finishAt - Date.now();
        if(remaining > 0){
            notice.textContent = "You can act on this in " + formatWait(remaining);
            setTimeout(tick, 250);
            return;
        }
        let stillLeft = 0;
        try{
            stillLeft = await invoke('overlay_wait_left');
        }
        catch(error){
            stillLeft = 0;
        }
        if(stillLeft > 0){
            notice.textContent = "You can act on this in " + formatWait(stillLeft);
            setTimeout(tick, Math.min(stillLeft, 1000));
            return;
        }
        reveal();
    };
    tick();
}

async function initializeRemoveExtensionsButton(){
    const removeButton = document.getElementById('removeExtBtn');
    if(!removeButton || appInfo.code !== 'browser-with-vpn'){
        return;
    }

    let allowed = false;
    try{
        allowed = await invoke('can_remove_vpn_extensions');
    }
    catch(error){
        allowed = false;
    }
    if(!allowed){
        return;
    }

    const paragraph = document.getElementById('warning-paragraph');
    paragraph.textContent += vpnRemovalOffer(formatAppName(appInfo.displayName, appInfo.processName));
    removeButton.style.display = 'inline-block';

    removeButton.addEventListener('click', async () => {
        const loadingIcon = document.getElementById('loading');
        const loadingText = document.getElementById('loadingText');
        removeButton.disabled = true;
        removeButton.textContent = "Removing...";
        if(loadingText){
            loadingText.textContent = "Removing VPN extensions, please wait...";
        }
        if(loadingIcon){
            loadingIcon.style.display = 'block';
        }
        try{
            await invoke('remove_vpn_extensions', { processName: appInfo.processName });
            removeButton.textContent = "Removed. Closing the browser...";
            if(loadingText){
                loadingText.textContent = "Closing the browser, please wait...";
            }
            invoke('close_app', { processName: appInfo.processName });
        }
        catch(error){
            removeButton.disabled = false;
            removeButton.textContent = "Remove VPN Extensions";
            if(loadingIcon){
                loadingIcon.style.display = 'none';
            }
            if(loadingText){
                loadingText.textContent = "Closing app, please wait...";
            }
        }
    });
}

async function showFlaggedPicture(){
    if(appInfo.code !== 'adult-content'){
        return;
    }
    let picture = null;
    try{
        picture = await invoke('get_flagged_picture');
    }
    catch(error){
        return;
    }
    if(!picture){
        return;
    }
    const image = document.createElement('img');
    image.id = 'flaggedPicture';
    image.src = picture;
    image.style.cssText = 'display:block;margin:20px auto;max-width:480px;max-height:300px;border:2px solid white;';
    const paragraph = document.getElementById('warning-paragraph');
    paragraph.insertAdjacentElement('afterend', image);
}

function hideButton(){
    const closeButton = document.getElementById('closeBtn');
    if (closeButton) closeButton.style.display = 'none';

    showElement('hidden');
    const alt = document.getElementById('altButton');
    if (alt) alt.style.display = 'inline-block';
}

function vpnBrowserWarning(browser) {
    return "We noticed " + browser + " running with a VPN extension. " +
            "For your safety, please close " + browser + " to allow this overlay to close automatically.";
}

function vpnRemovalOffer(browser) {
    return " Or remove the VPN extensions from " + browser + ", which also closes it.";
}

function formatAppName(displayName, processName) {
    const rawDisplay = (displayName || '').trim();
    const rawProcess = (processName || '').trim();
    const processFile = rawProcess.toLowerCase().split('\\').pop().split('/').pop();

    if (rawDisplay && !rawDisplay.toLowerCase().endsWith('.exe')) {
        return rawDisplay;
    }

    const exe = (rawDisplay || processFile || '').toLowerCase();
    const known = {
        'brave.exe': 'Brave',
        'chrome.exe': 'Google Chrome',
        'msedge.exe': 'Microsoft Edge',
        'firefox.exe': 'Firefox',
        'opera.exe': 'Opera',
        'opera_gx.exe': 'Opera GX',
        'duckduckgo.exe': 'DuckDuckGo',
        'iexplore.exe': 'Internet Explorer',
        'ucbrowser.exe': 'UC Browser'
    };
    if (known[exe]) {
        return known[exe];
    }

    const base = exe.replace(/\.exe$/i, '');
    if (!base) {
        return '';
    }
    return base.replace(/[_-]+/g, ' ').replace(/\b\w/g, c => c.toUpperCase());
}

function setUpAppInfo(){
    const params = new URLSearchParams(window.location.search);
    appInfo = {
        code: params.get('code') || '',
        displayName: params.get('displayName') || '',
        processName: params.get('processName') || params.get('procName') || params.get('process') || ''
    };

    const name = appInfo.displayName || appInfo.processName || 'the application';
    const nameEl = document.getElementById('appName');
    if (nameEl) nameEl.textContent = name;

    const rawProc = (appInfo.processName || '').trim();
    const processNameLower = rawProc.toLowerCase();
    const processFile = processNameLower.split('\\').pop().split('/').pop();
    const exactDisplayName = (appInfo.displayName || '').trim();
    const exactProcessName = rawProc || processFile || 'unknown process';
    const friendlyAppName = formatAppName(exactDisplayName, exactProcessName);

    const code = appInfo.code || '';
    const paragraph = document.getElementById('warning-paragraph');
    paragraph.style.whiteSpace = 'normal';

    if (code === 'protected-system-app') {
        paragraph.textContent =
                "We noticed this protected system app is open: " + (friendlyAppName || exactDisplayName || exactProcessName) + ". " +
                "Press the Windows button, then close the smaller app window from the taskbar to allow this overlay to close automatically.";

        hideButton();
    }
    else if(code === 'browser-with-proxy'){
        paragraph.textContent =
                "We noticed a browser application running while TOR, a VPN, or Proxy is active on your system. " +
                "For your safety, please close the browser to allow this overlay to close automatically.";
        hideButton();
    }
    else if(code === "uninstaller-window-detected"){
        paragraph.textContent =
                "We detected that the Eagle Blocker uninstaller window is open. " +
                "Press the Windows button, then close the smaller app window from the taskbar to allow this overlay to close automatically.";

        hideButton();
    }
    else if(code == "unsupported_browser"){
        paragraph.textContent =
            "We detected an unsupported browser: " + (friendlyAppName || exactProcessName) + ". " +
            "Please close this browser to allow this overlay to close automatically.";
    }
    else if(code === "vpn-or-tor-app"){
        paragraph.textContent =
                "We detected a VPN or Tor program running: " + (friendlyAppName || exactProcessName) + ". " +
                "Please close it to allow this overlay to close automatically.";
    }
    else if(code === "virtual-machine"){
        paragraph.textContent =
                "Virtual machines are blocked in your settings, and one is open: " + (exactDisplayName || exactProcessName) + ". " +
                "Close it to allow this overlay to close automatically.";
    }
    else if(code === "service-down"){
        paragraph.textContent =
                "The Eagle Blocker Protective Service has stopped and could not be started again. " +
                "Press the button and allow administrator access to restore it.";
        const restoreButton = document.getElementById('closeBtn');
        if(restoreButton) restoreButton.textContent = "Restore Service";
    }
    else if(code === "system-proxy"){
        paragraph.textContent =
                "We detected a proxy turned on in your system settings. " +
                "Press the button to remove it and allow this overlay to close automatically.";
        const proxyButton = document.getElementById('closeBtn');
        if(proxyButton) proxyButton.textContent = "Remove Proxy and Close Overlay";
    }
    else if(code === "vpn-adapter"){
        paragraph.textContent =
                "We detected an active VPN connection: " + (friendlyAppName || exactDisplayName) + ". " +
                "Press the button to disconnect it and allow this overlay to close automatically.";
        const vpnButton = document.getElementById('closeBtn');
        if(vpnButton) vpnButton.textContent = "Disconnect VPN and Close Overlay";
    }
    else if(code === "browser-with-vpn"){
        paragraph.textContent = vpnBrowserWarning(friendlyAppName);
    }
    else if(code === "app-limit-reached"){
        paragraph.textContent =
                "You have used all of today's time for " + (friendlyAppName || exactProcessName) + ". " +
                "Press the button to close it and this overlay. It can be used again tomorrow.";
    }
    else if(code === "adult-content"){
        const found = appInfo.processName;
        const tabBrowsers = ['chrome.exe', 'msedge.exe', 'brave.exe', 'firefox.exe', 'opera.exe', 'opera_gx.exe', 'vivaldi.exe'];
        const inBrowser = tabBrowsers.includes((found || '').trim().toLowerCase());
        if(inBrowser){
            paragraph.textContent = "We detected adult content on your screen in " + formatAppName('', found) + ". " +
                    "Press the button to close the tab and this overlay. If the tab cannot be closed, the whole browser is closed instead.";
        }
        else{
            paragraph.textContent = found
                    ? "We detected adult content on your screen in " + formatAppName('', found) + ". " +
                      "Press the button to close it and this overlay."
                    : "We detected adult content on your screen. " +
                      "Press the button to minimize your windows and close this overlay.";
        }
        const screenButton = document.getElementById('closeBtn');
        if(screenButton) screenButton.textContent = inBrowser ? "Close Tab and Overlay" : (found ? "Close App and Overlay" : "Hide Windows and Close Overlay");
    }
}

function showElement(id) {
    const el = document.getElementById(id);
    if (el) {
        el.style.display = "block";
    }
}

function hideElement(id) {
    const el = document.getElementById(id);
    if (el) {
        el.style.display = "none";
    }
}

const SUPPORT_EMAIL = 'techyg971@gmail.com';

function parachuteHelp(email) {
    if (!email) {
        return "A service override code can only be issued to a signed-in account. " +
                "Restart the PC and try again, or email " + SUPPORT_EMAIL + " from another device.";
    }
    return "If restoring keeps failing because of a bug or damaged app files, email " + SUPPORT_EMAIL +
            " from another device and ask for a service override code for " + email + ". " +
            "The code hides this screen for 3 days, or until the service is restored if that is sooner.";
}

async function showParachute(){
    let info;
    try{
        info = await invoke('service_override_info');
    }
    catch(error){
        return;
    }
    if(!info.available){
        return;
    }
    document.getElementById('parachuteHelp').textContent = parachuteHelp(info.email);
    document.getElementById('parachuteEntry').style.display = info.email ? 'block' : 'none';
    showElement('parachute');
}

function initializeParachute(){
    if(appInfo.code !== 'service-down'){
        return;
    }
    const button = document.getElementById('parachuteButton');
    const message = document.getElementById('parachuteMessage');
    button.addEventListener('click', () => {
        button.disabled = true;
        message.textContent = "Checking the code...";
        invoke('use_service_override', { code: document.getElementById('parachuteCode').value })
            .then(() => {
                message.textContent = "Code accepted. This screen will close in a few seconds.";
            })
            .catch(error => {
                message.textContent = String(error);
                button.disabled = false;
            });
    });
    void showParachute();
}

function initializeCloseButton(){
    const closeButton = document.getElementById('closeBtn');
    if(!closeButton){
        return;
    }

    closeButton.addEventListener('click', () => {
        if(appInfo.code === 'service-down'){
            closeButton.disabled = true;
            closeButton.textContent = "Restoring...";
            const message = document.getElementById('restoreMessage');
            message.textContent = "";
            const retry = () => {
                closeButton.disabled = false;
                closeButton.textContent = "Restore Service";
            };
            invoke('restore_service')
                .then(() => setTimeout(retry, 15_000))
                .catch(error => {
                    message.textContent = String(error);
                    retry();
                    void showParachute();
                });
            return;
        }
        const commandByCode = { 'system-proxy': 'remove_system_proxy', 'vpn-adapter': 'disconnect_vpn', 'adult-content': 'close_flagged_app' };
        const waitingByCode = { 'system-proxy': 'Removing...', 'vpn-adapter': 'Disconnecting...', 'adult-content': 'Closing...' };
        const command = commandByCode[appInfo.code];
        if(command){
            invoke(command);
        }
        else{
            invoke('close_app', { processName: appInfo.processName });
        }

        const loadingIcon = document.getElementById('loading');
        if(loadingIcon){
            loadingIcon.style.display = 'block';
        }

        closeButton.disabled = true;
        closeButton.textContent = waitingByCode[appInfo.code] || "Closing...";

        setTimeout(() => {
            showElement('hidden');
            hideElement('shown');
        }, 60_000);
    });
}