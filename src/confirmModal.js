const { invoke, appWindow } = window.__TAURI__.tauri;
const {emit, listen} = window.__TAURI__.event;

let settingId;
let target = null;
let preferredDisplayName = '';

function getPreferredTargetName(rawSettingId, preferredName) {
    const { kind, target } = parseDeleteTargetFromSettingId(rawSettingId);
    const preferred = String(preferredName || '').trim();
    if (kind === 'app' && preferred) {
        return preferred;
    }
    return target;
}

function parseDeleteTargetFromSettingId(rawSettingId) {
    const [scope, targetRaw] = String(rawSettingId || '').split('-->');
    const target = (targetRaw || 'Unknown').trim();
    const kind = String(scope || '').toLowerCase().includes('websites') ? 'website' : 'app';
    return { kind, target };
}

function changeKind(rawSettingId) {
    const scope = String(rawSettingId || '').split('-->')[0];
    if (scope === 'whitelistedWebsites') return 'whitelist';
    if (scope === 'allowedForRaiseLimitApps') return 'limit';
    return 'delete';
}

function buildDeleteProgressTitle(rawSettingId, preferredName = '') {
    const { kind } = parseDeleteTargetFromSettingId(rawSettingId);
    const target = getPreferredTargetName(rawSettingId, preferredName);
    const change = changeKind(rawSettingId);
    if (change === 'whitelist') return `Delay change in progress to whitelist ${kind}: ${target}`;
    if (change === 'limit') return `Delay change in progress to loosen or remove the limit of ${kind}: ${target}`;
    return `Delay change in progress to delete ${kind}: ${target}`;
}

function isDeletionSettingId(rawSettingId) {
    return String(rawSettingId || '').includes('-->');
}

function configureConfirmCopy(rawSettingId, preferredName = '') {
    const titleEl = document.getElementById('confirmTitle');
    const bodyEl = document.getElementById('confirmBody');
    if (!titleEl || !bodyEl) {
        return;
    }

    if (isDeletionSettingId(rawSettingId)) {
        const { kind } = parseDeleteTargetFromSettingId(rawSettingId);
        const target = getPreferredTargetName(rawSettingId, preferredName);
        const change = changeKind(rawSettingId);
        if (change === 'whitelist') {
            titleEl.textContent = `Confirm ${kind} whitelisting`;
            bodyEl.textContent = `Are you sure you want to whitelist ${target}? If you confirm, it will be added to the whitelist once the delay timeout has passed.`;
            return;
        }
        if (change === 'limit') {
            titleEl.textContent = `Confirm limit change`;
            bodyEl.textContent = `Are you sure you want to loosen or remove the usage limit of ${target}? If you confirm, you will be able to do it once the delay timeout has passed.`;
            return;
        }
        titleEl.textContent = `Confirm ${kind} deletion`;
        bodyEl.textContent = `Are you sure you want to delete this ${kind} from the list: ${target}? If you confirm, it will move to Pending Deletion and will be removable after the delay timeout.`;
        return;
    }

    const namedChanges = {
        logout: ['Log out', 'You will be signed out once the delay has passed, and nothing is then enforced until you sign in again. Your main protection settings are kept. Everything else is removed from this PC, and without a Google account it cannot be recovered.'],
        uninstallPermit: ['Uninstall Eagle Blocker', 'Once the delay has passed or your partner approves, you have 15 minutes to uninstall Eagle Blocker from Windows Settings. Keep Eagle Blocker running until then.'],
        delayTimeOut: ['Shorten the delay','The shorter delay starts once the current delay has passed.'],
        overlayTimeout: ['Shorten the overlay timeout', 'The shorter timeout starts once the delay has passed.'],
        changeApproval: ['Change how changes are approved', 'The new choice starts once the delay has passed or your partner approves it.'],
        dnsLenient: ['Request less strict DNS', 'Once the delay has passed you will be able to switch to the less strict level. Your DNS stays strict until then.'],
    };
    if (namedChanges[rawSettingId]) {
        [titleEl.textContent, bodyEl.textContent] = namedChanges[rawSettingId];
        return;
    }

    titleEl.textContent = 'Confirm Action';
    bodyEl.textContent = 'Are you sure you would like to disable this configuration? Clicking yes will set a timer and the setting will only be disabled once the delay timeout at the time of prompting has passed.';
}

function byId(id) {
    return document.getElementById(id);
}

function request(method) {
    return invoke('request_change', {settingId, target, method});
}

async function init(){
    const params = new URLSearchParams(window.location.search);
    settingId = params.get('key');
    target = params.has('target') ? Number(params.get('target')) : null;
    preferredDisplayName = (params.get('displayName') || '').trim();
    document.title = isDeletionSettingId(settingId)
        ? buildDeleteProgressTitle(settingId, preferredDisplayName)
        : 'Delay Status';
    configureConfirmCopy(settingId, preferredDisplayName);

    const status = await invoke('get_change_status', { settingId });
    if(status.awaitingPartner){
        showWaiting();
        return;
    }
    if(status.isChanging){
        const delayTime = status.delayTimeOutAtTimeOfChange || status.currentTimeout || 180000;
        showProgressBar(status.timeRemaining, delayTime);
        return;
    }

    const account = await invoke('get_account').catch(() => null);
    offerChoices(Boolean(account && account.uid));
}

function offerChoices(signedIn){
    const confirmBtn = byId('confirmBtn');
    const delayChoice = byId('delayChoice');
    const partnerChoice = byId('partnerChoice');
    const body = byId('confirmBody');
    const lock = locked => {
        confirmBtn.disabled = locked;
        delayChoice.disabled = locked;
        partnerChoice.disabled = locked;
    };

    const choose = async method => {
        lock(true);
        body.className = '';
        try {
            const outcome = await request(method);
            if(outcome === 'sent'){
                body.textContent = 'Request sent. The change happens if your partner approves it.';
                setTimeout(closeModal, 2500);
                return;
            }
            if(settingId === 'uninstallPermit' && await showStartedCountdown()){
                return;
            }
            closeModal();
        } catch (error) {
            body.textContent = method === 'partner'
                ? `${error} You can still use the time delay.`
                : String(error);
            body.className = 'error';
            lock(false);
        }
    };

    const preferred = async () => {
        if(settingId === 'changeApproval'){
            return null;
        }
        const choice = await invoke('get_change_approval').catch(() => 'ask');
        if(choice === 'delay'){
            return 'delay';
        }
        return choice === 'partner' && signedIn ? 'partner' : null;
    };

    if(signedIn){
        body.textContent = `${byId('confirmTitle').textContent}: do you want to wait for the time delay, or ask your accountability partner?`;
        byId('choices').style.display = '';
        confirmBtn.disabled = true;
        const picked = () => { confirmBtn.disabled = false; };
        delayChoice.addEventListener('change', picked);
        partnerChoice.addEventListener('change', picked);
    }
    confirmBtn.addEventListener('click', () => choose(partnerChoice.checked ? 'partner' : 'delay'));
    void preferred().then(method => {
        if(method){
            (method === 'partner' ? partnerChoice : delayChoice).checked = true;
            void choose(method);
        }
    });
}

async function showStartedCountdown(){
    const status = await invoke('get_change_status', { settingId }).catch(() => null);
    if(!status || !status.isChanging){
        return false;
    }
    showProgressBar(status.timeRemaining, status.delayTimeOutAtTimeOfChange || status.currentTimeout || 180000);
    byId('progressTitle').textContent = 'Countdown started';
    byId('cancelBtnForProgressBar').textContent = 'Cancel countdown';
    const closeBtn = byId('closeCountdownBtn');
    closeBtn.style.display = '';
    closeBtn.addEventListener('click', closeModal);
    return true;
}

function showWaiting(){
    byId('confirmTitle').textContent = 'Waiting for your partner';
    byId('confirmBody').textContent = 'Your accountability partner has not answered yet. Nothing changes until they approve.';
    const confirmBtn = byId('confirmBtn');
    confirmBtn.textContent = 'Cancel request';
    confirmBtn.addEventListener('click', async () => {
        confirmBtn.disabled = true;
        await invoke('cancel_request', { settingId });
        closeModal();
    });
}

init();

function closeModal(){
    invoke('close_invoking_window');
}

function showProgressBar(timeRemaining, delayTimeOutAtTimeOfChange){
    const confirmDialog = document.getElementById("confirm-modal");
    const progressContainer = document.getElementById('progressContainer');
    const progressTitleEl = document.getElementById('progressTitle');
    const timeEl = document.getElementById('timeRemaining');
    const barEl = document.getElementById('progressBar');
    const cancelBtnForProgressBar = document.getElementById('cancelBtnForProgressBar');
    const confirmBtn = document.getElementById('confirmBtn');

    if (!confirmDialog || !progressContainer || !timeEl || !barEl) {
        console.warn('showProgressBar: missing DOM elements');
        return;
    }

    confirmDialog.style.display = 'none';
    progressContainer.style.display = 'block';
    if (progressTitleEl) {
        progressTitleEl.textContent = isDeletionSettingId(settingId)
            ? buildDeleteProgressTitle(settingId, preferredDisplayName)
            : 'Delay change in progress';
    }

    const total = Number(delayTimeOutAtTimeOfChange) || Number(timeRemaining) || 1;
    const endTime = Date.now() + (Number(timeRemaining) || 0);

    if (cancelBtnForProgressBar) {
        cancelBtnForProgressBar.addEventListener('click', () => {
            if (confirmBtn) confirmBtn.disabled = true;
            invoke('cancel_countdown_timer', { settingId }).then(() => closeModal());
        }, { once: true });
    }

    let interval = null;

    const updateProgress = () => {
        const remaining = Math.max(endTime - Date.now(), 0);

        const percentagePassed = (remaining / delayTimeOutAtTimeOfChange);
        const percent = 100 - Math.floor(percentagePassed * 100);

        timeEl.innerText = `${Math.ceil(remaining / 1000)}s`;
        barEl.style.width = `${percent}%`;

        if (remaining <= 0) {
            if (interval) clearInterval(interval);
            progressContainer.style.display = 'none';
            confirmDialog.style.display = 'block';
            if (confirmBtn) confirmBtn.disabled = true;
            closeModal();
        }
    };

    updateProgress();
    interval = setInterval(updateProgress, 1000);
}
