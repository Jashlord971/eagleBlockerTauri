const { invoke } = window.__TAURI__.tauri;
const { listen } = window.__TAURI__.event;
const { WebviewWindow } = window.__TAURI__.window;
const HOSTS_FILE = 'C:\\Windows\\System32\\drivers\\etc\\hosts';

let confirmDialog;
let confirmDialogSequence = 0;
let renderSequence = 0;

let list;

function normalizeWebsite(value) {
    return String(value || '').trim().toLowerCase();
}

function wholeSiteWarning(value) {
    const address = String(value || '').trim().replace(/^[a-z][a-z0-9+.-]*:\/\//i, '');
    const [host, ...rest] = address.split(/(?=[/?#])/);
    if (!host.includes('.') || !rest.join('').replace(/^\/+/, '')) {
        return '';
    }
    const site = host.toLowerCase().replace(/^www\./, '');
    return `This blocks all of ${site}, not just that page.`;
}

function showWholeSiteWarning(value) {
    const warning = document.getElementById('whole-site-warning');
    warning.textContent = wholeSiteWarning(value);
    warning.style.display = warning.textContent ? 'block' : 'none';
}

function dedupeBlockedWebsites(blockedWebsites = []) {
    const byKey = new Map();
    for (const raw of blockedWebsites) {
        const value = String(raw || '').trim();
        const key = normalizeWebsite(value);
        if (!key) {
            continue;
        }
        if (!byKey.has(key)) {
            byKey.set(key, value);
        }
    }
    return Array.from(byKey.values());
}

function init(){
    if(!window){
        return;
    }

    initializeListener();
    listenForPrimeDeletion();

    window.addEventListener('DOMContentLoaded', async () => {
        const modal = document.getElementById('modal');
        const input = document.getElementById('modal-input');
        const saveBtn = document.getElementById('save-btn');
        const cancelBtn = document.getElementById('cancel-btn');
        const addBtn = document.getElementById('add-btn');

        addBtn.addEventListener('click', () => {
            input.value = '';
            showWholeSiteWarning('');
            modal.style.display = 'flex';
            input.focus();
        });

        input.addEventListener('input', () => showWholeSiteWarning(input.value));

        cancelBtn.addEventListener('click', () => closeModal(modal));

        saveBtn.addEventListener('click', async () => {
            const value = input.value.trim();
            if (!value) {
                return;
            }

            return addToBlockListsForWebsites(modal, value)
                .then(success => {
                    if (success) {
                        window.location.reload();
                    }
                })
                .catch(error => {
                    console.error('Error blocking website:', error);
                    alert(`Failed to block website: ${error.message}`);
                });
        });

        void renderTable();
    });

    window.removeItem = (index) => removeWebsite(index);
}

function removeWebsite(index){
    if(!list || index < 0 || index > list.length){
        return;
    }
    const site = list[index];
    invoke('remove_block_website', {site})
        .then(() => window.location.reload())
        .catch(error => console.log(error));
}

function initializeListener(){
    listen("block-data-updated", () => renderTable());
    listen("timer-updated", () => renderTable());
}

init();

function createEmptyRow(message) {
    const row = document.createElement('tr');
    const cell = document.createElement('td');
    cell.colSpan = 3;
    cell.textContent = message;
    row.appendChild(cell);
    return row;
}

function createDataRow(item, index, isAllowedToDelete, isPreparingForDeletion) {
    const row = document.createElement('tr');
    const iconCell = document.createElement('td');
    const icon = document.createElement('span');
    icon.textContent = '✅';
    icon.setAttribute('data-timr', '1');
    const deletionKey = "allowedForUnblockWebsites-->" + item;

    if (isPreparingForDeletion) {
        icon.textContent = '⏱️';
        icon.style.cursor = 'pointer';
        icon.title = 'Open pending deletion timer';
        icon.addEventListener('click', () => openConfirmationDialog(deletionKey));
    }
    iconCell.appendChild(icon);

    const nameCell = document.createElement('td');
    nameCell.textContent = typeof item === 'string' ? item : item.displayName;

    const deleteCell = document.createElement('td');
    const deleteActions = createDeleteButton(item, index, isAllowedToDelete, isPreparingForDeletion, deletionKey);
    deleteCell.appendChild(deleteActions);

    row.appendChild(iconCell);
    row.appendChild(nameCell);
    row.appendChild(deleteCell);

    return row;
}

function removeFromInstantDeleteWebsitesList(site) {
    const website = String(site || '').trim();
    if (!website) {
        return Promise.resolve(false);
    }

    return invoke('revoke_instant_delete', { listKey: 'allowedForUnblockWebsites', name: website })
        .then(() => renderTable())
        .catch(error => {
            console.error('Failed to remove website from instant-delete allowlist:', error);
            return false;
        });
}

function createDeleteButton(item, index, isAllowedToDelete, isPreparingForDeletion = false, deletionKey = '') {
    const actionContainer = document.createElement('div');
    actionContainer.style.display = 'flex';
    actionContainer.style.gap = '8px';

    const button = document.createElement('button');
    const { label, color } = getButtonTextAndColour(isAllowedToDelete, isPreparingForDeletion);

    button.textContent = label;
    button.style.backgroundColor = '#FF5555';
    button.style.color = color;
    button.style.border = 'none';
    button.style.padding = '5px 10px';
    button.style.borderRadius = '5px';
    button.style.cursor = 'pointer';

    button.onclick = () => {
        if (isPreparingForDeletion) {
            if (deletionKey) {
                openConfirmationDialog(deletionKey);
            }
            return;
        }

        if (isAllowedToDelete) {
            removeItem(index);
            return;
        }

        const key = deletionKey || ("allowedForUnblockWebsites-->" + item);
        invoke("get_change_status", {settingId: key})
            .then(statusChange => {
                if(statusChange.isChanging){
                    openConfirmationDialog(key);
                }
                else{
                    const payload = {
                        itemType: "website",
                        name: item
                    }
                    invoke("prime_for_deletion", payload).then(() => renderTable());
                }
            });
    };

    actionContainer.appendChild(button);

    if (isAllowedToDelete && !isPreparingForDeletion) {
        const removeFromListButton = document.createElement('button');
        removeFromListButton.textContent = 'Remove Instant Delete';
        removeFromListButton.style.backgroundColor = '#2E8B57';
        removeFromListButton.style.color = '#fff';
        removeFromListButton.style.border = 'none';
        removeFromListButton.style.padding = '5px 10px';
        removeFromListButton.style.borderRadius = '5px';
        removeFromListButton.style.cursor = 'pointer';
        removeFromListButton.onclick = () => {
            removeFromInstantDeleteWebsitesList(item);
        };
        actionContainer.appendChild(removeFromListButton);
    }

    return actionContainer;
}

async function renderTable() {
    const currentRender = ++renderSequence;
    const tbody = document.querySelector('#data-table tbody');
    tbody.innerHTML = '';
    
    return invoke('get_block_data_for_block_websites')
        .then(blockData => {
            const blockedWebsites = dedupeBlockedWebsites(Array.from(blockData?.blockedWebsites || []));
            if (currentRender !== renderSequence) {
                return;
            }

            if (!blockedWebsites || blockedWebsites.length === 0) {
                tbody.appendChild(createEmptyRow("No websites blocked yet."));
            }
            else{
                const allowedWebsitesForDeletions = new Set(
                    Array.from(blockData.allowedForUnblockWebsites ?? []).map(normalizeWebsite)
                );
                blockedWebsites.forEach(async (item, index) => {
                    const isAllowedToDelete = allowedWebsitesForDeletions.has(normalizeWebsite(item));
                    let isPreparingForDeletion = false;
                    const key = "allowedForUnblockWebsites-->" + item;
                    const statusChange = await invoke("get_change_status", { settingId: key });
                    isPreparingForDeletion = !!(statusChange && statusChange.isChanging);

                    if (currentRender !== renderSequence) {
                        return;
                    }

                    const row = createDataRow(item, index, isAllowedToDelete, isPreparingForDeletion);
                    tbody.appendChild(row);
                });
                list = blockedWebsites;
            }
        });
}

function getButtonTextAndColour(isAllowedToDelete, isPreparingForDeletion){
    if(isAllowedToDelete){
        return {
            label: "Delete Instantly",
            color: '#fff'
        }
    }

    if (isPreparingForDeletion) {
        return {
            color: 'green',
            label: "Pending Deletion"
        }
    }

    return {
        color: '#fff',
        label: "Delete"
    }
}

function buildDelayDialogTitle(key) {
    const raw = String(key || '');
    const [scope, targetRaw] = raw.split('-->');
    const target = (targetRaw || 'Unknown').trim();
    const kind = String(scope || '').toLowerCase().includes('websites') ? 'website' : 'app';
    return `Deleting in Progress - ${kind}: ${target}`;
}

function closeModal(modal){
    modal.style.display = 'none';
}

async function addToBlockListsForWebsites(modal, domain) {
    return invoke('add_block_website', { site: domain })
        .then(() => {
            if (modal) {
                closeModal(modal);
                window.location.reload();
            }
            return true;
        })
        .catch((error) => {
            console.error(error);
            alert(error === "invalid website"
                ? "Please enter a valid website domain (e.g., example.com)."
                : "Unable to block the given website.");
            return false;
        });
}

function listenForPrimeDeletion(){
    listen('show_delay_for_prime_deletion', (event) => {
        const payload = event?.payload || {};
        const settingId = payload.settingId;

        if (settingId) {
            openConfirmationDialog(settingId);
        }
    });
}

async function openConfirmationDialog(key){
    if (!key) return;
    const title = buildDelayDialogTitle(key);

    if (confirmDialog) {
        try {
            await Promise.resolve(confirmDialog.close());
        } catch (_e) {
            // Ignore close failures for stale handles and continue with a new window.
        }
        confirmDialog = null;
    }

    const url = `confirmDialog.html?key=${encodeURIComponent(key)}`;
    const label = `confirmDialog-web-${Date.now()}-${confirmDialogSequence++}`;
    const config = {
        url,
        title,
        width: 450,
        height: 250,
        resizable: false,
        maximizable: false,
        minimizable: false,
        decorations: true,
        alwaysOnTop: true,
        focus: true
    };
    confirmDialog = new WebviewWindow(label, config);
    confirmDialog.once('tauri://created', () => {
        if (!confirmDialog) {
            return;
        }
        Promise.resolve(confirmDialog.setFocus()).catch(() => {});
    });
    confirmDialog.once('tauri://error', (event) => {
        console.error('openConfirmationDialog: failed to create confirm dialog', event?.payload || event);
        confirmDialog = null;
    });
    confirmDialog.once('tauri://destroyed', () => { confirmDialog = null; });
}
