const { invoke } = window.__TAURI__.tauri;
const { listen } = window.__TAURI__.event;
const { WebviewWindow } = window.__TAURI__.window;

const filename = 'blockData.json';
let confirmDialog;
let confirmDialogSequence = 0;

function normalizeProcessName(value) {
    return String(value || '').trim().toLowerCase();
}

function dedupeBlockedApps(blockedApps = []) {
    const byKey = new Map();
    for (const raw of blockedApps) {
        const processName = typeof raw === 'string' ? raw : raw?.processName;
        const displayName = typeof raw === 'string' ? raw : (raw?.displayName || raw?.processName);
        const normProc = normalizeProcessName(processName);
        if (!normProc) {
            continue;
        }
        if (!byKey.has(normProc)) {
            byKey.set(normProc, {
                processName: String(processName).trim(),
                displayName: String(displayName || processName).trim()
            });
        }
    }
    return Array.from(byKey.values());
}

function getBlockedAppsList() {
    return getBlockData()
        .then(blockData => {
            const blockedApps = dedupeBlockedApps(blockData?.blockedApps || []);
            const allowedForDelete = new Set(
                Array.from(blockData?.allowedForUnblockApps || []).map(normalizeProcessName)
            );
            return blockedApps.map(blockedApp => ({
                ...blockedApp,
                isAllowedForDelete: allowedForDelete.has(normalizeProcessName(blockedApp.processName))
            }));
        })
        .catch(error => {
            console.error('Failed to get blocked apps:', error);
            return [];
        });
}

function getBlockData() {
    return invoke('get_block_data')
        .then(data => data || { blockedApps: [] })
        .catch(error => {
            console.error('Failed to get block data:', error);
            return { blockedApps: [] };
        });
}

function getAllInstalledApps() {
    return invoke('get_all_installed_apps')
        .then(apps => {
            return apps || [];
        })
        .catch(error => {
            console.error('Failed to get installed apps:', error);
            return [];
        });
}


function createEmptyRow(message) {
  const row = document.createElement('tr');
  const cell = document.createElement('td');
    cell.colSpan = 3;
  cell.textContent = message;
  row.appendChild(cell);
  return row;
}

function processBlockedAppsAndRenderTable(list) {
    const tbody = document.querySelector('#data-table tbody');
    if (!tbody) return;

    if (tbody.replaceChildren) tbody.replaceChildren();
    else tbody.innerHTML = '';

    if (!list || list.length === 0) {
        tbody.appendChild(createEmptyRow('No apps blocked yet.'));
        return;
    }

     const uniqueList = Array.from(
        new Map(
            (list || []).map(item => [item?.processName?.toLowerCase()?.trim(), item])
        ).values()
    );

    if (uniqueList.length === 0) {
        tbody.appendChild(createEmptyRow('No apps blocked yet.'));
        return;
    }

    uniqueList.forEach(async (item, index) => {
        const row = document.createElement('tr');

        const nameCell = document.createElement('td');
        nameCell.textContent = item.displayName || 'Unknown App';

        const iconCell = document.createElement('td');
        const icon = document.createElement('span');
        icon.textContent = '✅';

        let isPreparingForDeletion = false;
        const deletionKey = "allowedForUnblockApps-->" + item.processName;

        const changeStatus = await invoke("get_change_status", {settingId: deletionKey});
        if(changeStatus.isChanging){
            icon.textContent = '⏱️';
            isPreparingForDeletion = true;
        }

        if (isPreparingForDeletion) {
            icon.style.cursor = 'pointer';
            icon.title = 'Open pending deletion timer';
            icon.addEventListener('click', () => openConfirmationDialog(deletionKey, item.displayName || item.processName));
        }

        const deleteCell = document.createElement('td');
        const actionButtons = createDeleteButton(item, index, item?.isAllowedForDelete, isPreparingForDeletion, deletionKey);
        deleteCell.appendChild(actionButtons);

        iconCell.appendChild(icon);
        row.appendChild(iconCell);

        row.appendChild(nameCell);
        row.appendChild(deleteCell);

        tbody.appendChild(row);
    });
}

function getButtonTextAndColour(isAllowedToDelete, isPreparingForDeletion){
    if (isPreparingForDeletion) {
        return {
            color: 'green',
            label: "Pending Deletion"
        }
    }

    if(isAllowedToDelete){
        return {
            label: "Delete Instantly",
            color: '#fff'
        }
    }

    return {
        color: '#fff',
        label: "Delete"
    }
}

function removeBlockedAppByProcessName(processName, options = {}) {
    const normalizedTarget = normalizeProcessName(processName);
    if (!normalizedTarget) {
        return Promise.resolve(false);
    }

    const removeFromAllowList = !!options.removeFromAllowList;

    return getBlockData()
        .then(blockData => {
            const currentBlockedApps = dedupeBlockedApps(blockData?.blockedApps || []);
            const filteredBlockedApps = currentBlockedApps.filter(
                app => normalizeProcessName(app?.processName) !== normalizedTarget
            );

            const nextBlockData = {
                ...blockData,
                blockedApps: filteredBlockedApps
            };

            if (removeFromAllowList) {
                const currentAllowList = Array.from(blockData?.allowedForUnblockApps || []);
                nextBlockData.allowedForUnblockApps = currentAllowList.filter(
                    raw => normalizeProcessName(raw) !== normalizedTarget
                );
            }

            return invoke('save_block_data', { data: nextBlockData });
        })
        .then(() => renderTable())
        .catch(error => {
            console.error('Failed to remove blocked app by process name:', error);
            return false;
        });
}

function removeFromInstantDeleteList(processName) {
    const normalizedTarget = normalizeProcessName(processName);
    if (!normalizedTarget) {
        return Promise.resolve(false);
    }

    return getBlockData()
        .then(blockData => {
            const currentAllowList = Array.from(blockData?.allowedForUnblockApps || []);
            const nextAllowList = currentAllowList.filter(
                raw => normalizeProcessName(raw) !== normalizedTarget
            );

            const nextBlockData = {
                ...blockData,
                allowedForUnblockApps: nextAllowList
            };

            return invoke('save_block_data', { data: nextBlockData });
        })
        .then(() => renderTable())
        .catch(error => {
            console.error('Failed to remove app from instant-delete allowlist:', error);
            return false;
        });
}

function buildDelayDialogTitle(key, preferredTargetName = '') {
    const raw = String(key || '');
    const [scope, targetRaw] = raw.split('-->');
    const fallbackTarget = (targetRaw || 'Unknown').trim();
    const preferredTarget = String(preferredTargetName || '').trim();
    const target = preferredTarget || fallbackTarget;
    const kind = String(scope || '').toLowerCase().includes('websites') ? 'website' : 'app';
    return `Deleting in Progress - ${kind}: ${target}`;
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
                openConfirmationDialog(deletionKey, item.displayName || item.processName);
            }
            return;
        }

        if(!item || !item.processName || !item.processName.trim()){
            return false;
        }

        const key = deletionKey || ("allowedForUnblockApps-->" + item.processName);
        if (isAllowedToDelete) {
            removeBlockedAppByProcessName(item.processName, { removeFromAllowList: true });
            return;
        }

        invoke("get_delay_time_out")
            .then((timeoutMs) => {
                const timeout = Number(timeoutMs) || 0;
                if (timeout <= 0) {
                    removeBlockedAppByProcessName(item.processName);
                    return;
                }
                openConfirmationDialog(key, item.displayName || item.processName);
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
            if (!item || !item.processName) {
                return;
            }
            removeFromInstantDeleteList(item.processName);
        };
        actionContainer.appendChild(removeFromListButton);
    }

    return actionContainer;
}


async function openConfirmationDialog(key, preferredTargetName = ''){
    if (!key) return;
    const title = buildDelayDialogTitle(key, preferredTargetName);

    if (confirmDialog) {
        try {
            await Promise.resolve(confirmDialog.close());
        } catch (_e) {
            // Ignore close failures for stale handles and continue with a new window.
        }
        confirmDialog = null;
    }

    const preferred = String(preferredTargetName || '').trim();
    const url = `confirmDialog.html?key=${encodeURIComponent(key)}&displayName=${encodeURIComponent(preferred)}`;
    const label = `confirmDialog-app-${Date.now()}-${confirmDialogSequence++}`;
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


function initializeListener(){
    listen("block-data-updated", () => renderTable());
    listen("timer-updated", () => renderTable());
}

function renderTable(list = null) {
    if (list) {
        return Promise.resolve(processBlockedAppsAndRenderTable(list));
    }

    return getBlockedAppsList()
        .then(blockedApps => {
            processBlockedAppsAndRenderTable(blockedApps);
        })
        .catch(error => {
            console.error('Failed to render table:', error);
            processBlockedAppsAndRenderTable([]);
        });
}

function removeItemAtIndex(index) {
    return getBlockedAppsList()
        .then(list => {
            if (!list || list.length === 0) {
                return;
            }

            const updatedList = [...list];
            updatedList.splice(index, 1);

            return saveBlockedAppsList(updatedList)
                .then(() => {
                    console.log("Deletion of object at index: " + index + " was successful");
                    processBlockedAppsAndRenderTable(updatedList);
                });
        })
        .catch(error => {
            console.error('Failed to remove item:', error);
        });
}

function saveBlockedAppsList(newList) {
    const dedupedList = dedupeBlockedApps(newList);
    return getBlockData()
        .then(blockData => {
            const newData = {
                ...blockData,
                blockedApps: dedupedList
            };
            return invoke('save_block_data', { data: newData })
                .then(() => newData)
                .catch(err => {
                    console.error('Failed to save blocked apps list:', err);
                    throw err;
                });
        })
        .catch(error => {
            console.error('Failed to save blocked apps list:', error);
            throw error;
        });
}

function renderAppSearchModal() {
    const modal = document.getElementById('appSelectionModal');
    const tbody = document.getElementById('appList');
    const searchInput = document.getElementById('appSearchInput');
    const cancelBtn = document.getElementById('cancelSelectionBtn');
    const blockBtn = document.getElementById('blockSelectedBtn');
    const topCancelButton = document.getElementById("closeAppModal");

    tbody.innerHTML = '<tr><td colspan="2" style="text-align: center; padding: 20px;">Loading apps...</td></tr>';
    modal.style.display = 'block';

    Promise.all([
        getAllInstalledApps(),
        getBlockedAppsList()
    ])
        .then(([installedApps, blockedApps]) => {
            const blockedProcessNames = new Set((blockedApps || []).map(app => normalizeProcessName(app.processName)));
            const availableApps = (installedApps || []).filter(app =>
                app.processName && !blockedProcessNames.has(normalizeProcessName(app.processName))
            );

            const renderList = (filteredApps) => {
                tbody.innerHTML = '';

                if (filteredApps.length === 0) {
                    tbody.innerHTML = '<tr><td colspan="2" style="text-align: center; padding: 20px;">No apps found</td></tr>';
                    return;
                }

                filteredApps.forEach((app) => {
                    const row = document.createElement('tr');

                    const selectCell = document.createElement('td');
                    selectCell.style.padding = '10px';
                    const checkbox = document.createElement('input');
                    checkbox.type = 'checkbox';
                    checkbox.dataset.processName = app.processName;
                    checkbox.dataset.displayName = app.displayName;
                    selectCell.appendChild(checkbox);

                    const nameCell = document.createElement('td');
                    nameCell.textContent = app.displayName || 'Unknown App';
                    nameCell.style.padding = '10px';
                    nameCell.style.color = 'black';

                    row.appendChild(selectCell);
                    row.appendChild(nameCell);
                    tbody.appendChild(row);
                });
            };

            searchInput.value = '';
            renderList(availableApps);

            searchInput.oninput = () => {
                const keyword = searchInput.value.toLowerCase();
                const filtered = availableApps.filter(app =>
                    app.displayName && app.displayName.toLowerCase().includes(keyword)
                );
                renderList(filtered);
            };

            blockBtn.onclick = () => {
                const checkboxes = tbody.querySelectorAll('input[type="checkbox"]:checked');

                return getBlockedAppsList()
                    .then(currentBlockedApps => {
                        const updatedList = [...(currentBlockedApps || [])];

                        checkboxes.forEach(cb => {
                            const processName = cb?.dataset?.processName;
                            const displayName = cb?.dataset?.displayName;

                            if (processName && !updatedList.some(app => app.processName === processName)) {
                                updatedList.push({ processName, displayName });
                            }
                        });

                        return saveBlockedAppsList(updatedList);
                    })
                    .then(() => renderTable())
                    .then(() => modal.style.display = 'none')
                    .catch(error => {
                        console.error('Failed to block selected apps:', error);
                    });
            };
        })
        .catch(error => {
            console.error('Failed to load apps:', error);
            tbody.innerHTML = '<tr><td colspan="2" style="text-align: center; padding: 20px; color: red;">Failed to load apps</td></tr>';
        });

    cancelBtn.onclick = () => modal.style.display = 'none';
    topCancelButton.onclick = () => modal.style.display = 'none';
}

window.removeItem = function(index) {
    removeItemAtIndex(index);
};

window.addEventListener('DOMContentLoaded', () => {
    const modal = document.getElementById('modal');
    const input = document.getElementById('modal-input');
    const saveBtn = document.getElementById('save-btn');
    const cancelBtn = document.getElementById('cancel-btn');
    const addBtn = document.getElementById('add-btn');
    const title = document.getElementById('title');

    if (title) title.innerText = 'Blocked Apps';

    initializeListener();

    Promise.all([
        getAllInstalledApps(),
        renderTable()
    ])
        .then(() => {
            console.log('App blocking interface loaded successfully');
        })
        .catch(error => {
            console.error('Failed to initialize app blocking interface:', error);
        });

    if (addBtn) {
        addBtn.addEventListener('click', renderAppSearchModal);
    }

    if (cancelBtn) {
        cancelBtn.addEventListener('click', () => {
            if (modal) modal.style.display = 'none';
        });
    }

    if (saveBtn) {
        saveBtn.addEventListener('click', () => {
            const value = input?.value?.trim();

            if (!value) return;

            getBlockData()
                .then(blockData => {
                    const list = [...(blockData.blockedApps || [])];
                    list.push(value);

                    const newData = { ...blockData, blockedApps: list };
                    invoke('save_block_data', { data: newData });

                    return renderTable();
                })
                .then(() => {
                    if (modal) modal.style.display = 'none';
                    if (input) input.value = '';
                })
                .catch(error => {
                    console.error('Failed to save new blocked app:', error);
                });
        });
    }
});