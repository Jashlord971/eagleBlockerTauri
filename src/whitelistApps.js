const { invoke } = window.__TAURI__.tauri;
const { listen } = window.__TAURI__.event;

function normalize(value) {
    return String(value || '').trim().toLowerCase();
}

function showNotice(message) {
    const notice = document.getElementById('notice');
    if (notice) notice.textContent = message || '';
}

function readWhitelist() {
    return invoke('get_block_data')
        .then(data => {
            const seen = new Map();
            for (const raw of (data && data.whitelistedApps) || []) {
                const processName = typeof raw === 'string' ? raw : raw && raw.processName;
                const key = normalize(processName);
                if (!key || seen.has(key)) continue;
                const displayName = typeof raw === 'string' ? raw : (raw.displayName || processName);
                seen.set(key, { processName: String(processName).trim(), displayName: String(displayName).trim() });
            }
            return Array.from(seen.values());
        })
        .catch(error => {
            console.error('Failed to read the whitelist:', error);
            return [];
        });
}

function getInstalledApps() {
    return invoke('get_all_installed_apps').then(apps => apps || []).catch(() => []);
}

function openConfirmationDialog(key, displayName) {
    const title = `Whitelisting in Progress - app: ${displayName}`;
    return invoke('open_dialog', { kind: 'confirm', key, displayName, title })
        .catch(error => console.error('openConfirmationDialog failed', error));
}

function emptyRow(message) {
    const row = document.createElement('tr');
    const cell = document.createElement('td');
    cell.colSpan = 2;
    cell.textContent = message;
    row.appendChild(cell);
    return row;
}

function removeButton(item) {
    const button = document.createElement('button');
    button.textContent = 'Remove';
    button.style.backgroundColor = '#FF5555';
    button.style.color = '#fff';
    button.style.border = 'none';
    button.style.padding = '5px 10px';
    button.style.borderRadius = '5px';
    button.style.cursor = 'pointer';
    button.onclick = () => {
        invoke('remove_whitelisted_app', { processName: item.processName })
            .then(() => renderTable())
            .catch(error => showNotice(String(error)));
    };
    return button;
}

function renderRows(list) {
    const tbody = document.querySelector('#data-table tbody');
    if (!tbody) return;
    tbody.innerHTML = '';
    if (!list.length) {
        tbody.appendChild(emptyRow('No apps whitelisted yet.'));
        return;
    }
    list.forEach(item => {
        const row = document.createElement('tr');
        const nameCell = document.createElement('td');
        nameCell.textContent = item.displayName || item.processName;
        const actionCell = document.createElement('td');
        actionCell.appendChild(removeButton(item));
        row.appendChild(nameCell);
        row.appendChild(actionCell);
        tbody.appendChild(row);
    });
}

function renderTable() {
    return readWhitelist().then(renderRows);
}

function whitelistSelected(selected) {
    if (!selected.length) return Promise.resolve();
    return invoke('get_delay_time_out').then(timeout => {
        if (Number(timeout) > 0) {
            const first = selected[0];
            if (selected.length > 1) {
                showNotice('Only one app can wait for the delay at a time. Waiting on ' + first.displayName + '; add the others afterwards.');
            }
            return openConfirmationDialog('whitelistedApps-->' + first.processName, first.displayName || first.processName);
        }
        return invoke('add_whitelisted_apps', { apps: selected }).then(() => renderTable());
    });
}

function openAppPicker() {
    const modal = document.getElementById('appSelectionModal');
    const tbody = document.getElementById('appList');
    const searchInput = document.getElementById('appSearchInput');
    const addButton = document.getElementById('blockSelectedBtn');
    const close = () => { modal.style.display = 'none'; };

    tbody.innerHTML = '<tr><td colspan="2" style="text-align: center; padding: 20px;">Loading apps...</td></tr>';
    modal.style.display = 'block';

    Promise.all([getInstalledApps(), readWhitelist()]).then(([installed, whitelisted]) => {
        const already = new Set(whitelisted.map(app => normalize(app.processName)));
        const available = installed.filter(app => app.processName && !already.has(normalize(app.processName)));

        const draw = apps => {
            tbody.innerHTML = '';
            if (!apps.length) {
                tbody.innerHTML = '<tr><td colspan="2" style="text-align: center; padding: 20px;">No apps found</td></tr>';
                return;
            }
            apps.forEach(app => {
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
        draw(available);
        searchInput.oninput = () => {
            const keyword = searchInput.value.toLowerCase();
            draw(available.filter(app => app.displayName && app.displayName.toLowerCase().includes(keyword)));
        };

        addButton.onclick = () => {
            const selected = Array.from(tbody.querySelectorAll('input[type="checkbox"]:checked'))
                .map(box => ({ processName: box.dataset.processName, displayName: box.dataset.displayName }));
            whitelistSelected(selected)
                .then(close)
                .catch(error => showNotice(String(error)));
        };
    });

    document.getElementById('cancelSelectionBtn').onclick = close;
    document.getElementById('closeAppModal').onclick = close;
}

window.addEventListener('DOMContentLoaded', () => {
    const title = document.getElementById('title');
    if (title) title.innerText = 'Whitelisted Apps';
    const addButton = document.getElementById('add-btn');
    if (addButton) addButton.addEventListener('click', openAppPicker);
    listen('block-data-updated', () => renderTable());
    listen('timer-updated', () => renderTable());
    renderTable();
});
