const { invoke } = window.__TAURI__.tauri;
const { listen } = window.__TAURI__.event;

function normalize(value) {
    return String(value || '').trim().toLowerCase().replace(/\.exe$/, '');
}

function showNotice(message) {
    const notice = document.getElementById('notice');
    if (notice) notice.textContent = message || '';
}

function readLimits() {
    return Promise.all([
        invoke('get_block_data').catch(() => ({})),
        invoke('get_app_usage').catch(() => ({ seconds: {} }))
    ]).then(([data, usage]) => {
        const ready = new Set(((data && data.allowedForRaiseLimitApps) || []).map(normalize));
        const seconds = (usage && usage.seconds) || {};
        return ((data && data.appUsageLimits) || [])
            .filter(entry => entry && entry.processName && Number(entry.minutes) > 0)
            .map(entry => ({
                processName: String(entry.processName).trim(),
                displayName: String(entry.displayName || entry.processName).trim(),
                minutes: Number(entry.minutes),
                usedSeconds: Number(seconds[normalize(entry.processName)] || 0),
                delayFinished: ready.has(normalize(entry.processName))
            }));
    });
}

function getInstalledApps() {
    return invoke('get_all_installed_apps').then(apps => apps || []).catch(() => []);
}

function openConfirmationDialog(processName, displayName) {
    const key = 'allowedForRaiseLimitApps-->' + processName;
    const title = `Limit change in Progress - app: ${displayName}`;
    return invoke('open_dialog', { kind: 'confirm', key, displayName, title })
        .catch(error => console.error('openConfirmationDialog failed', error));
}

function needsDelay(item, raisesOrRemoves) {
    if (!raisesOrRemoves || item.delayFinished) return Promise.resolve(false);
    return invoke('get_delay_time_out').then(timeout => Number(timeout) > 0);
}

function applyChange(item, run, raisesOrRemoves) {
    return needsDelay(item, raisesOrRemoves).then(wait => {
        if (wait) {
            return openConfirmationDialog(item.processName, item.displayName);
        }
        return run().then(() => renderTable());
    }).catch(error => showNotice(String(error)));
}

function styledButton(label, colour) {
    const button = document.createElement('button');
    button.textContent = label;
    button.style.backgroundColor = colour;
    button.style.color = '#fff';
    button.style.border = 'none';
    button.style.padding = '5px 10px';
    button.style.borderRadius = '5px';
    button.style.cursor = 'pointer';
    return button;
}

function actionCell(item) {
    const cell = document.createElement('td');
    cell.style.display = 'flex';
    cell.style.gap = '8px';
    cell.style.alignItems = 'center';

    const input = document.createElement('input');
    input.type = 'number';
    input.min = '1';
    input.step = '1';
    input.value = String(item.minutes);
    input.style.width = '80px';

    const save = styledButton('Set Limit', '#2E8B57');
    save.onclick = () => {
        const minutes = Math.floor(Number(input.value));
        if (!(minutes >= 1)) {
            showNotice('A limit has to be at least one minute.');
            return;
        }
        showNotice('');
        applyChange(
            item,
            () => invoke('set_app_limit', { processName: item.processName, displayName: item.displayName, minutes }),
            minutes > item.minutes
        );
    };

    const remove = styledButton(item.delayFinished ? 'Remove Now' : 'Remove', '#FF5555');
    remove.onclick = () => {
        showNotice('');
        applyChange(item, () => invoke('remove_app_limit', { processName: item.processName }), true);
    };

    cell.appendChild(input);
    cell.appendChild(save);
    cell.appendChild(remove);
    if (item.delayFinished) {
        const ready = document.createElement('span');
        ready.textContent = 'Delay finished: you can raise or remove this limit now.';
        ready.style.fontSize = '12px';
        cell.appendChild(ready);
    }
    return cell;
}

function textCell(text) {
    const cell = document.createElement('td');
    cell.textContent = text;
    return cell;
}

function renderRows(list) {
    const tbody = document.querySelector('#data-table tbody');
    if (!tbody) return;
    tbody.innerHTML = '';
    if (!list.length) {
        const row = document.createElement('tr');
        const cell = document.createElement('td');
        cell.colSpan = 4;
        cell.textContent = 'No app limits set yet.';
        row.appendChild(cell);
        tbody.appendChild(row);
        return;
    }
    list.forEach(item => {
        const row = document.createElement('tr');
        const used = Math.floor(item.usedSeconds / 60);
        row.appendChild(textCell(item.displayName));
        row.appendChild(textCell(item.minutes + ' min'));
        row.appendChild(textCell(used + ' min' + (item.usedSeconds >= item.minutes * 60 ? ' (limit reached)' : '')));
        row.appendChild(actionCell(item));
        tbody.appendChild(row);
    });
}

function renderTable() {
    return readLimits().then(renderRows).catch(error => console.error('Failed to render limits:', error));
}

function limitSelected(selected, minutes) {
    return selected.reduce(
        (done, app) => done.then(() => invoke('set_app_limit', { processName: app.processName, displayName: app.displayName, minutes })),
        Promise.resolve()
    ).then(() => renderTable());
}

function openAppPicker() {
    const modal = document.getElementById('appSelectionModal');
    const tbody = document.getElementById('appList');
    const searchInput = document.getElementById('appSearchInput');
    const addButton = document.getElementById('blockSelectedBtn');
    const minutesInput = document.getElementById('limitMinutesInput');
    const close = () => { modal.style.display = 'none'; };

    tbody.innerHTML = '<tr><td colspan="2" style="text-align: center; padding: 20px;">Loading apps...</td></tr>';
    modal.style.display = 'block';

    Promise.all([getInstalledApps(), readLimits()]).then(([installed, limited]) => {
        const already = new Set(limited.map(app => normalize(app.processName)));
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
                nameCell.appendChild(createAppIcon(app));
                nameCell.appendChild(document.createTextNode(app.displayName || 'Unknown App'));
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
            const minutes = Math.floor(Number(minutesInput.value));
            if (!(minutes >= 1)) {
                showNotice('A limit has to be at least one minute.');
                return;
            }
            const selected = Array.from(tbody.querySelectorAll('input[type="checkbox"]:checked'))
                .map(box => ({ processName: box.dataset.processName, displayName: box.dataset.displayName }));
            limitSelected(selected, minutes)
                .then(close)
                .catch(error => showNotice(String(error)));
        };
    });

    document.getElementById('cancelSelectionBtn').onclick = close;
    document.getElementById('closeAppModal').onclick = close;
}

window.addEventListener('DOMContentLoaded', () => {
    const title = document.getElementById('title');
    if (title) title.innerText = 'App Limits';
    const addButton = document.getElementById('add-btn');
    if (addButton) addButton.addEventListener('click', openAppPicker);
    listen('block-data-updated', () => renderTable());
    listen('timer-updated', () => renderTable());
    renderTable();
    setInterval(renderTable, 30000);
});
