const { invoke } = window.__TAURI__.tauri;
const { listen } = window.__TAURI__.event;

function normalize(value) {
    return String(value || '').trim().toLowerCase().replace(/\.exe$/, '');
}

const DAY_NAMES = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];
const ALL_DAYS = 'TTTTTTT';

function dayNames(days) {
    if (days === ALL_DAYS) return 'Daily';
    return DAY_NAMES.filter((name, index) => days[index] === 'T').join(', ');
}

function duration(minutes) {
    const hours = Math.floor(minutes / 60);
    const rest = Math.floor(minutes % 60);
    if (!hours) return rest + ' min';
    return rest ? `${hours} h ${rest} min` : `${hours} h`;
}

function labelledBox(container, text) {
    const label = document.createElement('label');
    label.style.display = 'block';
    const box = document.createElement('input');
    box.type = 'checkbox';
    label.appendChild(box);
    label.appendChild(document.createTextNode(' ' + text));
    container.appendChild(label);
    return box;
}

function limitFields(container, minutes, days) {
    container.textContent = '';
    const caption = document.createElement('label');
    caption.textContent = 'Max hours of usage per day: ';
    const hours = document.createElement('input');
    hours.type = 'number';
    hours.min = '0';
    hours.max = '24';
    hours.step = 'any';
    hours.value = String(Math.round(minutes / 60 * 100) / 100);
    hours.style.width = '90px';
    caption.appendChild(hours);
    container.appendChild(caption);

    const daily = labelledBox(container, 'Daily (all days)');
    const boxes = DAY_NAMES.map(name => labelledBox(container, name));
    daily.checked = days === ALL_DAYS;
    boxes.forEach((box, index) => {
        box.checked = days[index] === 'T';
        box.disabled = daily.checked;
        box.onchange = () => { if (boxes.every(other => other.checked)) { daily.checked = true; daily.onchange(); } };
    });
    daily.onchange = () => boxes.forEach(box => {
        box.checked = daily.checked;
        box.disabled = daily.checked;
    });

    return () => {
        const value = Math.round(Number(hours.value) * 60);
        const chosen = daily.checked ? ALL_DAYS : boxes.map(box => box.checked ? 'T' : 'F').join('');
        if (!(value >= 1 && value <= 24 * 60)) {
            showNotice('Enter a number of hours between 0 and 24.');
            return null;
        }
        if (!chosen.includes('T')) {
            showNotice('Select at least one day.');
            return null;
        }
        showNotice('');
        return { minutes: value, days: chosen };
    };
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
                days: /^[TF]{7}$/.test(entry.days) && entry.days.includes('T') ? entry.days : ALL_DAYS,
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

    const edit = styledButton('Edit', '#2E8B57');
    edit.onclick = () => openEditor(item);

    const remove = styledButton(item.delayFinished ? 'Remove Now' : 'Remove', '#FF5555');
    remove.onclick = () => {
        showNotice('');
        applyChange(item, () => invoke('remove_app_limit', { processName: item.processName }), true);
    };

    cell.appendChild(edit);
    cell.appendChild(remove);
    if (item.delayFinished) {
        const ready = document.createElement('span');
        ready.textContent = 'Delay finished: you can loosen or remove this limit now.';
        ready.style.fontSize = '12px';
        cell.appendChild(ready);
    }
    return cell;
}

function openEditor(item) {
    const modal = document.getElementById('limitModal');
    const close = () => { modal.style.display = 'none'; };
    document.getElementById('limitTitle').textContent = `Edit daily limit: ${item.displayName}`;
    const read = limitFields(document.getElementById('limitFields'), item.minutes, item.days);
    modal.style.display = 'block';
    document.getElementById('limitCancel').onclick = close;
    document.getElementById('limitSave').onclick = () => {
        const next = read();
        if (!next) return;
        close();
        const loosens = next.minutes > item.minutes || [...item.days].some((day, index) => day === 'T' && next.days[index] === 'F');
        applyChange(
            item,
            () => invoke('set_app_limit', { processName: item.processName, displayName: item.displayName, ...next }),
            loosens
        );
    };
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
        row.appendChild(textCell(`${duration(item.minutes)} · ${dayNames(item.days)}`));
        const percent = Math.min(100, Math.round(used / item.minutes * 100));
        const today = item.days[new Date().getDay()] === 'T';
        const usedCell = textCell(today
            ? `${duration(used)} / ${duration(item.minutes)} (${percent}%)${percent >= 100 ? ' · limit reached' : ''}`
            : `${duration(used)} · no limit today`);
        if (today && percent >= 80) usedCell.style.color = percent >= 100 ? '#FF8080' : '#FFA500';
        row.appendChild(usedCell);
        row.appendChild(actionCell(item));
        tbody.appendChild(row);
    });
}

function renderTable() {
    return readLimits().then(renderRows).catch(error => console.error('Failed to render limits:', error));
}

function limitApp(app, limit) {
    return invoke('set_app_limit', { processName: app.processName, displayName: app.displayName, ...limit })
        .then(() => renderTable());
}

function showPickerStep(step) {
    ['appPickStep', 'appLimitStep'].forEach(id => {
        document.getElementById(id).style.display = id === step ? 'block' : 'none';
    });
}

function openLimitStep(app, close) {
    document.getElementById('newLimitTitle').textContent = `Daily limit for ${app.displayName}`;
    const read = limitFields(document.getElementById('newLimitFields'), 60, ALL_DAYS);
    document.getElementById('saveNewLimitBtn').onclick = () => {
        const limit = read();
        if (!limit) return;
        limitApp(app, limit)
            .then(close)
            .catch(error => showNotice(String(error)));
    };
    showPickerStep('appLimitStep');
}

function openAppPicker() {
    const modal = document.getElementById('appSelectionModal');
    const tbody = document.getElementById('appList');
    const searchInput = document.getElementById('appSearchInput');
    const confirmButton = document.getElementById('confirmAppBtn');
    const close = () => { modal.style.display = 'none'; };
    let chosen = null;

    showNotice('');
    showPickerStep('appPickStep');
    confirmButton.disabled = true;
    confirmButton.onclick = () => { if (chosen) openLimitStep(chosen, close); };
    document.getElementById('backToAppsBtn').onclick = () => {
        showNotice('');
        showPickerStep('appPickStep');
    };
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
                const choice = document.createElement('input');
                choice.type = 'radio';
                choice.name = 'appToLimit';
                choice.checked = chosen === app;
                choice.onchange = () => {
                    chosen = app;
                    confirmButton.disabled = false;
                };
                selectCell.appendChild(choice);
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
