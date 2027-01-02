const { invoke } = window.__TAURI__.tauri;
const { listen } = window.__TAURI__.event;

function normalize(value) {
    return String(value || '').trim().toLowerCase().replace(/^www\./, '');
}

function showNotice(message) {
    const notice = document.getElementById('notice');
    if (notice) notice.textContent = message || '';
}

function readWhitelist() {
    return invoke('get_block_data')
        .then(data => {
            const seen = new Map();
            for (const raw of (data && data.whitelistedWebsites) || []) {
                const key = normalize(raw);
                if (key && !seen.has(key)) seen.set(key, key);
            }
            return Array.from(seen.values());
        })
        .catch(error => {
            console.error('Failed to read the website whitelist:', error);
            return [];
        });
}

function openConfirmationDialog(site) {
    const key = 'whitelistedWebsites-->' + site;
    const title = `Whitelisting in Progress - website: ${site}`;
    return invoke('open_dialog', { kind: 'confirm', key, displayName: site, title })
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

function removeButton(site) {
    const button = document.createElement('button');
    button.textContent = 'Remove';
    button.style.backgroundColor = '#FF5555';
    button.style.color = '#fff';
    button.style.border = 'none';
    button.style.padding = '5px 10px';
    button.style.borderRadius = '5px';
    button.style.cursor = 'pointer';
    button.onclick = () => {
        showNotice('');
        invoke('remove_whitelisted_website', { site })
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
        tbody.appendChild(emptyRow('No websites whitelisted yet.'));
        return;
    }
    list.forEach(site => {
        const row = document.createElement('tr');
        const nameCell = document.createElement('td');
        nameCell.textContent = site;
        const actionCell = document.createElement('td');
        actionCell.appendChild(removeButton(site));
        row.appendChild(nameCell);
        row.appendChild(actionCell);
        tbody.appendChild(row);
    });
}

function renderTable() {
    return readWhitelist().then(renderRows);
}

function whitelistSite(value) {
    return invoke('check_whitelist_website', { site: value }).then(site =>
        invoke('get_delay_time_out').then(timeout => {
            if (Number(timeout) > 0) {
                showNotice(`Whitelisting ${site} has to be approved first. It is added when the delay ends or your partner approves.`);
                return openConfirmationDialog(site);
            }
            return invoke('add_whitelisted_website', { site }).then(() => renderTable());
        })
    );
}

function friendlyError(error) {
    const text = String(error);
    return text === 'invalid website' ? 'Please enter a valid website domain (e.g., example.com).' : text;
}

window.addEventListener('DOMContentLoaded', () => {
    const modal = document.getElementById('modal');
    const input = document.getElementById('modal-input');
    const saveBtn = document.getElementById('save-btn');
    const cancelBtn = document.getElementById('cancel-btn');
    const addBtn = document.getElementById('add-btn');
    const close = () => { modal.style.display = 'none'; };
    const problem = document.getElementById('modal-error');
    const showProblem = message => {
        problem.textContent = message || '';
        problem.style.display = message ? 'block' : 'none';
    };

    addBtn.addEventListener('click', () => {
        input.value = '';
        showProblem('');
        modal.style.display = 'flex';
        input.focus();
    });
    input.addEventListener('input', () => showProblem(''));
    cancelBtn.addEventListener('click', close);
    saveBtn.addEventListener('click', () => {
        const value = input.value.trim();
        if (!value) return;
        showNotice('');
        showProblem('');
        whitelistSite(value)
            .then(close)
            .catch(error => showProblem(friendlyError(error)));
    });

    listen('block-data-updated', () => renderTable());
    listen('timer-updated', () => renderTable());
    renderTable();
    setInterval(renderTable, 30000);
});
