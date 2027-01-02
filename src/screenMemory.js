const CONFIRM_WAIT_MS = 5000;

function screenMemory(name, parts, page = document, storage = window.sessionStorage) {
    const slot = `screen:${name}`;
    const readers = {
        isHidden: node => node.classList.contains('is-hidden'),
        display: node => node.style.display,
    };
    const writers = {
        isHidden: (node, value) => node.classList.toggle('is-hidden', value),
        display: (node, value) => { node.style.display = value; },
    };
    const each = visit => parts.forEach(([selector, properties]) => {
        page.querySelectorAll(selector).forEach((node, index) => {
            properties.forEach(property => visit(node, property, `${selector}|${index}|${property}`));
        });
    });

    const keep = () => {
        const seen = {};
        each((node, property, id) => {
            seen[id] = readers[property] ? readers[property](node) : node[property];
        });
        storage.setItem(slot, JSON.stringify(seen));
    };

    const restore = () => {
        const seen = JSON.parse(storage.getItem(slot) || 'null');
        if (!seen) {
            return false;
        }
        each((node, property, id) => {
            if (!(id in seen)) {
                return;
            }
            if (writers[property]) {
                writers[property](node, seen[id]);
            } else {
                node[property] = seen[id];
            }
        });
        return true;
    };

    return { keep, restore };
}

async function openRemembered(memory, load, page = document, view = window) {
    const painted = memory.restore();
    const hold = held => {
        page.body.inert = held;
        page.body.classList.toggle('restoring', held);
    };
    hold(painted);
    const limit = setTimeout(() => hold(false), CONFIRM_WAIT_MS);
    try {
        await load();
    } finally {
        clearTimeout(limit);
        hold(false);
        view.addEventListener('pagehide', memory.keep);
    }
}
