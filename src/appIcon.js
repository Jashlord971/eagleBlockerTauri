function createAppIcon(app) {
    const size = '28px';
    if (app && typeof app.icon === 'string' && app.icon.startsWith('data:image/png;base64,')) {
        const image = document.createElement('img');
        image.src = app.icon;
        image.alt = '';
        image.width = 28;
        image.height = 28;
        image.style.cssText = 'width:' + size + ';height:' + size + ';object-fit:contain;vertical-align:middle;margin-right:10px;';
        return image;
    }
    const letter = document.createElement('span');
    const name = String((app && (app.displayName || app.processName)) || '?').trim();
    letter.textContent = (name.charAt(0) || '?').toUpperCase();
    letter.style.cssText = 'display:inline-block;width:' + size + ';height:' + size + ';line-height:' + size + ';text-align:center;border-radius:6px;background:#e5e7eb;color:#374151;font-weight:600;vertical-align:middle;margin-right:10px;';
    return letter;
}
