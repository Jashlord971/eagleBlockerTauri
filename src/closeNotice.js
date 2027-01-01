document.getElementById('okBtn').addEventListener('click', () => {
    window.__TAURI__.tauri.invoke('close_invoking_window');
});
