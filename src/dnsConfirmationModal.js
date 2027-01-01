const { invoke } = window.__TAURI__.tauri;

const radioButtons = document.querySelectorAll('input[name="approvalOption"]');
const modal = document.querySelector('.modal-content');
const cancelBtn = document.getElementById('cancelBtn');
const confirmBtn = document.getElementById('confirmBtn');

cancelBtn.addEventListener('click', () => {
    modal.style.display = 'none';
    closeModal();
});

radioButtons.forEach(radio => {
    radio.addEventListener('change', (event) => confirmBtn.disabled = !event.target.checked);
});

const turnOnDNS = (isStrict) => invoke('turn_on_content_protection', {isStrict});

confirmBtn.addEventListener('click', async () => {
    const selectedOption = document.querySelector('input[name="approvalOption"]:checked').value;
    const isStrict = (selectedOption === "strict");
    try {
        await turnOnDNS(isStrict);
    } catch (error) {
        alert(String(error));
        return;
    }
    modal.style.display = 'none';
    closeModal();
});

function closeModal(){
    invoke('close_invoking_window');
}