const { invoke } = window.__TAURI__.tauri;

const openMainPage = () => window.location.replace('index.html');

window.addEventListener('DOMContentLoaded', async () => {
    const account = await invoke('get_account').catch(() => null);
    const upgrading = new URLSearchParams(window.location.search).has('upgrade') && !account?.uid;
    if (account && !upgrading) {
        openMainPage();
        return;
    }

    const googleButton = document.getElementById('googleButton');
    const guestButton = document.getElementById('guestButton');
    const message = document.getElementById('signInMessage');

    googleButton.addEventListener('click', () => {
        googleButton.disabled = true;
        message.textContent = 'Finish signing in from the Google window.';
        invoke('sign_in_with_google')
            .then(openMainPage)
            .catch(error => {
                message.textContent = String(error);
                googleButton.disabled = false;
            });
    });

    guestButton.addEventListener('click', () => {
        invoke('continue_without_details')
            .then(openMainPage)
            .catch(error => {
                message.textContent = String(error);
            });
    });

    document.getElementById('signInCard').classList.remove('is-hidden');
});
