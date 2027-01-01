const { invoke } = window.__TAURI__.tauri;

const openMainPage = () => window.location.replace('index.html');

window.addEventListener('DOMContentLoaded', async () => {
    const account = await invoke('get_account').catch(() => null);
    if (account) {
        openMainPage();
        return;
    }
    if (typeof localStorage !== 'undefined') localStorage.removeItem('guardianOverview');

    const googleButton = document.getElementById('googleButton');
    const guestButton = document.getElementById('guestButton');
    const message = document.getElementById('signInMessage');

    const releasePanel = document.getElementById('releasePanel');

    googleButton.addEventListener('click', () => {
        googleButton.disabled = true;
        stopRelease();
        releasePanel.textContent = '';
        message.textContent = 'Finish signing in from the Google window.';
        invoke('sign_in_with_google')
            .then(openMainPage)
            .catch(error => {
                message.textContent = String(error);
                googleButton.disabled = false;
                invoke('account_release', { step: 'status' })
                    .then(status => showRelease(invoke, releasePanel, message, status))
                    .catch(problem => showReleaseProblem(releasePanel, problem));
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
