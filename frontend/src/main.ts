import './style.css';
import * as apiClient from './apiClient';
import * as crypto from './crypto';
import { authenticator as otplibAuthenticator } from 'otplib';
import {
  startRegistration,
  startAuthentication,
} from '@simplewebauthn/browser';

// --- Type Definitions ---
type ViewId = 'loading-view' | 'login-view' | 'register-view' | 'vault-view';

interface VaultItem {
    id: string;
    website: string;
    username: string;
    password_encrypted: string;
    totpSecret_encrypted?: string;
    decryptedPassword?: string;
    decryptedTotpSecret?: string;
}

// --- State ---
let currentUser: string | null = null;
let decryptionKey: CryptoKey | null = null;
let vaultItems: VaultItem[] = [];
let userInfo: { salt: string, iv: string } | null = null;
let totpInterval: number | null = null;

// --- DOM Elements ---
const views: { [key in ViewId]: HTMLElement } = {
  'loading-view': document.getElementById('loading-view')!,
  'login-view': document.getElementById('login-view')!,
  'register-view': document.getElementById('register-view')!,
  'vault-view': document.getElementById('vault-view')!,
};

// ... (other DOM element selections are the same)
const appHeader = document.getElementById('app-header')!;
const showRegisterLink = document.getElementById('show-register-link')!;
const showLoginLink = document.getElementById('show-login-link')!;
const logoutButton = document.getElementById('logout-button')!;
const registerForm = document.getElementById('register-form') as HTMLFormElement;
const registerUsernameInput = document.getElementById('register-username') as HTMLInputElement;
const registerPasswordInput = document.getElementById('register-password') as HTMLInputElement;
const loginForm = document.getElementById('login-form') as HTMLFormElement;
const loginUsernameInput = document.getElementById('login-username') as HTMLInputElement;
const loginPasswordInput = document.getElementById('login-password') as HTMLInputElement;
const registerPasskeyButton = document.getElementById('register-passkey-button')!;
const loginPasskeyButton = document.getElementById('login-passkey-button')!;
const masterPasswordModal = document.getElementById('master-password-modal')!;
const masterPasswordForm = document.getElementById('master-password-form') as HTMLFormElement;
const modalMasterPasswordInput = document.getElementById('modal-master-password') as HTMLInputElement;
const vaultItemModal = document.getElementById('vault-item-modal')!;
const vaultItemForm = document.getElementById('vault-item-form') as HTMLFormElement;
const vaultItemModalTitle = document.getElementById('vault-item-modal-title')!;
const vaultItemIdInput = document.getElementById('vault-item-id') as HTMLInputElement;
const vaultItemWebsiteInput = document.getElementById('vault-item-website') as HTMLInputElement;
const vaultItemUsernameInput = document.getElementById('vault-item-username') as HTMLInputElement;
const vaultItemPasswordInput = document.getElementById('vault-item-password') as HTMLInputElement;
const vaultItemTotpInput = document.getElementById('vault-item-totp') as HTMLInputElement;
const cancelVaultItemModalButton = document.getElementById('cancel-vault-item-modal')!;
const addItemButton = document.getElementById('add-item-button')!;
const vaultListDiv = document.getElementById('vault-list')!;

// Password Generator Modal Elements
const passwordGeneratorModal = document.getElementById('password-generator-modal')!;
const generatePasswordButton = document.getElementById('generate-password-button')!;
const passwordLengthInput = document.getElementById('password-length') as HTMLInputElement;
const passwordLengthLabel = document.getElementById('password-length-label')!;
const includeNumbersCheckbox = document.getElementById('include-numbers') as HTMLInputElement;
const includeSymbolsCheckbox = document.getElementById('include-symbols') as HTMLInputElement;
const includeUppercaseCheckbox = document.getElementById('include-uppercase') as HTMLInputElement;
const includeLowercaseCheckbox = document.getElementById('include-lowercase') as HTMLInputElement;
const generatedPasswordOutput = document.getElementById('generated-password-output') as HTMLInputElement;
const copyPasswordButton = document.getElementById('copy-password-button')!;
const usePasswordButton = document.getElementById('use-password-button')!;
const cancelGeneratorModalButton = document.getElementById('cancel-generator-modal')!;


// --- Vault & Decryption Logic ---
const renderVault = () => {
    vaultListDiv.innerHTML = '';
    if (vaultItems.length === 0) {
        vaultListDiv.innerHTML = '<p>Your vault is empty.</p>';
        return;
    }

    const ul = document.createElement('ul');
    ul.className = 'vault-list';
    vaultItems.forEach(item => {
        const li = document.createElement('li');
        li.className = 'vault-item';
        li.innerHTML = `
            <div class="item-info">
                <strong>${item.website}</strong>
                <span>${item.username}</span>
                <p class="password hidden"></p>
                <div class="totp-display hidden">
                    <span class="totp-code"></span>
                    <span class="totp-timer"></span>
                </div>
            </div>
            <div class="item-actions">
                ${item.totpSecret_encrypted ? `<button class="show-totp-button" data-item-id="${item.id}">TOTP</button>` : ''}
                <button class="show-password-button" data-item-id="${item.id}">Show</button>
                <button class="edit-item-button" data-item-id="${item.id}">Edit</button>
                <button class="delete-item-button" data-item-id="${item.id}">Delete</button>
            </div>
        `;
        ul.appendChild(li);
    });
    vaultListDiv.appendChild(ul);
};

const loadAndRenderVault = async () => {
    if (!decryptionKey) {
        masterPasswordModal.classList.remove('hidden');
        return;
    }
    try {
        const encryptedVault = await apiClient.getVault();
        if (!userInfo) {
            userInfo = await apiClient.getUserInfo();
        }

        vaultItems = await Promise.all(encryptedVault.map(async (item: VaultItem) => {
            const decryptedPassword = await crypto.decrypt(JSON.parse(item.password_encrypted), decryptionKey!, userInfo!.iv);
            let decryptedTotpSecret;
            if (item.totpSecret_encrypted) {
                decryptedTotpSecret = await crypto.decrypt(JSON.parse(item.totpSecret_encrypted), decryptionKey!, userInfo!.iv);
            }
            return { ...item, decryptedPassword, decryptedTotpSecret };
        }));

        renderVault();
    } catch (error) {
        alert(`Failed to load vault: ${error}`);
        decryptionKey = null;
        showView('login-view');
    }
};


// --- View Management ---
const showView = (viewId: ViewId) => {
    // Clear any running intervals
    if (totpInterval) clearInterval(totpInterval);

    for (const id in views) {
        views[id as ViewId].classList.add('hidden');
    }
    views[viewId].classList.remove('hidden');

    if (viewId === 'vault-view') {
        appHeader.classList.remove('hidden');
        loadAndRenderVault();
    } else {
        appHeader.classList.add('hidden');
    }
};

// --- Event Listeners ---
logoutButton.addEventListener('click', () => {
  apiClient.setAuthToken(null);
  currentUser = null;
  decryptionKey = null;
  vaultItems = [];
  userInfo = null;
  showView('login-view');
});

loginForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
        const username = loginUsernameInput.value;
        const masterPassword = loginPasswordInput.value;
        await apiClient.loginUser(username, masterPassword);
        currentUser = username;
        showView('vault-view');
    } catch (error) {
        alert(`Login failed: ${error}`);
    }
});

masterPasswordForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    const password = modalMasterPasswordInput.value;
    try {
        userInfo = await apiClient.getUserInfo();
        decryptionKey = await crypto.deriveKey(password, userInfo.salt);
        masterPasswordModal.classList.add('hidden');
        modalMasterPasswordInput.value = '';
        await loadAndRenderVault();
    } catch (error) {
        alert(`Failed to derive key. Incorrect master password?`);
        decryptionKey = null;
    }
});

// --- Vault Item Modal Logic ---
const openVaultItemModal = (item: VaultItem | null) => {
    vaultItemForm.reset();
    if (item) {
        vaultItemModalTitle.textContent = 'Edit Item';
        vaultItemIdInput.value = item.id;
        vaultItemWebsiteInput.value = item.website;
        vaultItemUsernameInput.value = item.username;
        vaultItemPasswordInput.value = item.decryptedPassword || '';
        vaultItemTotpInput.value = item.decryptedTotpSecret || '';
    } else {
        vaultItemModalTitle.textContent = 'Add New Item';
        vaultItemIdInput.value = '';
    }
    vaultItemModal.classList.remove('hidden');
};

const closeVaultItemModal = () => {
    vaultItemModal.classList.add('hidden');
};

addItemButton.addEventListener('click', () => openVaultItemModal(null));
cancelVaultItemModalButton.addEventListener('click', closeVaultItemModal);

vaultItemForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    if (!decryptionKey || !userInfo) {
        alert('Vault is locked. Cannot save item.');
        return;
    }

    const id = vaultItemIdInput.value;
    const website = vaultItemWebsiteInput.value;
    const username = vaultItemUsernameInput.value;
    const password = vaultItemPasswordInput.value;
    const totpSecret = vaultItemTotpInput.value;

    try {
        const encryptedPassword = await crypto.encrypt(password, decryptionKey, userInfo.iv);
        let encryptedTotpSecret;
        if (totpSecret) {
            encryptedTotpSecret = await crypto.encrypt(totpSecret, decryptionKey, userInfo.iv);
        }

        if (id) { // Editing
            await apiClient.updateVaultItem(id, {
                website,
                username,
                password_encrypted: JSON.stringify(encryptedPassword),
                totpSecret_encrypted: totpSecret ? JSON.stringify(encryptedTotpSecret) : null,
            });
        } else { // Adding
            await apiClient.addVaultItem({
                website,
                username,
                password_encrypted: JSON.stringify(encryptedPassword),
                totpSecret_encrypted: totpSecret ? JSON.stringify(encryptedTotpSecret) : undefined,
            });
        }
        closeVaultItemModal();
        await loadAndRenderVault(); // Refresh vault view
    } catch (error) {
        alert(`Failed to save vault item: ${error}`);
    }
});


vaultListDiv.addEventListener('click', async (e) => {
    const target = e.target as HTMLElement;
    const itemId = target.getAttribute('data-item-id');
    if (!itemId) return;

    const item = vaultItems.find(i => i.id === itemId);
    if (!item) return;

    if (target.classList.contains('show-password-button')) {
        const passwordP = target.closest('.vault-item')?.querySelector('.password') as HTMLParagraphElement;
        if (passwordP) {
            if (passwordP.classList.contains('hidden')) {
                passwordP.textContent = item.decryptedPassword || 'Error decrypting';
                passwordP.classList.remove('hidden');
                target.textContent = 'Hide';
            } else {
                passwordP.textContent = '';
                passwordP.classList.add('hidden');
                target.textContent = 'Show';
            }
        }
    } else if (target.classList.contains('edit-item-button')) {
        openVaultItemModal(item);
    } else if (target.classList.contains('delete-item-button')) {
        if (confirm(`Are you sure you want to delete the item for ${item.website}?`)) {
            try {
                await apiClient.deleteVaultItem(item.id);
                await loadAndRenderVault();
            } catch (error) {
                alert(`Failed to delete item: ${error}`);
            }
        }
    } else if (target.classList.contains('show-totp-button')) {
        const totpDisplay = target.closest('.vault-item')?.querySelector('.totp-display') as HTMLElement;
        const totpCodeSpan = totpDisplay.querySelector('.totp-code') as HTMLElement;
        const totpTimerSpan = totpDisplay.querySelector('.totp-timer') as HTMLElement;

        if (totpDisplay.classList.contains('hidden')) {
            if (item.decryptedTotpSecret) {
                const updateTotp = () => {
                    const code = otplibAuthenticator.generate(item.decryptedTotpSecret!);
                    const timeLeft = otplibAuthenticator.timeRemaining();
                    totpCodeSpan.textContent = code;
                    totpTimerSpan.textContent = `(${timeLeft}s)`;
                };
                updateTotp();
                if (totpInterval) clearInterval(totpInterval);
                totpInterval = setInterval(updateTotp, 1000);
                totpDisplay.classList.remove('hidden');
                target.textContent = 'Hide TOTP';
            }
        } else {
            if (totpInterval) clearInterval(totpInterval);
            totpDisplay.classList.add('hidden');
            target.textContent = 'TOTP';
        }
    }
});

// --- Password Generator Logic ---
const openGeneratorModal = async () => {
    passwordGeneratorModal.classList.remove('hidden');
    // Generate an initial password
    await handleGeneratePassword();
};

const closeGeneratorModal = () => {
    passwordGeneratorModal.classList.add('hidden');
};

const handleGeneratePassword = async () => {
    const options = {
        length: parseInt(passwordLengthInput.value, 10),
        includeNumbers: includeNumbersCheckbox.checked,
        includeSymbols: includeSymbolsCheckbox.checked,
        includeUppercase: includeUppercaseCheckbox.checked,
        includeLowercase: includeLowercaseCheckbox.checked,
    };
    try {
        const { password } = await apiClient.generatePassword(options);
        generatedPasswordOutput.value = password;
    } catch (error) {
        alert(`Failed to generate password: ${error}`);
    }
};

generatePasswordButton.addEventListener('click', openGeneratorModal);
cancelGeneratorModalButton.addEventListener('click', closeGeneratorModal);
passwordLengthInput.addEventListener('input', () => {
    passwordLengthLabel.textContent = passwordLengthInput.value;
    handleGeneratePassword();
});
includeNumbersCheckbox.addEventListener('change', handleGeneratePassword);
includeSymbolsCheckbox.addEventListener('change', handleGeneratePassword);
includeUppercaseCheckbox.addEventListener('change', handleGeneratePassword);
includeLowercaseCheckbox.addEventListener('change', handleGeneratePassword);

copyPasswordButton.addEventListener('click', () => {
    navigator.clipboard.writeText(generatedPasswordOutput.value);
    copyPasswordButton.textContent = 'Copied!';
    setTimeout(() => { copyPasswordButton.textContent = 'Copy'; }, 1500);
});

usePasswordButton.addEventListener('click', () => {
    vaultItemPasswordInput.value = generatedPasswordOutput.value;
    closeGeneratorModal();
});


// --- Other Event Listeners (unchanged) ---
showRegisterLink.addEventListener('click', (e) => { e.preventDefault(); showView('register-view'); });
showLoginLink.addEventListener('click', (e) => { e.preventDefault(); showView('login-view'); });
registerForm.addEventListener('submit', async (e) => { e.preventDefault(); try { await apiClient.registerUser(registerUsernameInput.value, registerPasswordInput.value); alert('Registration successful! Please log in.'); showView('login-view'); } catch (error) { alert(`Registration failed: ${error}`); } });
registerPasskeyButton.addEventListener('click', async () => { if (!currentUser) { const username = prompt('Please enter your username to register a passkey'); if (!username) return; currentUser = username; } try { const options = await apiClient.getWebAuthnRegisterChallenge(currentUser); const attestation = await startRegistration(options); const verification = await apiClient.verifyWebAuthnRegister(currentUser, attestation); if (verification.verified) { alert('Passkey registered successfully!'); } else { alert('Passkey registration failed.'); } } catch (error) { alert(`Error registering passkey: ${error}`); } });
loginPasskeyButton.addEventListener('click', async () => { const username = loginUsernameInput.value; if (!username) { alert('Please enter your username to log in with a passkey.'); return; } try { const options = await apiClient.getWebAuthnLoginChallenge(username); const assertion = await startAuthentication(options); const verification = await apiClient.verifyWebAuthnLogin(username, assertion); if (verification.verified) { currentUser = username; showView('vault-view'); } else { alert('Passkey login failed.'); } } catch (error) { alert(`Error logging in with passkey: ${error}`); } });


// --- Initialization ---
const initialize = () => {
  const token = localStorage.getItem('jwt_token');
  if (token) {
    apiClient.setAuthToken(token);
    showView('vault-view');
  } else {
    showView('login-view');
  }
};

// --- App Start ---
showView('loading-view');
setTimeout(initialize, 50);
