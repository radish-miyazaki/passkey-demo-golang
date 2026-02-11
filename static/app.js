// Utility functions
function base64UrlToArrayBuffer(base64url) {
    const base64 = base64url.replace(/-/g, '+').replace(/_/g, '/');
    const padding = '='.repeat((4 - base64.length % 4) % 4);
    const binary = atob(base64 + padding);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
        bytes[i] = binary.charCodeAt(i);
    }
    return bytes.buffer;
}

function arrayBufferToBase64Url(buffer) {
    const bytes = new Uint8Array(buffer);
    let binary = '';
    for (let i = 0; i < bytes.length; i++) {
        binary += String.fromCharCode(bytes[i]);
    }
    return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '');
}

function showMessage(text, isError = false) {
    const msg = document.getElementById('message');
    msg.textContent = text;
    msg.className = 'message ' + (isError ? 'error' : 'success');
}

function clearMessage() {
    document.getElementById('message').className = 'message';
}

function showTab(tab) {
    clearMessage();
    const tabs = document.querySelectorAll('.tab');
    tabs.forEach((t, i) => {
        t.classList.toggle('active', (tab === 'register' && i === 0) || (tab === 'login' && i === 1));
    });
    document.getElementById('register-form').classList.toggle('hidden', tab !== 'register');
    document.getElementById('login-form').classList.toggle('hidden', tab !== 'login');
}

function showUserSection(user) {
    document.getElementById('auth-section').classList.add('hidden');
    document.getElementById('user-section').classList.remove('hidden');
    document.getElementById('user-displayname').textContent = user.displayName;
    document.getElementById('user-username').textContent = user.username;
    document.getElementById('user-created').textContent = new Date(user.createdAt).toLocaleDateString('ja-JP');
}

function showAuthSection() {
    document.getElementById('auth-section').classList.remove('hidden');
    document.getElementById('user-section').classList.add('hidden');
}

// Check authentication on page load
async function checkAuth() {
    try {
        const res = await fetch('/api/me');
        if (res.ok) {
            const user = await res.json();
            showUserSection(user);
        }
    } catch (e) {
        console.log('Not authenticated');
    }
}

// Registration flow
async function register() {
    const username = document.getElementById('reg-username').value.trim();
    const displayName = document.getElementById('reg-displayname').value.trim();

    if (!username) {
        showMessage('ユーザー名を入力してください', true);
        return;
    }

    try {
        // Begin registration
        const beginRes = await fetch('/api/register/begin', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ username, displayName })
        });

        if (!beginRes.ok) {
            const err = await beginRes.json();
            showMessage(err.error || '登録開始に失敗しました', true);
            return;
        }

        const options = await beginRes.json();

        // Convert base64url to ArrayBuffer
        options.publicKey.challenge = base64UrlToArrayBuffer(options.publicKey.challenge);
        options.publicKey.user.id = base64UrlToArrayBuffer(options.publicKey.user.id);
        if (options.publicKey.excludeCredentials) {
            options.publicKey.excludeCredentials = options.publicKey.excludeCredentials.map(c => ({
                ...c,
                id: base64UrlToArrayBuffer(c.id)
            }));
        }

        // Create credential
        const credential = await navigator.credentials.create(options);

        // Prepare response
        const response = {
            id: credential.id,
            rawId: arrayBufferToBase64Url(credential.rawId),
            type: credential.type,
            response: {
                clientDataJSON: arrayBufferToBase64Url(credential.response.clientDataJSON),
                attestationObject: arrayBufferToBase64Url(credential.response.attestationObject)
            }
        };

        // Finish registration
        const finishRes = await fetch('/api/register/finish', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(response)
        });

        if (!finishRes.ok) {
            const err = await finishRes.json();
            showMessage(err.error || '登録完了に失敗しました', true);
            return;
        }

        showMessage('登録が完了しました！');
        checkAuth();

    } catch (e) {
        console.error(e);
        showMessage('パスキーの作成に失敗しました: ' + e.message, true);
    }
}

// Login flow
async function login() {
    const username = document.getElementById('login-username').value.trim();

    if (!username) {
        showMessage('ユーザー名を入力してください', true);
        return;
    }

    try {
        // Begin login
        const beginRes = await fetch('/api/login/begin', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ username })
        });

        if (!beginRes.ok) {
            const err = await beginRes.json();
            showMessage(err.error || 'ログイン開始に失敗しました', true);
            return;
        }

        const options = await beginRes.json();

        // Convert base64url to ArrayBuffer
        options.publicKey.challenge = base64UrlToArrayBuffer(options.publicKey.challenge);
        if (options.publicKey.allowCredentials) {
            options.publicKey.allowCredentials = options.publicKey.allowCredentials.map(c => ({
                ...c,
                id: base64UrlToArrayBuffer(c.id)
            }));
        }

        // Get credential
        const credential = await navigator.credentials.get(options);

        // Prepare response
        const response = {
            id: credential.id,
            rawId: arrayBufferToBase64Url(credential.rawId),
            type: credential.type,
            response: {
                clientDataJSON: arrayBufferToBase64Url(credential.response.clientDataJSON),
                authenticatorData: arrayBufferToBase64Url(credential.response.authenticatorData),
                signature: arrayBufferToBase64Url(credential.response.signature),
                userHandle: credential.response.userHandle
                    ? arrayBufferToBase64Url(credential.response.userHandle)
                    : null
            }
        };

        // Finish login
        const finishRes = await fetch('/api/login/finish', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(response)
        });

        if (!finishRes.ok) {
            const err = await finishRes.json();
            showMessage(err.error || 'ログイン完了に失敗しました', true);
            return;
        }

        showMessage('ログインしました！');
        checkAuth();

    } catch (e) {
        console.error(e);
        showMessage('パスキーの認証に失敗しました: ' + e.message, true);
    }
}

// Logout
async function logout() {
    try {
        await fetch('/api/logout', { method: 'POST' });
        showAuthSection();
        showMessage('ログアウトしました');
    } catch (e) {
        console.error(e);
    }
}

// Initialize
checkAuth();
