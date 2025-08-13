const BASE_URL = '/api'; // Use a relative URL to let the dev server proxy the requests

let token: string | null = null;

export const setAuthToken = (newToken: string | null) => {
    token = newToken;
    if (newToken) {
        localStorage.setItem('jwt_token', newToken);
    } else {
        localStorage.removeItem('jwt_token');
    }
};

// On startup, check if a token exists in local storage
const storedToken = localStorage.getItem('jwt_token');
if (storedToken) {
    token = storedToken;
}


const getHeaders = () => {
    const headers: Record<string, string> = {
        'Content-Type': 'application/json',
    };
    if (token) {
        headers['Authorization'] = `Bearer ${token}`;
    }
    return headers;
};

export const registerUser = async (username?: string, masterPassword?: string) => {
    const response = await fetch('/register', {
        method: 'POST',
        headers: getHeaders(),
        body: JSON.stringify({ username, masterPassword }),
    });
    if (!response.ok) {
        throw new Error(await response.text());
    }
    return response.text();
};

export const loginUser = async (username?: string, masterPassword?: string) => {
    const response = await fetch('/login', {
        method: 'POST',
        headers: getHeaders(),
        body: JSON.stringify({ username, masterPassword }),
    });
    if (!response.ok) {
        throw new Error(await response.text());
    }
    const data = await response.json();
    setAuthToken(data.token);
    return data;
};

export const getWebAuthnRegisterChallenge = async (username: string) => {
    const response = await fetch('/webauthn/register-challenge', {
        method: 'POST',
        headers: getHeaders(),
        body: JSON.stringify({ username }),
    });
    if (!response.ok) {
        throw new Error(await response.text());
    }
    return response.json();
};

export const verifyWebAuthnRegister = async (username: string, response: any) => {
    const res = await fetch('/webauthn/register-verify', {
        method: 'POST',
        headers: getHeaders(),
        body: JSON.stringify({ username, response }),
    });
    if (!res.ok) {
        throw new Error(await res.text());
    }
    return res.json();
};

export const getWebAuthnLoginChallenge = async (username: string) => {
    const response = await fetch('/webauthn/login-challenge', {
        method: 'POST',
        headers: getHeaders(),
        body: JSON.stringify({ username }),
    });
    if (!response.ok) {
        throw new Error(await response.text());
    }
    return response.json();
};

export const verifyWebAuthnLogin = async (username: string, response: any) => {
    const res = await fetch('/webauthn/login-verify', {
        method: 'POST',
        headers: getHeaders(),
        body: JSON.stringify({ username, response }),
    });
    if (!res.ok) {
        throw new Error(await res.text());
    }
    const data = await res.json();
    if (data.verified && data.token) {
        setAuthToken(data.token);
    }
    return data;
};

export const getUserInfo = async () => {
    const response = await fetch('/api/me', {
        headers: getHeaders(),
    });
    if (!response.ok) {
        throw new Error(await response.text());
    }
    return response.json();
};

export const getVault = async () => {
    const response = await fetch('/api/vault', {
        headers: getHeaders(),
    });
    if (!response.ok) {
        throw new Error(await response.text());
    }
    return response.json();
};

export const addVaultItem = async (item: { website: string, username: string, password_encrypted: string, totpSecret_encrypted?: string }) => {
    const response = await fetch('/api/vault', {
        method: 'POST',
        headers: getHeaders(),
        body: JSON.stringify(item),
    });
    if (!response.ok) {
        throw new Error(await response.text());
    }
    return response.json();
};

export const updateVaultItem = async (id: string, item: { website?: string, username?: string, password_encrypted?: string, totpSecret_encrypted?: string | null }) => {
    const response = await fetch(`/api/vault/${id}`, {
        method: 'PUT',
        headers: getHeaders(),
        body: JSON.stringify(item),
    });
    if (!response.ok) {
        throw new Error(await response.text());
    }
    return response.json();
};

export const deleteVaultItem = async (id: string) => {
    const response = await fetch(`/api/vault/${id}`, {
        method: 'DELETE',
        headers: getHeaders(),
    });
    if (!response.ok) {
        throw new Error(await response.text());
    }
};

export const generatePassword = async (options: any) => {
    const response = await fetch('/api/generate-password', {
        method: 'POST',
        headers: getHeaders(),
        body: JSON.stringify(options),
    });
    if (!response.ok) {
        throw new Error(await response.text());
    }
    return response.json();
};
