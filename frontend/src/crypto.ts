// --- Helper function to convert ArrayBuffer to hex string ---
export const arrayBufferToHex = (buffer: ArrayBuffer): string => {
    return Array.from(new Uint8Array(buffer))
        .map(b => b.toString(16).padStart(2, '0'))
        .join('');
};

// --- Helper function to convert hex string to ArrayBuffer ---
export const hexToArrayBuffer = (hex: string): ArrayBuffer => {
    const bytes = new Uint8Array(hex.length / 2);
    for (let i = 0; i < hex.length; i += 2) {
        bytes[i / 2] = parseInt(hex.substr(i, 2), 16);
    }
    return bytes.buffer;
};

// --- Encrypts data using AES-GCM ---
export const encrypt = async (
    text: string,
    key: CryptoKey,
    iv: string
): Promise<{ content: string; tag: string }> => {
    const ivBuffer = hexToArrayBuffer(iv);
    const textBuffer = new TextEncoder().encode(text);

    const encryptedResult = await window.crypto.subtle.encrypt(
        {
            name: 'AES-GCM',
            iv: ivBuffer,
        },
        key,
        textBuffer
    );

    // In Web Crypto, the auth tag is appended to the ciphertext.
    // We need to separate them to match our backend's expected format.
    const tagLength = 16; // AES-GCM uses a 128-bit (16-byte) tag
    const contentBuffer = encryptedResult.slice(0, encryptedResult.byteLength - tagLength);
    const tagBuffer = encryptedResult.slice(encryptedResult.byteLength - tagLength);

    return {
        content: arrayBufferToHex(contentBuffer),
        tag: arrayBufferToHex(tagBuffer),
    };
};


// --- Derives a key from a password and salt using PBKDF2 ---
export const deriveKey = async (password: string, salt: string): Promise<CryptoKey> => {
    const passwordBuffer = new TextEncoder().encode(password);
    const saltBuffer = hexToArrayBuffer(salt);

    const importedKey = await window.crypto.subtle.importKey(
        'raw',
        passwordBuffer,
        { name: 'PBKDF2' },
        false,
        ['deriveKey']
    );

    const derivedKey = await window.crypto.subtle.deriveKey(
        {
            name: 'PBKDF2',
            salt: saltBuffer,
            iterations: 100000,
            hash: 'SHA-512',
        },
        importedKey,
        { name: 'AES-GCM', length: 256 },
        true,
        ['encrypt', 'decrypt']
    );

    return derivedKey;
};

// --- Decrypts data using AES-GCM ---
export const decrypt = async (
    encryptedData: { content: string; tag: string },
    key: CryptoKey,
    iv: string
): Promise<string> => {
    const ivBuffer = hexToArrayBuffer(iv);
    const tagBuffer = hexToArrayBuffer(encryptedData.tag);
    const contentBuffer = hexToArrayBuffer(encryptedData.content);

    // The encrypted content and the auth tag are combined for decryption in Web Crypto
    const fullEncryptedBuffer = new Uint8Array(contentBuffer.byteLength + tagBuffer.byteLength);
    fullEncryptedBuffer.set(new Uint8Array(contentBuffer), 0);
    fullEncryptedBuffer.set(new Uint8Array(tagBuffer), contentBuffer.byteLength);

    const decryptedBuffer = await window.crypto.subtle.decrypt(
        {
            name: 'AES-GCM',
            iv: ivBuffer,
        },
        key,
        fullEncryptedBuffer
    );

    return new TextDecoder().decode(decryptedBuffer);
};
