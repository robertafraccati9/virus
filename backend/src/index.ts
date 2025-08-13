import express, { Request, Response, NextFunction } from 'express';
import bcrypt from 'bcrypt';
import jwt from 'jsonwebtoken';
import fs from 'fs';
import path from 'path';
import crypto from 'crypto';
import { v4 as uuidv4 } from 'uuid';
import { authenticator as otplibAuthenticator } from 'otplib';
import {
    generateRegistrationOptions,
    verifyRegistrationResponse,
    generateAuthenticationOptions,
    verifyAuthenticationResponse,
} from '@simplewebauthn/server';
import type {
    VerifiedRegistrationResponse,
    VerifiedAuthenticationResponse,
} from '@simplewebauthn/server';
import type { AuthenticatorDevice } from '@simplewebauthn/server/esm/deps';


const app = express();
const port = process.env.PORT || 3000;
const JWT_SECRET = 'your-super-secret-key'; // In a real app, use an environment variable

// --- WebAuthn Relying Party (RP) Configuration ---
const rpName = 'Password Manager';
const rpID = 'localhost';
const origin = `http://${rpID}:${port}`;


app.use(express.json());

const dbPath = path.join(__dirname, '../db.json');

// --- Types ---
interface VaultItem {
    id: string;
    website: string;
    username: string;
    password_encrypted: string;
    totpSecret_encrypted?: string;
}

interface Authenticator {
    credentialID: Uint8Array;
    credentialPublicKey: Uint8Array;
    counter: number;
    credentialDeviceType: 'singleDevice' | 'multiDevice';
    credentialBackedUp: boolean;
    transports?: AuthenticatorTransport[];
}

interface User {
    username: string;
    hashedPassword?: string;
    role: 'admin' | 'user';
    salt: string;
    iv: string;
    vault: VaultItem[];
    authenticators: Authenticator[];
    currentChallenge?: string;
}

interface AuditLogEntry {
    id: string;
    timestamp: string;
    action: string;
    username: string;
    details: any;
}

interface AppDb {
    users: User[];
    auditLogs: AuditLogEntry[];
}

let database: AppDb = { users: [], auditLogs: [] };
try {
    const rawData = fs.readFileSync(dbPath, 'utf-8');
    if (rawData) {
        const parsed = JSON.parse(rawData);
        if (parsed.users) {
            parsed.users.forEach((user: User) => {
                if (user.authenticators) {
                    user.authenticators.forEach(auth => {
                        auth.credentialID = Buffer.from((auth.credentialID as any).data);
                        auth.credentialPublicKey = Buffer.from((auth.credentialPublicKey as any).data);
                    });
                }
            });
        }
        database = { users: parsed.users || [], auditLogs: parsed.auditLogs || [] };
    }
} catch (error) {
    // if db.json doesn't exist or is empty, it will be created with the initial empty state
}

const saveDb = () => {
    const dataToSave = JSON.parse(JSON.stringify(database));
    fs.writeFileSync(dbPath, JSON.stringify(dataToSave, null, 2));
}

// --- Audit Log Helper ---
const logAuditEvent = (action: string, username: string, details: any = {}) => {
    const newLog: AuditLogEntry = {
        id: uuidv4(),
        timestamp: new Date().toISOString(),
        action,
        username,
        details,
    };
    database.auditLogs.push(newLog);
    saveDb();
};


// --- Encryption Helpers ---
const algorithm = 'aes-256-gcm';

const deriveKey = (masterPassword: string, salt: string) => {
    return crypto.pbkdf2Sync(masterPassword, salt, 100000, 32, 'sha512');
};

const encrypt = (text: string, key: Buffer, iv: string) => {
    const ivBuffer = Buffer.from(iv, 'hex');
    const cipher = crypto.createCipheriv(algorithm, key, ivBuffer);
    const encrypted = Buffer.concat([cipher.update(text, 'utf8'), cipher.final()]);
    const authTag = cipher.getAuthTag();
    return {
        content: encrypted.toString('hex'),
        tag: authTag.toString('hex'),
    };
};

const decrypt = (encrypted: { content: string; tag: string }, key: Buffer, iv: string) => {
    const ivBuffer = Buffer.from(iv, 'hex');
    const decipher = crypto.createDecipheriv(algorithm, key, ivBuffer);
    decipher.setAuthTag(Buffer.from(encrypted.tag, 'hex'));
    const decrypted = Buffer.concat([decipher.update(Buffer.from(encrypted.content, 'hex')), decipher.final()]);
    return decrypted.toString('utf8');
};

// --- Auth Middleware ---
interface AuthenticatedRequest extends Request {
    user?: User;
}

const authenticateToken = (req: AuthenticatedRequest, res: Response, next: NextFunction) => {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1];

    if (token == null) return res.sendStatus(401);

    jwt.verify(token, JWT_SECRET, (err: any, decoded: any) => {
        if (err) return res.sendStatus(403);
        const user = database.users.find(u => u.username === decoded.username);
        if (!user) return res.sendStatus(404);
        req.user = user;
        next();
    });
};

const authenticateAdmin = (req: AuthenticatedRequest, res: Response, next: NextFunction) => {
    if (req.user?.role !== 'admin') {
        return res.status(403).send('Forbidden: Admins only');
    }
    next();
};


// --- Auth Endpoints ---
app.post('/register', async (req: Request, res: Response) => {
    try {
        const { username, masterPassword } = req.body;

        if (!username || !masterPassword) {
            return res.status(400).send('Username and master password are required');
        }

        const userExists = database.users.find(user => user.username === username);
        if (userExists) {
            return res.status(400).send('User already exists');
        }

        const hashedPassword = await bcrypt.hash(masterPassword, 10);
        const salt = crypto.randomBytes(16).toString('hex');
        const iv = crypto.randomBytes(16).toString('hex');

        const role = database.users.length === 0 ? 'admin' : 'user';

        const newUser: User = { username, hashedPassword, role, salt, iv, vault: [], authenticators: [] };
        database.users.push(newUser);
        logAuditEvent('USER_REGISTER_SUCCESS', username);
        saveDb();

        res.status(201).send('User registered successfully');
    } catch (error) {
        console.error(error);
        logAuditEvent('USER_REGISTER_FAIL', req.body.username, { error: (error as Error).message });
        res.status(500).send('Internal server error');
    }
});

app.post('/login', async (req: Request, res: Response) => {
    try {
        const { username, masterPassword } = req.body;

        if (!username || !masterPassword) {
            return res.status(400).send('Username and master password are required');
        }

        const user = database.users.find(user => user.username === username);
        if (!user || !user.hashedPassword) {
            logAuditEvent('LOGIN_FAIL', username, { reason: 'Invalid credentials' });
            return res.status(400).send('Invalid credentials');
        }

        const isPasswordCorrect = await bcrypt.compare(masterPassword, user.hashedPassword);
        if (!isPasswordCorrect) {
            logAuditEvent('LOGIN_FAIL', username, { reason: 'Invalid credentials' });
            return res.status(400).send('Invalid credentials');
        }

        const token = jwt.sign({ username }, JWT_SECRET, { expiresIn: '1h' });
        logAuditEvent('LOGIN_SUCCESS', username);
        res.json({ token });
    } catch (error) {
        console.error(error);
        logAuditEvent('LOGIN_FAIL', req.body.username, { error: (error as Error).message });
        res.status(500).send('Internal server error');
    }
});


// --- WebAuthn Endpoints ---
app.post('/webauthn/register-challenge', async (req, res) => {
    const { username } = req.body;
    if (!username) return res.status(400).send('Username is required');

    let user = database.users.find(u => u.username === username);
    if (!user) {
        const salt = crypto.randomBytes(16).toString('hex');
        const iv = crypto.randomBytes(16).toString('hex');
        const role = database.users.length === 0 ? 'admin' : 'user';
        user = { username, role, salt, iv, vault: [], authenticators: [] };
        database.users.push(user);
        logAuditEvent('USER_REGISTER_SUCCESS_PASSKEY_INIT', username);
    }

    const options = await generateRegistrationOptions({
        rpName,
        rpID,
        userID: user.username,
        userName: user.username,
        userDisplayName: user.username,
        attestationType: 'none',
        excludeCredentials: user.authenticators.map(auth => ({
            id: auth.credentialID,
            type: 'public-key',
            transports: auth.transports,
        })),
    });

    user.currentChallenge = options.challenge;
    saveDb();

    res.json(options);
});

app.post('/webauthn/register-verify', async (req, res) => {
    const { username, response } = req.body;
    if (!username || !response) return res.status(400).send('Username and response are required');

    const user = database.users.find(u => u.username === username);
    if (!user || !user.currentChallenge) return res.status(400).send('User not found or no challenge was generated');

    let verification: VerifiedRegistrationResponse;
    try {
        verification = await verifyRegistrationResponse({
            response,
            expectedChallenge: user.currentChallenge,
            expectedOrigin: origin,
            expectedRPID: rpID,
        });
    } catch (error) {
        console.error(error);
        logAuditEvent('PASSKEY_REGISTER_FAIL', username, { error: (error as Error).message });
        return res.status(400).send({ error: (error as Error).message });
    }

    const { verified, registrationInfo } = verification;

    if (verified && registrationInfo) {
        const { credentialPublicKey, credentialID, counter } = registrationInfo;
        const newAuthenticator: Authenticator = {
            credentialID,
            credentialPublicKey,
            counter,
            credentialDeviceType: 'singleDevice',
            credentialBackedUp: false,
        };
        user.authenticators.push(newAuthenticator);
        user.currentChallenge = undefined;
        logAuditEvent('PASSKEY_REGISTER_SUCCESS', username, { credentialID: Buffer.from(credentialID).toString('base64') });
        saveDb();
        return res.send({ verified });
    }

    logAuditEvent('PASSKEY_REGISTER_FAIL', username, { reason: 'Verification failed' });
    res.status(400).send({ verified: false });
});

app.post('/webauthn/login-challenge', async (req, res) => {
    const { username } = req.body;
    if (!username) return res.status(400).send('Username is required');

    const user = database.users.find(u => u.username === username);
    if (!user) return res.status(404).send('User not found');

    const options = await generateAuthenticationOptions({
        allowCredentials: user.authenticators.map(auth => ({
            id: auth.credentialID,
            type: 'public-key',
            transports: auth.transports,
        })),
    });

    user.currentChallenge = options.challenge;
    saveDb();

    res.json(options);
});

app.post('/webauthn/login-verify', async (req, res) => {
    const { username, response } = req.body;
    if (!username || !response) return res.status(400).send('Username and response are required');

    const user = database.users.find(u => u.username === username);
    if (!user || !user.currentChallenge) return res.status(400).send('User not found or no challenge was generated');

    const authenticator = user.authenticators.find(auth => Buffer.from(auth.credentialID).toString('base64') === response.id);
    if (!authenticator) {
        logAuditEvent('PASSKEY_LOGIN_FAIL', username, { reason: 'Authenticator not found' });
        return res.status(400).send('Authenticator not found');
    }

    let verification: VerifiedAuthenticationResponse;
    try {
        verification = await verifyAuthenticationResponse({
            response,
            expectedChallenge: user.currentChallenge,
            expectedOrigin: origin,
            expectedRPID: rpID,
            authenticator,
        });
    } catch (error) {
        console.error(error);
        logAuditEvent('PASSKEY_LOGIN_FAIL', username, { error: (error as Error).message });
        return res.status(400).send({ error: (error as Error).message });
    }

    const { verified } = verification;

    if (verified) {
        authenticator.counter = verification.authenticationInfo.newCounter;
        user.currentChallenge = undefined;
        saveDb();

        const token = jwt.sign({ username: user.username }, JWT_SECRET, { expiresIn: '1h' });
        logAuditEvent('PASSKEY_LOGIN_SUCCESS', username);
        return res.send({ verified, token });
    }

    logAuditEvent('PASSKEY_LOGIN_FAIL', username, { reason: 'Verification failed' });
    res.status(400).send({ verified: false });
});


// --- Vault Endpoints ---
app.get('/api/me', authenticateToken, (req: AuthenticatedRequest, res: Response) => {
    try {
        const user = req.user!;
        res.json({
            username: user.username,
            salt: user.salt,
            iv: user.iv,
        });
    } catch (error) {
        console.error(error);
        res.status(500).send('Internal server error');
    }
});

app.post('/api/vault', authenticateToken, (req: AuthenticatedRequest, res: Response) => {
    try {
        const { website, username, password_encrypted, totpSecret_encrypted } = req.body;
        const user = req.user!;

        if (!website || !username || !password_encrypted) {
            return res.status(400).send('Website, username, and encrypted password are required');
        }

        const newItem: VaultItem = {
            id: uuidv4(),
            website,
            username,
            password_encrypted,
            totpSecret_encrypted,
        };

        user.vault.push(newItem);
        logAuditEvent('VAULT_ITEM_CREATE', user.username, { vaultItemId: newItem.id });
        saveDb();

        res.status(201).json(newItem);
    } catch (error) {
        console.error(error);
        res.status(500).send('Internal server error');
    }
});

app.get('/api/vault', authenticateToken, (req: AuthenticatedRequest, res: Response) => {
    try {
        const user = req.user!;
        logAuditEvent('VAULT_FETCH', user.username);
        res.json(user.vault);
    } catch (error) {
        console.error(error);
        res.status(500).send('Internal server error');
    }
});


app.put('/api/vault/:id', authenticateToken, (req: AuthenticatedRequest, res: Response) => {
    try {
        const { id } = req.params;
        const { website, username, password_encrypted, totpSecret_encrypted } = req.body;
        const user = req.user!;

        const itemIndex = user.vault.findIndex(item => item.id === id);
        if (itemIndex === -1) {
            return res.status(404).send('Item not found');
        }

        if (website) user.vault[itemIndex].website = website;
        if (username) user.vault[itemIndex].username = username;
        if (password_encrypted) user.vault[itemIndex].password_encrypted = password_encrypted;
        if (totpSecret_encrypted) user.vault[itemIndex].totpSecret_encrypted = totpSecret_encrypted;
        // Note: This allows clearing the totp secret by passing an empty string.
        // A more robust implementation might handle `null` or `undefined`.
        else if (totpSecret_encrypted === null) {
            delete user.vault[itemIndex].totpSecret_encrypted;
        }


        logAuditEvent('VAULT_ITEM_UPDATE', user.username, { vaultItemId: id });
        saveDb();
        res.json(user.vault[itemIndex]);

    } catch (error) {
        console.error(error);
        res.status(500).send('Internal server error');
    }
});


app.delete('/api/vault/:id', authenticateToken, (req: AuthenticatedRequest, res: Response) => {
    try {
        const { id } = req.params;
        const user = req.user!;

        const itemIndex = user.vault.findIndex(item => item.id === id);
        if (itemIndex === -1) {
            return res.status(404).send('Item not found');
        }

        user.vault.splice(itemIndex, 1);
        logAuditEvent('VAULT_ITEM_DELETE', user.username, { vaultItemId: id });
        saveDb();

        res.status(204).send();
    } catch (error) {
        console.error(error);
        res.status(500).send('Internal server error');
    }
});


// --- Password Generator ---
const generatePassword = (options: {
    length: number;
    includeNumbers: boolean;
    includeSymbols: boolean;
    includeUppercase: boolean;
    includeLowercase: boolean;
}) => {
    const numbers = '0123456789';
    const symbols = '!@#$%^&*()_+-=[]{}|;:,.<>?';
    const uppercase = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
    const lowercase = 'abcdefghijklmnopqrstuvwxyz';

    let allChars = '';
    let password = '';

    if (options.includeNumbers) {
        allChars += numbers;
        password += numbers[crypto.randomInt(numbers.length)];
    }
    if (options.includeSymbols) {
        allChars += symbols;
        password += symbols[crypto.randomInt(symbols.length)];
    }
    if (options.includeUppercase) {
        allChars += uppercase;
        password += uppercase[crypto.randomInt(uppercase.length)];
    }
    if (options.includeLowercase) {
        allChars += lowercase;
        password += lowercase[crypto.randomInt(lowercase.length)];
    }

    for (let i = password.length; i < options.length; i++) {
        password += allChars[crypto.randomInt(allChars.length)];
    }

    return password.split('').sort(() => 0.5 - Math.random()).join('');
};

app.post('/api/generate-password', (req: Request, res: Response) => {
    try {
        const {
            length = 16,
            includeNumbers = true,
            includeSymbols = true,
            includeUppercase = true,
            includeLowercase = true,
        } = req.body;

        if (length < 4) {
            return res.status(400).send('Password length must be at least 4');
        }

        const password = generatePassword({
            length,
            includeNumbers,
            includeSymbols,
            includeUppercase,
            includeLowercase,
        });

        res.json({ password });
    } catch (error) {
        console.error(error);
        res.status(500).send('Internal server error');
    }
});

// --- Admin Endpoints ---
app.get('/api/audit-logs', authenticateToken, authenticateAdmin, (req: AuthenticatedRequest, res: Response) => {
    res.json(database.auditLogs);
});


app.get('/', (req: Request, res: Response) => {
  res.send('Hello, World!');
});

app.listen(port, () => {
  console.log(`Server is running on port ${port}`);
});
