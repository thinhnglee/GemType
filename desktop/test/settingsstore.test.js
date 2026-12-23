'use strict';
const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { createSettingsStore } = require('../settingsstore.js');

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'gemtype-settings-'));
const file = path.join(dir, 'profile', 'settings.json');
const raw = () => fs.readFileSync(file, 'utf8');
const put = (o) => { fs.mkdirSync(path.dirname(file), { recursive: true }); fs.writeFileSync(file, JSON.stringify(o)); };
const defaults = { apiKey: '', model: 'm', language: 'auto' };
// Reversible stand-in for the OS encryption, tied to one "user".
const crypt = (user, available = true) => ({
  isEncryptionAvailable: () => available,
  encryptString: (t) => Buffer.from(user + ':' + [...t].reverse().join('')),
  decryptString: (b) => {
    const [u, t] = b.toString().split(':');
    if (u !== user) throw new Error('cannot decrypt');
    return [...t].reverse().join('');
  },
});
const store = (s) => createSettingsStore({ file: () => file, safeStorage: s, defaults, platform: 'darwin' });

// 1. no file yet: defaults
assert.deepStrictEqual(store(crypt('me')).load(), defaults);

// 2. the saved file does not contain the key, and it loads back
store(crypt('me')).save({ apiKey: 'SECRET1', model: 'x', language: 'auto' });
assert.ok(!raw().includes('SECRET1'));
assert.strictEqual(JSON.parse(raw()).apiKey, undefined);
assert.deepStrictEqual(store(crypt('me')).load(), { apiKey: 'SECRET1', model: 'x', language: 'auto' });

// 3. an existing plain-text key is encrypted on first load, other settings kept
put({ apiKey: 'SECRET2', model: 'y', language: 'English' });
assert.deepStrictEqual(store(crypt('me')).load(), { apiKey: 'SECRET2', model: 'y', language: 'English' });
assert.ok(!raw().includes('SECRET2'), 'plain text is gone');
assert.strictEqual(store(crypt('me')).load().apiKey, 'SECRET2');

// 4. another user or machine cannot read it; the file is left alone
const before = raw();
assert.strictEqual(store(crypt('other')).load().apiKey, '');
assert.strictEqual(raw(), before);

// 5. encryption that does not round-trip never replaces the plain key
put({ apiKey: 'SECRET3' });
const broken = { ...crypt('me'), decryptString: () => 'garbage' };
assert.strictEqual(store(broken).load().apiKey, 'SECRET3');
assert.ok(raw().includes('SECRET3'), 'key is not lost');

// 6. no encryption on this system: works as before
store(crypt('me', false)).save({ apiKey: 'SECRET4', model: 'x' });
assert.strictEqual(store(crypt('me', false)).load().apiKey, 'SECRET4');

// 7. clearing the key clears it
store(crypt('me')).save({ apiKey: '', model: 'x' });
assert.strictEqual(store(crypt('me')).load().apiKey, '');

// 8. on Windows the decryption key reaches "Local State" some seconds after the
// first start; encrypting before that could lose the API key in a crash
const localState = path.join(path.dirname(file), 'Local State');
const win = () => createSettingsStore({ file: () => file, safeStorage: crypt('me'), defaults, platform: 'win32' });
win().save({ apiKey: 'SECRET5', model: 'x' });
assert.ok(raw().includes('SECRET5'), 'not encrypted yet');
assert.strictEqual(win().load().apiKey, 'SECRET5');
fs.writeFileSync(localState, JSON.stringify({ os_crypt: { encrypted_key: 'k' } }));
assert.strictEqual(win().load().apiKey, 'SECRET5');
assert.ok(!raw().includes('SECRET5'), 'encrypted once the key is on disk');

fs.rmSync(dir, { recursive: true });
console.log('settingsstore.test.js: all assertions passed');
