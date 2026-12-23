// GemType Desktop — settings.json in userData, with the API key encrypted by
// the operating system (Electron safeStorage: DPAPI on Windows). This keeps
// the key from other users and from copies of the file, not from programs
// running as the same user.

'use strict';

const fs = require('fs');
const path = require('path');

function createSettingsStore({ file, safeStorage, defaults, platform = process.platform }) {
  // Electron writes its decryption key to "Local State" some seconds after the
  // first start. If the app died before that, the API key would be unreadable,
  // so leave it as is until then; a later load() encrypts it.
  function decryptionKeyOnDisk() {
    if (platform !== 'win32') return true;
    const state = JSON.parse(fs.readFileSync(path.join(path.dirname(file()), 'Local State'), 'utf8'));
    return Boolean(state.os_crypt && state.os_crypt.encrypted_key);
  }

  function encrypt(apiKey) {
    try {
      if (!safeStorage.isEncryptionAvailable() || !decryptionKeyOnDisk()) return null;
      const data = safeStorage.encryptString(apiKey);
      return safeStorage.decryptString(data) === apiKey ? data.toString('base64') : null;
    } catch { return null; }
  }

  function decrypt(encoded) {
    try { return safeStorage.decryptString(Buffer.from(encoded, 'base64')); }
    catch { return ''; } // other user or machine: ask for the key again
  }

  function save({ apiKey, ...rest }) {
    const apiKeyEncrypted = apiKey ? encrypt(apiKey) : null;
    const data = apiKeyEncrypted ? { ...rest, apiKeyEncrypted } : { ...rest, apiKey };
    fs.mkdirSync(path.dirname(file()), { recursive: true });
    // Replace in one step so a crash cannot leave a half-written file.
    fs.writeFileSync(file() + '.tmp', JSON.stringify(data, null, 2));
    fs.renameSync(file() + '.tmp', file());
  }

  function load() {
    let stored;
    try { stored = JSON.parse(fs.readFileSync(file(), 'utf8')); }
    catch { return { ...defaults }; }
    const { apiKeyEncrypted, ...rest } = stored;
    const settings = { ...defaults, ...rest };
    if (apiKeyEncrypted) settings.apiKey = decrypt(apiKeyEncrypted);
    else if (settings.apiKey && encrypt(settings.apiKey)) save(settings); // saved by an older version
    return settings;
  }

  return { load, save };
}

module.exports = { createSettingsStore };
