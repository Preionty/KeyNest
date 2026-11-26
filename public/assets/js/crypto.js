/* Client-only vault crypto. The server stores ciphertext and key wrapping metadata. */
(function (global) {
  'use strict';
  const encoder = new TextEncoder();
  const decoder = new TextDecoder();
  const params = Object.freeze({ time: 3, mem: 65536, parallelism: 1 });
  const bytes = (value) => new Uint8Array(value);
  const toB64 = (value) => btoa(String.fromCharCode(...new Uint8Array(value)));
  const fromB64 = (value) => Uint8Array.from(atob(value), (c) => c.charCodeAt(0));
  const uuid = () => crypto.randomUUID();

  async function derive(pass, salt) {
    if (!global.argon2 || !global.argon2.hash) throw new Error('The Argon2id module did not load. Reload the page and try again.');
    const result = await global.argon2.hash({
      pass,
      salt: toB64(salt),
      time: params.time,
      mem: params.mem,
      parallelism: params.parallelism,
      hashLen: 32,
      type: global.argon2.ArgonType.Argon2id
    });
    return crypto.subtle.importKey('raw', bytes(result.hash), { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
  }

  async function encrypt(key, value, aad) {
    const nonce = crypto.getRandomValues(new Uint8Array(12));
    const ciphertext = await crypto.subtle.encrypt({ name: 'AES-GCM', iv: nonce, additionalData: encoder.encode(aad), tagLength: 128 }, key, encoder.encode(JSON.stringify(value)));
    return { ciphertext: toB64(ciphertext), nonce: toB64(nonce) };
  }

  async function decrypt(key, ciphertext, nonce, aad) {
    const plaintext = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: fromB64(nonce), additionalData: encoder.encode(aad), tagLength: 128 }, key, fromB64(ciphertext));
    return JSON.parse(decoder.decode(plaintext));
  }

  async function makeVault(userId, masterPassword) {
    const vaultId = uuid();
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const dekBytes = crypto.getRandomValues(new Uint8Array(32));
    const masterKey = await derive(masterPassword, salt);
    const wrapNonce = crypto.getRandomValues(new Uint8Array(12));
    const wrapped = await crypto.subtle.encrypt({ name: 'AES-GCM', iv: wrapNonce, additionalData: encoder.encode(`keynest-wrap:v1:${userId}:${vaultId}`) }, masterKey, dekBytes);
    const recoveryKey = randomSecret();
    const recoverySalt = crypto.getRandomValues(new Uint8Array(16));
    const recoveryKek = await derive(recoveryKey, recoverySalt);
    const recoveryNonce = crypto.getRandomValues(new Uint8Array(12));
    const recoveryWrapped = await crypto.subtle.encrypt({ name: 'AES-GCM', iv: recoveryNonce, additionalData: encoder.encode(`keynest-wrap:v1:${userId}:${vaultId}`), tagLength: 128 }, recoveryKek, dekBytes);
    const dek = await crypto.subtle.importKey('raw', dekBytes, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
    dekBytes.fill(0);
    return {
      vaultId, dek, recoveryKey,
      vaultPayload: { vault_id: vaultId, kdf_salt: toB64(salt), kdf_parameters: params, wrapped_dek: toB64(wrapped), wrap_nonce: toB64(wrapNonce) },
      recoveryPayload: { salt: toB64(recoverySalt), wrapped_dek: toB64(recoveryWrapped), nonce: toB64(recoveryNonce) }
    };
  }

  async function unlockVault(userId, vault, passphrase) {
    const kek = await derive(passphrase, fromB64(vault.kdf_salt));
    const raw = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: fromB64(vault.wrap_nonce), additionalData: encoder.encode(`keynest-wrap:v1:${userId}:${vault.vault_id}`), tagLength: 128 }, kek, fromB64(vault.wrapped_dek));
    const key = await crypto.subtle.importKey('raw', raw, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
    new Uint8Array(raw).fill(0);
    return key;
  }

  async function unlockRecovery(userId, vaultId, recovery, secret) {
    const kek = await derive(secret, fromB64(recovery.recovery_salt));
    const raw = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: fromB64(recovery.wrap_nonce), additionalData: encoder.encode(`keynest-wrap:v1:${userId}:${vaultId}`), tagLength: 128 }, kek, fromB64(recovery.wrapped_dek));
    const key = await crypto.subtle.importKey('raw', raw, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
    new Uint8Array(raw).fill(0);
    return key;
  }

  function randomSecret() {
    const raw = crypto.getRandomValues(new Uint8Array(32));
    return toB64(raw).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
  }

  async function encryptItem(key, userId, itemId, value) {
    return encrypt(key, value, `keynest-item:v1:${userId}:${itemId}`);
  }
  async function decryptItem(key, userId, item) {
    return decrypt(key, item.payload_ciphertext, item.nonce, `keynest-item:v1:${userId}:${item.item_id}`);
  }

  global.KeyNestCrypto = { params, uuid, toB64, fromB64, makeVault, unlockVault, unlockRecovery, encryptItem, decryptItem, encrypt, decrypt, randomSecret };
})(window);
