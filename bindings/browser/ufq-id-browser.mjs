/**
 * Zero-dependency pure JavaScript UFQ-ID browser client (WebCrypto API).
 * Designed for shell-less browser agents and Edge/Worker runtimes.
 * License: Apache-2.0
 */

export const UFQ_ERRORS = Object.freeze({
  ERR_INVALID_KEY: 'UFQ_ERR_INVALID_KEY',
  ERR_EPOCH_MISMATCH: 'UFQ_ERR_EPOCH_MISMATCH',
  ERR_HASH_MISMATCH: 'UFQ_ERR_HASH_MISMATCH',
  ERR_REPLAY_DETECTED: 'UFQ_ERR_REPLAY_DETECTED',
});

export class UfqStateError extends Error {
  constructor(code, message, details = {}) {
    super(message);
    this.name = 'UfqStateError';
    this.code = code;
    this.details = details;
  }
}

const enc = new TextEncoder();

function toHex(buf) {
  return Array.from(new Uint8Array(buf)).map((b) => b.toString(16).padStart(2, '0')).join('');
}

async function hmacSha256(keyBytes, message) {
  const cryptoObj = globalThis.crypto;
  if (!cryptoObj?.subtle) throw new UfqStateError(UFQ_ERRORS.ERR_INVALID_KEY, 'WebCrypto subtle API is unavailable');
  const key = await cryptoObj.subtle.importKey('raw', keyBytes, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return new Uint8Array(await cryptoObj.subtle.sign('HMAC', key, enc.encode(message)));
}

export class BrowserUfqRatchet {
  constructor(seedKey, initialEpoch = 0) {
    if (!seedKey || typeof seedKey !== 'string' || seedKey.length < 16) {
      throw new UfqStateError(UFQ_ERRORS.ERR_INVALID_KEY, 'seedKey must be a string of at least 16 characters');
    }
    this._keyBytes = enc.encode(seedKey);
    this.epoch = initialEpoch;
    this._seenNonces = new Set();
  }

  async deriveToken(context = 'default') {
    const nextEpoch = this.epoch + 1;
    const digest = await hmacSha256(this._keyBytes, `ufq-id:v0.1:${nextEpoch}:${context}`);
    this._keyBytes = digest;
    this.epoch = nextEpoch;
    const token = `ufq_${nextEpoch}_${toHex(digest).slice(0, 32)}`;
    return { epoch: nextEpoch, token };
  }

  async verifyToken(expectedEpoch, providedToken, context = 'default') {
    if (expectedEpoch <= this.epoch) {
      throw new UfqStateError(UFQ_ERRORS.ERR_REPLAY_DETECTED, `Replay or stale epoch ${expectedEpoch} <= ${this.epoch}`, { expectedEpoch, currentEpoch: this.epoch });
    }
    if (expectedEpoch !== this.epoch + 1) {
      throw new UfqStateError(UFQ_ERRORS.ERR_EPOCH_MISMATCH, `Expected epoch ${this.epoch + 1}, got ${expectedEpoch}`, { expectedEpoch, currentEpoch: this.epoch });
    }
    if (this._seenNonces.has(providedToken)) {
      throw new UfqStateError(UFQ_ERRORS.ERR_REPLAY_DETECTED, 'Duplicate token replay detected');
    }
    const digest = await hmacSha256(this._keyBytes, `ufq-id:v0.1:${expectedEpoch}:${context}`);
    const expectedToken = `ufq_${expectedEpoch}_${toHex(digest).slice(0, 32)}`;
    if (expectedToken !== providedToken) {
      throw new UfqStateError(UFQ_ERRORS.ERR_HASH_MISMATCH, 'Token digest mismatch for current ratchet state', { expectedEpoch });
    }
    this._keyBytes = digest;
    this.epoch = expectedEpoch;
    this._seenNonces.add(providedToken);
    return true;
  }
}
