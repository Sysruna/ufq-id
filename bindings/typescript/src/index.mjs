import { blake3 } from '@noble/hashes/blake3';

export const CTX_ROOT_SEED = 'ufq-id v0.1.0 root_seed';
export const CTX_ID = 'ufq-id v0.1.0 id';
export const CTX_NEXT_SEED = 'ufq-id v0.1.0 next_seed';
export const CTX_RESYNC = 'ufq-id v0.1.0 resync';
export const ID_PREFIX = 'ufq1_';
export const DEFAULT_BUCKET_SECONDS = 30;
export const DEFAULT_MAX_COUNTER_DRIFT = 64;

function toBe64(value) {
  const buf = new Uint8Array(8);
  const view = new DataView(buf.buffer);
  view.setBigUint64(0, BigInt(value), false);
  return buf;
}

function base64UrlNoPad(bytes) {
  return Buffer.from(bytes)
    .toString('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/g, '');
}

export function deriveRootSeed(sharedSecret, kInit) {
  const material = new Uint8Array(sharedSecret.length + kInit.length);
  material.set(sharedSecret, 0);
  material.set(kInit, sharedSecret.length);
  const s0 = blake3(material, { context: CTX_ROOT_SEED, dkLen: 32 });
  material.fill(0);
  return s0;
}

export function deriveStep(seed, timeBucketTb, counterN) {
  const material = new Uint8Array(48);
  material.set(seed, 0);
  material.set(toBe64(timeBucketTb), 32);
  material.set(toBe64(counterN), 40);

  const idRaw = blake3(material, { context: CTX_ID, dkLen: 20 });
  const nextSeed = blake3(material, { context: CTX_NEXT_SEED, dkLen: 32 });
  material.fill(0);

  return {
    id: `${ID_PREFIX}${base64UrlNoPad(idRaw)}`,
    nextSeed,
  };
}

export function deriveResyncProof(seed, newTb, newCounter) {
  const material = new Uint8Array(48);
  material.set(seed, 0);
  material.set(toBe64(newTb), 32);
  material.set(toBe64(newCounter), 40);
  const proof = blake3(material, { context: CTX_RESYNC, dkLen: 32 });
  material.fill(0);
  return Buffer.from(proof).toString('hex');
}

export class DynamicIdEngine {
  #seed = null;
  #lastCounter = null;
  #destroyed = false;

  claimFirstUse(kInit, sharedSecret) {
    if (this.#destroyed) throw new Error('DynamicIdEngine is destroyed');
    if (this.#seed !== null) throw new Error('Session already claimed');
    this.#seed = deriveRootSeed(sharedSecret, kInit);
    this.#lastCounter = null;
  }

  initFromSeed(seedBytes) {
    if (this.#destroyed) throw new Error('DynamicIdEngine is destroyed');
    this.#seed = new Uint8Array(seedBytes);
    this.#lastCounter = null;
  }

  nextId(timeBucketTb, counterN) {
    if (this.#destroyed || this.#seed === null) {
      throw new Error('DynamicIdEngine not initialized or destroyed');
    }
    if (this.#lastCounter !== null && BigInt(counterN) <= BigInt(this.#lastCounter)) {
      throw new Error('Counter must be strictly monotonic');
    }
    const { id, nextSeed } = deriveStep(this.#seed, timeBucketTb, counterN);
    this.#seed.fill(0); // Immediate best-effort zeroization of S_n
    this.#seed = nextSeed;
    this.#lastCounter = BigInt(counterN);
    return id;
  }

  destroy() {
    if (this.#seed) {
      this.#seed.fill(0);
      this.#seed = null;
    }
    this.#destroyed = true;
  }

  get isDestroyed() {
    return this.#destroyed;
  }
}
