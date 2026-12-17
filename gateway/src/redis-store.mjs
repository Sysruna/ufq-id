import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { blake3 } from '@noble/hashes/blake3';
import { deriveStep, deriveResyncProof } from '../../bindings/typescript/src/index.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CLAIM_LUA = fs.readFileSync(path.join(__dirname, '../lua/claim_tofu.lua'), 'utf8');
const RATCHET_CAS_LUA = fs.readFileSync(path.join(__dirname, '../lua/ratchet_cas.lua'), 'utf8');
const RESYNC_CAS_LUA = fs.readFileSync(path.join(__dirname, '../lua/resync_cas.lua'), 'utf8');

function hashKey(raw) {
  return Buffer.from(blake3(Buffer.from(raw), { dkLen: 16 })).toString('hex');
}

/**
 * Real Redis Cluster Lua CAS Store using EVALSHA (with automatic SCRIPT LOAD).
 * Every session key uses `{session_id}` hashtag for single-slot Cluster routing.
 */
export class RedisLuaCasStore {
  constructor(redisClient, { maxCounterDrift = 64, consumedTtlSec = 600, claimTtlSec = 86400 } = {}) {
    this.redis = redisClient;
    this.maxCounterDrift = maxCounterDrift;
    this.consumedTtlSec = consumedTtlSec;
    this.claimTtlSec = claimTtlSec;
    this.shas = {};
  }

  async #evalLua(name, source, keys, args) {
    if (!this.shas[name]) {
      this.shas[name] = await this.redis.script('LOAD', source);
    }
    try {
      return await this.redis.evalsha(this.shas[name], keys.length, ...keys, ...args);
    } catch (err) {
      if (String(err?.message || '').includes('NOSCRIPT')) {
        this.shas[name] = await this.redis.script('LOAD', source);
        return await this.redis.evalsha(this.shas[name], keys.length, ...keys, ...args);
      }
      throw err;
    }
  }

  async claimTofu({ kInitHex, sessionId, rootSeedHex, initialTb }) {
    const claimKey = `ufq:{${hashKey(kInitHex)}}:claim`;
    const [ok, reason] = await this.#evalLua('claim', CLAIM_LUA, [claimKey], [sessionId, String(this.claimTtlSec)]);
    if (Number(ok) !== 1) {
      return { status: 409, code: reason };
    }
    const stateKey = `ufq:{${sessionId}}:state`;
    await this.redis.hset(stateKey, {
      seed_hex: rootSeedHex,
      counter: '-1',
      last_tb: String(initialTb),
      status: 'active',
    });
    return { status: 200, sessionId, nextHint: `tb=${initialTb};n=0` };
  }

  async verifyAndAdvance({ sessionId, candidateId, serverTb }) {
    const stateKey = `ufq:{${sessionId}}:state`;
    const consumedKey = `ufq:{${sessionId}}:consumed`;

    const state = await this.redis.hgetall(stateKey);
    if (!state || !state.seed_hex) {
      return { status: 401, code: 'UNKNOWN_SESSION' };
    }

    const curSeed = Buffer.from(state.seed_hex, 'hex');
    const lastCounter = Number(state.counter ?? -1);

    // Search sliding window T_b ± 1 across [lastCounter + 1 .. lastCounter + maxCounterDrift]
    // (For first step when lastCounter === -1, counter starts at 0)
    const startCtr = lastCounter + 1;
    const endCtr = lastCounter + this.maxCounterDrift;
    let matched = null;

    for (const tb of [serverTb, serverTb - 1, serverTb + 1]) {
      for (let ctr = startCtr; ctr <= endCtr; ctr++) {
        const step = deriveStep(curSeed, tb, ctr);
        if (step.id === candidateId) {
          matched = { tb, ctr, nextSeedHex: Buffer.from(step.nextSeed).toString('hex') };
          break;
        }
      }
      if (matched) break;
    }

    if (!matched) {
      // Check if it was already consumed (replay -> 401) or drifted outside T_b ± 1 (422)
      const isConsumed = await this.redis.sismember(consumedKey, candidateId);
      if (isConsumed) return { status: 401, code: 'REPLAY_DETECTED' };

      // Probe slightly wider drift (±5 buckets) to distinguish 422 window drift vs 401 invalid ID
      for (const offset of [-5, -4, -3, -2, 2, 3, 4, 5]) {
        const tb = serverTb + offset;
        for (let ctr = startCtr; ctr <= startCtr + 4; ctr++) {
          if (deriveStep(curSeed, tb, ctr).id === candidateId) {
            return { status: 422, code: 'TIME_BUCKET_OUT_OF_WINDOW' };
          }
        }
      }
      return { status: 401, code: 'REPLAY_OR_INVALID_ID' };
    }

    const res = await this.#evalLua(
      'ratchet_cas',
      RATCHET_CAS_LUA,
      [stateKey, consumedKey],
      [
        state.seed_hex,
        candidateId,
        matched.nextSeedHex,
        String(matched.tb),
        String(matched.ctr),
        String(serverTb),
        String(this.maxCounterDrift),
        String(this.consumedTtlSec),
      ]
    );

    const status = Number(res[0]);
    if (status !== 200) {
      return { status, code: String(res[1]) };
    }
    return { status: 200, nextHint: `tb=${res[1]};n=${res[2]}` };
  }

  async resync({ sessionId, newTb, newCounter, proofHex }) {
    const stateKey = `ufq:{${sessionId}}:state`;
    const state = await this.redis.hgetall(stateKey);
    if (!state || !state.seed_hex) {
      return { status: 401, code: 'UNKNOWN_SESSION' };
    }
    const expectedProof = deriveResyncProof(Buffer.from(state.seed_hex, 'hex'), newTb, newCounter);
    if (expectedProof !== proofHex) {
      return { status: 401, code: 'INVALID_RESYNC_PROOF' };
    }
    const res = await this.#evalLua(
      'resync_cas',
      RESYNC_CAS_LUA,
      [stateKey],
      [state.seed_hex, String(newTb), String(newCounter - 1)]
    );
    const status = Number(res[0]);
    if (status !== 200) return { status, code: String(res[1]) };
    return { status: 200, nextHint: `tb=${res[1]};n=${res[2]}` };
  }
}

/**
 * In-Memory Single-Threaded Atomic CAS Store mirroring Redis Lua CAS semantics
 * for zero-dependency unit and race-condition tests.
 */
export class InMemoryAtomicCasStore {
  constructor({ maxCounterDrift = 64 } = {}) {
    this.maxCounterDrift = maxCounterDrift;
    this.claims = new Map();
    this.states = new Map();
    this.consumed = new Map();
  }

  async claimTofu({ kInitHex, sessionId, rootSeedHex, initialTb }) {
    const key = hashKey(kInitHex);
    if (this.claims.has(key)) {
      return { status: 409, code: 'ALREADY_CLAIMED' };
    }
    this.claims.set(key, sessionId);
    this.states.set(sessionId, { seed_hex: rootSeedHex, counter: -1, last_tb: initialTb });
    this.consumed.set(sessionId, new Set());
    return { status: 200, sessionId, nextHint: `tb=${initialTb};n=0` };
  }

  async verifyAndAdvance({ sessionId, candidateId, serverTb }) {
    const state = this.states.get(sessionId);
    if (!state) return { status: 401, code: 'UNKNOWN_SESSION' };

    const consumedSet = this.consumed.get(sessionId);
    if (consumedSet.has(candidateId)) {
      return { status: 401, code: 'REPLAY_DETECTED' };
    }

    const snapshotSeedHex = state.seed_hex;
    const curSeed = Buffer.from(snapshotSeedHex, 'hex');
    const lastCounter = state.counter;
    const startCtr = lastCounter + 1;
    const endCtr = lastCounter + this.maxCounterDrift;

    let matched = null;
    for (const tb of [serverTb, serverTb - 1, serverTb + 1]) {
      for (let ctr = startCtr; ctr <= endCtr; ctr++) {
        const step = deriveStep(curSeed, tb, ctr);
        if (step.id === candidateId) {
          matched = { tb, ctr, nextSeedHex: Buffer.from(step.nextSeed).toString('hex') };
          break;
        }
      }
      if (matched) break;
    }

    if (!matched) {
      for (const offset of [-5, -4, -3, -2, 2, 3, 4, 5]) {
        const tb = serverTb + offset;
        for (let ctr = startCtr; ctr <= startCtr + 4; ctr++) {
          if (deriveStep(curSeed, tb, ctr).id === candidateId) {
            return { status: 422, code: 'TIME_BUCKET_OUT_OF_WINDOW' };
          }
        }
      }
      return { status: 401, code: 'REPLAY_OR_INVALID_ID' };
    }

    // Atomic CAS check
    if (state.seed_hex !== snapshotSeedHex || consumedSet.has(candidateId)) {
      return { status: 401, code: 'CAS_CONFLICT_OR_STALE_SEED' };
    }

    state.seed_hex = matched.nextSeedHex;
    state.counter = matched.ctr;
    state.last_tb = matched.tb;
    consumedSet.add(candidateId);

    return { status: 200, nextHint: `tb=${matched.tb};n=${matched.ctr + 1}` };
  }

  async resync({ sessionId, newTb, newCounter, proofHex }) {
    const state = this.states.get(sessionId);
    if (!state) return { status: 401, code: 'UNKNOWN_SESSION' };

    const expectedProof = deriveResyncProof(Buffer.from(state.seed_hex, 'hex'), newTb, newCounter);
    if (expectedProof !== proofHex) {
      return { status: 401, code: 'INVALID_RESYNC_PROOF' };
    }
    state.last_tb = newTb;
    state.counter = newCounter - 1;
    return { status: 200, nextHint: `tb=${newTb};n=${newCounter}` };
  }
}
