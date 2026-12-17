import crypto from 'node:crypto';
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
  return Buffer.from(blake3(Buffer.from(String(raw)), { dkLen: 16 })).toString('hex');
}

function timingSafeHexEqual(aHex, bHex) {
  if (typeof aHex !== 'string' || typeof bHex !== 'string') return false;
  const a = Buffer.from(aHex, 'utf8');
  const b = Buffer.from(bHex, 'utf8');
  if (a.length === 0 || a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

/**
 * Shared sliding-window search + drift classifier.
 * - Returns `{ matched }` if candidateId is within `T_b ± 1` and `[startCtr .. startCtr + maxCounterDrift - 1]`
 * - Returns `{ drift: 'TIME_BUCKET_OUT_OF_WINDOW' }` if found within `T_b ± 5`
 * - Returns `{ drift: 'COUNTER_DRIFT_OUT_OF_WINDOW' }` if found ahead of `maxCounterDrift` inside `T_b ± 1`
 */
function findCandidateInWindow({ curSeed, lastCounter, candidateId, serverTb, maxCounterDrift }) {
  const startCtr = lastCounter + 1;
  const endCtr = lastCounter + maxCounterDrift;

  for (const tb of [serverTb, serverTb - 1, serverTb + 1]) {
    for (let ctr = startCtr; ctr <= endCtr; ctr++) {
      const step = deriveStep(curSeed, tb, ctr);
      if (step.id === candidateId) {
        return { matched: { tb, ctr, nextSeedHex: Buffer.from(step.nextSeed).toString('hex') } };
      }
    }
  }

  // Probe counter drift inside T_b ± 1 (distinguish 422 from 401)
  const driftProbeEnd = endCtr + 32;
  for (const tb of [serverTb, serverTb - 1, serverTb + 1]) {
    for (let ctr = endCtr + 1; ctr <= driftProbeEnd; ctr++) {
      if (deriveStep(curSeed, tb, ctr).id === candidateId) {
        return { drift: 'COUNTER_DRIFT_OUT_OF_WINDOW' };
      }
    }
  }

  // Probe time-bucket drift (±5 buckets)
  for (const offset of [-5, -4, -3, -2, 2, 3, 4, 5]) {
    const tb = serverTb + offset;
    for (let ctr = startCtr; ctr <= Math.min(startCtr + 4, endCtr); ctr++) {
      if (deriveStep(curSeed, tb, ctr).id === candidateId) {
        return { drift: 'TIME_BUCKET_OUT_OF_WINDOW' };
      }
    }
  }

  return {};
}

/**
 * Real Redis Cluster Lua CAS Store using EVALSHA (with automatic SCRIPT LOAD / NOSCRIPT fallback).
 * Every session key uses `{session_id}` hashtag for single-slot Cluster routing.
 */
export class RedisLuaCasStore {
  constructor(
    redisClient,
    {
      maxCounterDrift = 64,
      consumedTtlSec = 600,
      claimTtlSec = 86400,
      maxResyncTbSkew = 10,
      usedResyncTtlSec = 600,
      waitReplicas = 0,
      waitTimeoutMs = 500,
    } = {}
  ) {
    this.redis = redisClient;
    this.maxCounterDrift = maxCounterDrift;
    this.consumedTtlSec = consumedTtlSec;
    this.claimTtlSec = claimTtlSec;
    this.maxResyncTbSkew = maxResyncTbSkew;
    this.usedResyncTtlSec = usedResyncTtlSec;
    this.waitReplicas = waitReplicas;
    this.waitTimeoutMs = waitTimeoutMs;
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

  async #maybeWaitReplicas() {
    if (this.waitReplicas > 0 && typeof this.redis.wait === 'function') {
      await this.redis.wait(this.waitReplicas, this.waitTimeoutMs);
    }
  }

  async claimTofu({ kInitHex, sessionId, rootSeedHex, initialTb }) {
    const claimKey = `ufq:{${hashKey(kInitHex)}}:claim`;
    const [ok, reason] = await this.#evalLua('claim', CLAIM_LUA, [claimKey], [sessionId, String(this.claimTtlSec)]);
    if (Number(ok) !== 1) {
      return { status: 409, code: reason };
    }
    const stateKey = `ufq:{${sessionId}}:state`;
    try {
      await this.redis.hset(stateKey, {
        seed_hex: rootSeedHex,
        counter: '-1',
        last_tb: String(initialTb),
        status: 'active',
      });
      await this.#maybeWaitReplicas();
    } catch (err) {
      // Best-effort rollback so k_init is not permanently orphaned on partial failure
      if (typeof this.redis.del === 'function') {
        await this.redis.del(claimKey).catch(() => {});
      }
      throw err;
    }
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
    let search;
    try {
      search = findCandidateInWindow({
        curSeed,
        lastCounter,
        candidateId,
        serverTb,
        maxCounterDrift: this.maxCounterDrift,
      });
    } finally {
      curSeed.fill(0);
    }

    if (!search.matched) {
      const isConsumed = await this.redis.sismember(consumedKey, candidateId);
      if (isConsumed) return { status: 401, code: 'REPLAY_DETECTED' };
      if (search.drift) return { status: 422, code: search.drift };
      return { status: 401, code: 'REPLAY_OR_INVALID_ID' };
    }

    const { matched } = search;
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
    await this.#maybeWaitReplicas();
    return { status: 200, nextHint: `tb=${res[1]};n=${res[2]}` };
  }

  async resync({ sessionId, newTb, newCounter, proofHex, serverTb = newTb }) {
    const stateKey = `ufq:{${sessionId}}:state`;
    const usedResyncKey = `ufq:{${sessionId}}:used_resync`;
    const state = await this.redis.hgetall(stateKey);
    if (!state || !state.seed_hex) {
      return { status: 401, code: 'UNKNOWN_SESSION' };
    }

    const curSeed = Buffer.from(state.seed_hex, 'hex');
    let expectedProof;
    try {
      expectedProof = deriveResyncProof(curSeed, newTb, newCounter);
    } finally {
      curSeed.fill(0);
    }

    if (!timingSafeHexEqual(expectedProof, proofHex)) {
      return { status: 401, code: 'INVALID_RESYNC_PROOF' };
    }

    const proofHash = hashKey(`${newTb}:${newCounter}:${proofHex}`);
    const res = await this.#evalLua(
      'resync_cas',
      RESYNC_CAS_LUA,
      [stateKey, usedResyncKey],
      [
        state.seed_hex,
        String(newTb),
        String(newCounter),
        proofHash,
        String(serverTb),
        String(this.maxResyncTbSkew),
        String(this.usedResyncTtlSec),
      ]
    );
    const status = Number(res[0]);
    if (status !== 200) return { status, code: String(res[1]) };
    await this.#maybeWaitReplicas();
    return { status: 200, nextHint: `tb=${res[1]};n=${res[2]}` };
  }
}

/**
 * In-Memory Single-Threaded Atomic CAS Store mirroring Redis Lua CAS semantics
 * for zero-dependency unit and race-condition tests.
 */
export class InMemoryAtomicCasStore {
  constructor({ maxCounterDrift = 64, maxResyncTbSkew = 10 } = {}) {
    this.maxCounterDrift = maxCounterDrift;
    this.maxResyncTbSkew = maxResyncTbSkew;
    this.claims = new Map();
    this.states = new Map();
    this.consumed = new Map();
    this.usedResync = new Map();
  }

  async claimTofu({ kInitHex, sessionId, rootSeedHex, initialTb }) {
    const key = hashKey(kInitHex);
    if (this.claims.has(key)) {
      return { status: 409, code: 'ALREADY_CLAIMED' };
    }
    this.claims.set(key, sessionId);
    this.states.set(sessionId, { seed_hex: rootSeedHex, counter: -1, last_tb: initialTb });
    this.consumed.set(sessionId, new Set());
    this.usedResync.set(sessionId, new Set());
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
    let search;
    try {
      search = findCandidateInWindow({
        curSeed,
        lastCounter,
        candidateId,
        serverTb,
        maxCounterDrift: this.maxCounterDrift,
      });
    } finally {
      curSeed.fill(0);
    }

    if (!search.matched) {
      if (search.drift) return { status: 422, code: search.drift };
      return { status: 401, code: 'REPLAY_OR_INVALID_ID' };
    }

    const { matched } = search;
    if (state.seed_hex !== snapshotSeedHex || consumedSet.has(candidateId)) {
      return { status: 401, code: 'CAS_CONFLICT_OR_STALE_SEED' };
    }

    state.seed_hex = matched.nextSeedHex;
    state.counter = matched.ctr;
    state.last_tb = matched.tb;
    consumedSet.add(candidateId);

    return { status: 200, nextHint: `tb=${matched.tb};n=${matched.ctr + 1}` };
  }

  async resync({ sessionId, newTb, newCounter, proofHex, serverTb = newTb }) {
    const state = this.states.get(sessionId);
    if (!state) return { status: 401, code: 'UNKNOWN_SESSION' };

    const curSeed = Buffer.from(state.seed_hex, 'hex');
    let expectedProof;
    try {
      expectedProof = deriveResyncProof(curSeed, newTb, newCounter);
    } finally {
      curSeed.fill(0);
    }

    if (!timingSafeHexEqual(expectedProof, proofHex)) {
      return { status: 401, code: 'INVALID_RESYNC_PROOF' };
    }

    const proofHash = hashKey(`${newTb}:${newCounter}:${proofHex}`);
    const usedSet = this.usedResync.get(sessionId);
    if (usedSet.has(proofHash)) {
      return { status: 401, code: 'RESYNC_PROOF_REPLAYED' };
    }

    if (Math.abs(newTb - serverTb) > this.maxResyncTbSkew) {
      return { status: 422, code: 'RESYNC_TB_OUT_OF_RANGE' };
    }

    if (newCounter <= state.counter) {
      return { status: 401, code: 'NON_MONOTONIC_RESYNC_COUNTER' };
    }

    state.last_tb = newTb;
    state.counter = newCounter - 1;
    usedSet.add(proofHash);
    return { status: 200, nextHint: `tb=${newTb};n=${newCounter}` };
  }
}
