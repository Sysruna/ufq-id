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
 * Detects whether candidateId was derived from the immediately preceding seed (1-step grace),
 * signaling `pending_resync_required` instead of opaque `invalid_signature`.
 */
function matchesPrevSeedStep({ prevSeedHex, lastCounter, candidateId, serverTb }) {
  if (!prevSeedHex) return false;
  const prevSeed = Buffer.from(prevSeedHex, 'hex');
  try {
    const start = Math.max(0, lastCounter);
    for (const tb of [serverTb, serverTb - 1, serverTb + 1]) {
      for (let ctr = start; ctr <= start + 4; ctr++) {
        if (deriveStep(prevSeed, tb, ctr).id === candidateId) {
          return true;
        }
      }
    }
    return false;
  } finally {
    prevSeed.fill(0);
  }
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
        prev_seed_hex: '',
        counter: '-1',
        last_tb: String(initialTb),
        last_idem_key: '',
        last_candidate_id: '',
        status: 'active',
      });
      await this.#maybeWaitReplicas();
    } catch (err) {
      if (typeof this.redis.del === 'function') {
        await this.redis.del(claimKey).catch(() => {});
      }
      throw err;
    }
    return { status: 200, sessionId, nextHint: `tb=${initialTb};n=0` };
  }

  async verifyAndAdvance({ sessionId, candidateId, serverTb, idempotencyKey = '' }) {
    const stateKey = `ufq:{${sessionId}}:state`;
    const consumedKey = `ufq:{${sessionId}}:consumed`;

    const state = await this.redis.hgetall(stateKey);
    if (!state || !state.seed_hex) {
      return { status: 401, code: 'invalid_signature' };
    }

    // Fast path: idempotent retry after mid-body response loss (e.g. IncompleteRead)
    if (idempotencyKey && state.last_idem_key === idempotencyKey && state.last_candidate_id === candidateId) {
      const lastCtr = Number(state.counter ?? 0);
      return {
        status: 200,
        consumedCounter: lastCtr,
        nextHint: `tb=${state.last_tb};n=${lastCtr + 1}`,
        idempotentReplay: true,
      };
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
      if (isConsumed) return { status: 401, code: 'replayed' };
      if (search.drift) return { status: 422, code: search.drift };
      if (matchesPrevSeedStep({ prevSeedHex: state.prev_seed_hex, lastCounter, candidateId, serverTb })) {
        return { status: 401, code: 'pending_resync_required' };
      }
      return { status: 401, code: 'invalid_signature' };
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
        String(idempotencyKey || ''),
      ]
    );

    const status = Number(res[0]);
    if (status !== 200) {
      return { status, code: String(res[1]) };
    }
    await this.#maybeWaitReplicas();
    return {
      status: 200,
      consumedCounter: Number(res[3] ?? matched.ctr),
      nextHint: `tb=${res[1]};n=${res[2]}`,
      idempotentReplay: String(res[4] || '0') === '1',
    };
  }

  async resync({ sessionId, newTb, newCounter, proofHex, serverTb = newTb }) {
    const stateKey = `ufq:{${sessionId}}:state`;
    const usedResyncKey = `ufq:{${sessionId}}:used_resync`;
    const state = await this.redis.hgetall(stateKey);
    if (!state || !state.seed_hex) {
      return { status: 401, code: 'invalid_signature' };
    }

    let proofOk = false;
    const curSeed = Buffer.from(state.seed_hex, 'hex');
    try {
      proofOk = timingSafeHexEqual(deriveResyncProof(curSeed, newTb, newCounter), proofHex);
    } finally {
      curSeed.fill(0);
    }

    // 1-step prev_seed_hex grace for response-loss recovery without re-issuing k_init
    if (!proofOk && state.prev_seed_hex) {
      const prevSeed = Buffer.from(state.prev_seed_hex, 'hex');
      try {
        proofOk = timingSafeHexEqual(deriveResyncProof(prevSeed, newTb, newCounter), proofHex);
      } finally {
        prevSeed.fill(0);
      }
    }

    if (!proofOk) {
      return { status: 401, code: 'invalid_signature' };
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
 * In-Memory Single-Threaded Atomic CAS Store mirroring Redis Lua CAS semantics.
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
    this.states.set(sessionId, {
      seed_hex: rootSeedHex,
      prev_seed_hex: '',
      counter: -1,
      last_tb: initialTb,
      last_idem_key: '',
      last_candidate_id: '',
    });
    this.consumed.set(sessionId, new Set());
    this.usedResync.set(sessionId, new Set());
    return { status: 200, sessionId, nextHint: `tb=${initialTb};n=0` };
  }

  async verifyAndAdvance({ sessionId, candidateId, serverTb, idempotencyKey = '' }) {
    const state = this.states.get(sessionId);
    if (!state) return { status: 401, code: 'invalid_signature' };

    // Fast path: idempotent retry after mid-body response loss
    if (idempotencyKey && state.last_idem_key === idempotencyKey && state.last_candidate_id === candidateId) {
      return {
        status: 200,
        consumedCounter: state.counter,
        nextHint: `tb=${state.last_tb};n=${state.counter + 1}`,
        idempotentReplay: true,
      };
    }

    const consumedSet = this.consumed.get(sessionId);
    if (consumedSet.has(candidateId)) {
      return { status: 401, code: 'replayed' };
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
      if (matchesPrevSeedStep({ prevSeedHex: state.prev_seed_hex, lastCounter, candidateId, serverTb })) {
        return { status: 401, code: 'pending_resync_required' };
      }
      return { status: 401, code: 'invalid_signature' };
    }

    const { matched } = search;
    if (state.seed_hex !== snapshotSeedHex || consumedSet.has(candidateId)) {
      return { status: 401, code: 'pending_resync_required' };
    }

    state.prev_seed_hex = state.seed_hex;
    state.seed_hex = matched.nextSeedHex;
    state.counter = matched.ctr;
    state.last_tb = matched.tb;
    state.last_idem_key = String(idempotencyKey || '');
    state.last_candidate_id = candidateId;
    consumedSet.add(candidateId);

    return {
      status: 200,
      consumedCounter: matched.ctr,
      nextHint: `tb=${matched.tb};n=${matched.ctr + 1}`,
      idempotentReplay: false,
    };
  }

  async resync({ sessionId, newTb, newCounter, proofHex, serverTb = newTb }) {
    const state = this.states.get(sessionId);
    if (!state) return { status: 401, code: 'invalid_signature' };

    let proofOk = false;
    const curSeed = Buffer.from(state.seed_hex, 'hex');
    try {
      proofOk = timingSafeHexEqual(deriveResyncProof(curSeed, newTb, newCounter), proofHex);
    } finally {
      curSeed.fill(0);
    }

    if (!proofOk && state.prev_seed_hex) {
      const prevSeed = Buffer.from(state.prev_seed_hex, 'hex');
      try {
        proofOk = timingSafeHexEqual(deriveResyncProof(prevSeed, newTb, newCounter), proofHex);
      } finally {
        prevSeed.fill(0);
      }
    }

    if (!proofOk) {
      return { status: 401, code: 'invalid_signature' };
    }

    const proofHash = hashKey(`${newTb}:${newCounter}:${proofHex}`);
    const usedSet = this.usedResync.get(sessionId);
    if (usedSet.has(proofHash)) {
      return { status: 401, code: 'replayed' };
    }

    if (Math.abs(newTb - serverTb) > this.maxResyncTbSkew) {
      return { status: 422, code: 'RESYNC_TB_OUT_OF_RANGE' };
    }

    if (newCounter <= state.counter) {
      return { status: 401, code: 'replayed' };
    }

    state.last_tb = newTb;
    state.counter = newCounter - 1;
    usedSet.add(proofHash);
    return { status: 200, nextHint: `tb=${newTb};n=${newCounter}` };
  }
}
