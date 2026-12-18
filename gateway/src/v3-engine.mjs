import crypto from 'node:crypto';
import { blake3 } from '@noble/hashes/blake3';

export const TIERS = Object.freeze({
  TIER_1: 'TIER_1',
  TIER_2: 'TIER_2',
  TIER_3: 'TIER_3',
});

export const ENGINES = Object.freeze({
  ASYM_POP_V3: 'ASYM_POP_V3',
  SYM_RATCHET_V3: 'SYM_RATCHET_V3',
});

export const SUPPORTED_ASYM_ALGS = Object.freeze(['Ed25519', 'ES256']);

const TIER_RANK = { TIER_1: 1, TIER_2: 2, TIER_3: 3 };
const DEFAULT_TIME_WINDOW_SEC = 30;
const JTI_TTL_MS = 65_000;
const RECENT_TTL_MS = 65_000;
const IDEM_TTL_MS = 24 * 60 * 60 * 1000;
const TIER1_RATE_LIMIT_PER_MIN = 12;

function toHex(u8) {
  return Buffer.from(u8).toString('hex');
}

function uint64Be(n) {
  const b = Buffer.alloc(8);
  b.writeBigUInt64BE(BigInt(n), 0);
  return b;
}

export function constantTimeEqualHex(aHex, bHex) {
  if (typeof aHex !== 'string' || typeof bHex !== 'string') return false;
  const a = Buffer.from(aHex, 'utf8');
  const b = Buffer.from(bHex, 'utf8');
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

/**
 * Canonical request fingerprint:
 * req_fp = BLAKE3(METHOD || "\0" || canonical_path_query || "\0" || BLAKE3(raw_body))
 */
export function computeRequestFingerprint(method, pathQuery, rawBody = '') {
  const m = String(method || 'GET').toUpperCase();
  const pq = String(pathQuery || '/');
  const bodyBuf = Buffer.isBuffer(rawBody) ? rawBody : Buffer.from(String(rawBody || ''), 'utf8');
  const bodyHashHex = toHex(blake3(bodyBuf));
  const material = Buffer.from(`${m}\0${pq}\0${bodyHashHex}`, 'utf8');
  return toHex(blake3(material));
}

export function buildPopTranscript({ agentId, tier, ts, jti, idemKey, reqFp }) {
  return Buffer.from(
    `ufq-id:v3:pop\0${agentId}\0${tier}\0${ts}\0${jti}\0${idemKey}\0${reqFp}`,
    'utf8'
  );
}

export function buildRatchetTranscript({ agentId, n, tsBucket, idemKey, reqFp }) {
  return Buffer.from(
    `ufq-id:v3:ratchet\0${agentId}\0${n}\0${tsBucket}\0${idemKey}\0${reqFp}`,
    'utf8'
  );
}

export function buildRenewTranscript({ agentId, counter, nonce }) {
  return Buffer.concat([
    Buffer.from(`ufq-id:v3:renew\0${agentId}\0`, 'utf8'),
    uint64Be(counter),
    Buffer.from(`\0${nonce}`, 'utf8'),
  ]);
}

export function deriveV3StepSeed(seedBytes, nextCounter) {
  const material = Buffer.concat([Buffer.from(seedBytes), uint64Be(nextCounter)]);
  return Buffer.from(blake3(material, { context: 'ufq-id:v3:step' }));
}

export function deriveV3TrapKey(epochKeyBytes) {
  return Buffer.from(blake3(Buffer.from(epochKeyBytes), { context: 'ufq-id:v3:trap' }));
}

export function computeV3RatchetMac(seedBytes, transcriptBuf) {
  const key = Buffer.from(seedBytes).subarray(0, 32);
  return toHex(blake3(transcriptBuf, { key }));
}

export function computeV3TrapTag(trapKeyBytes, transcriptBuf) {
  const key = Buffer.from(trapKeyBytes).subarray(0, 32);
  const input = Buffer.concat([Buffer.from('ufq-id:v3:trap', 'utf8'), transcriptBuf]);
  return toHex(blake3(input, { key }));
}

export function signAsymmetric(privateKey, alg, transcriptBuf) {
  if (alg === 'Ed25519') {
    return crypto.sign(null, transcriptBuf, privateKey).toString('base64url');
  }
  if (alg === 'ES256') {
    return crypto.sign('sha256', transcriptBuf, privateKey).toString('base64url');
  }
  throw new Error(`Unsupported alg: ${alg}`);
}

export function verifyAsymmetric(publicKey, alg, transcriptBuf, signatureB64Url) {
  if (!publicKey || !signatureB64Url || typeof signatureB64Url !== 'string') return false;
  try {
    const sig = Buffer.from(signatureB64Url, 'base64url');
    if (alg === 'Ed25519') {
      return crypto.verify(null, transcriptBuf, publicKey, sig);
    }
    if (alg === 'ES256') {
      return crypto.verify('sha256', transcriptBuf, publicKey, sig);
    }
    return false;
  } catch {
    return false;
  }
}

export function isEngineAllowedForPinnedTier(engine, pinnedTier) {
  if (pinnedTier === TIERS.TIER_3 || pinnedTier === TIERS.TIER_2) {
    return engine === ENGINES.ASYM_POP_V3;
  }
  if (pinnedTier === TIERS.TIER_1) {
    return engine === ENGINES.SYM_RATCHET_V3 || engine === ENGINES.ASYM_POP_V3;
  }
  return false;
}

/**
 * In-memory normative reference store for UFQ-ID v0.3 Profile-Pinned Dual-Engine.
 * Implements:
 * - Phase 0 hardening: Verify-before-rotate, MAX_FORWARD_SKIP=0, req_fp-bound idempotency (422), external 401 normalization
 * - Engine 1: Stateless Ed25519 / ES256 PoP + 65s volatile jti SETNX + pinned_alg + pinned_tier
 * - Engine 2: Hardened BLAKE3 ratchet + epoch k_trap + 65s Wire Replay DoS immunity + autonomous FROZEN commit
 * - Silent Key Enrollment (POST /v3/enroll-key) & Tier 2 Control-Plane Renewal (POST /v3/renew)
 */
export class V3DualEngineStore {
  constructor({ nowMs = () => Date.now() } = {}) {
    this.nowMs = nowMs;
    this.agents = new Map();
    this.jtiCache = new Map();       // jti_hash -> expiresAtMs
    this.recentAccepted = new Map(); // rcnt_hash -> expiresAtMs
    this.idemCache = new Map();      // `${agentId}:${idemKey}` -> { reqFp, response, expiresAtMs }
    this.tier1RateBuckets = new Map(); // agentId -> number[] timestamps
    this.auditLogs = [];
  }

  _audit(event, details = {}) {
    this.auditLogs.push({
      ts: this.nowMs(),
      event,
      ...details,
    });
  }

  _pruneExpired(map) {
    const now = this.nowMs();
    for (const [k, v] of map.entries()) {
      const exp = typeof v === 'number' ? v : v.expiresAtMs;
      if (exp <= now) map.delete(k);
    }
  }

  _normalized401(internalReason, details = {}) {
    this._audit('AUTH_REJECTED', { reason: internalReason, ...details });
    return {
      status: 401,
      code: 'AUTH_FAILED',
      detail: 'Authentication failed.',
    };
  }

  registerAgent({
    agentId,
    pinnedTier = TIERS.TIER_1,
    pinnedAlg = null,
    publicKeyPem = null,
    seedHex = null,
    epochKeyHex = null,
    initialCounter = 0,
    scope = 'read',
  }) {
    if (!agentId || !TIER_RANK[pinnedTier]) {
      throw new Error('Invalid agentId or pinnedTier');
    }
    if (pinnedTier !== TIERS.TIER_1) {
      if (!SUPPORTED_ASYM_ALGS.includes(pinnedAlg) || !publicKeyPem) {
        throw new Error('Tier 2/3 agents require pinnedAlg (Ed25519|ES256) and publicKeyPem');
      }
    }
    const agent = {
      agentId,
      pinnedTier,
      pinnedAlg: pinnedTier === TIERS.TIER_1 ? null : pinnedAlg,
      publicKeyPem: pinnedTier === TIERS.TIER_1 ? null : publicKeyPem,
      status: 'ACTIVE',
      scope,
      // Engine 2 state (only present for TIER_1)
      currentSeedHex: pinnedTier === TIERS.TIER_1 ? seedHex : null,
      prevSeedHex: null,
      currentN: initialCounter,
      prevN: null,
      prevIdemKey: null,
      prevReqFp: null,
      kTrapHex:
        pinnedTier === TIERS.TIER_1 && epochKeyHex
          ? toHex(deriveV3TrapKey(Buffer.from(epochKeyHex, 'hex')))
          : null,
      // Tier 2 control-plane renewal state
      renewLastCounter: 0,
      renewRecentProofs: new Map(), // `${counter}:${nonce}` -> expiresAtMs
    };
    this.agents.set(agentId, agent);
    return agent;
  }

  getAgent(agentId) {
    return this.agents.get(agentId) || null;
  }

  _freezeAutonomous(agent, reason, meta = {}) {
    agent.status = 'FROZEN';
    this._audit('AUTONOMOUS_FREEZE', {
      agentId: agent.agentId,
      reason,
      ...meta,
    });
  }

  _checkIdempotencyReplay(agentId, idemKey, reqFp) {
    this._pruneExpired(this.idemCache);
    const cacheKey = `${agentId}:${idemKey}`;
    const entry = this.idemCache.get(cacheKey);
    if (!entry) return null;
    if (entry.reqFp !== reqFp) {
      this._audit('IDEMPOTENCY_FINGERPRINT_MISMATCH', { agentId, idemKey });
      return {
        status: 422,
        code: 'IDEMPOTENCY_FINGERPRINT_MISMATCH',
        detail: 'Idempotency key reused with a different request fingerprint.',
      };
    }
    return {
      ...entry.response,
      idempotentReplay: true,
    };
  }

  _storeIdempotencyResponse(agentId, idemKey, reqFp, response) {
    if (!idemKey) return;
    const cacheKey = `${agentId}:${idemKey}`;
    this.idemCache.set(cacheKey, {
      reqFp,
      response,
      expiresAtMs: this.nowMs() + IDEM_TTL_MS,
    });
  }

  _checkTier1RateLimit(agentId) {
    const now = this.nowMs();
    const cutoff = now - 60_000;
    const hits = (this.tier1RateBuckets.get(agentId) || []).filter((t) => t > cutoff);
    if (hits.length >= TIER1_RATE_LIMIT_PER_MIN) {
      this.tier1RateBuckets.set(agentId, hits);
      return false;
    }
    hits.push(now);
    this.tier1RateBuckets.set(agentId, hits);
    return true;
  }

  /**
   * Normative UFQ-ID v0.3 Anti-DoS Verification Pipeline
   */
  verifyRequest({
    engine,
    alg = null,
    agentId,
    ts,
    jti = null,
    n = null,
    idemKey = '',
    proof,
    trapTag = null,
    method = 'GET',
    pathQuery = '/v3/verify',
    rawBody = '',
    action = 'read:default',
  }) {
    // [STEP 1] Header syntax check
    if (!engine || !agentId || !proof || typeof ts !== 'number' || !Number.isFinite(ts)) {
      return this._normalized401('MALFORMED_HEADER', { agentId });
    }
    if (jti && String(jti).length > 64) {
      return this._normalized401('MALFORMED_JTI', { agentId });
    }

    // [STEP 2] Time window check (±30s)
    const nowSec = Math.floor(this.nowMs() / 1000);
    if (Math.abs(nowSec - ts) > DEFAULT_TIME_WINDOW_SEC) {
      return this._normalized401('TIMESTAMP_OUT_OF_WINDOW', { agentId, ts, nowSec });
    }

    // [STEP 3] Agent lookup + Profile Pinning
    const agent = this.agents.get(agentId);
    if (!agent || agent.status !== 'ACTIVE') {
      return this._normalized401('AGENT_INACTIVE_OR_UNKNOWN', {
        agentId,
        status: agent ? agent.status : 'NOT_FOUND',
      });
    }

    if (agent.pinnedTier === TIERS.TIER_1 && !this._checkTier1RateLimit(agentId)) {
      return {
        status: 429,
        code: 'TIER1_RATE_LIMITED',
        detail: 'Tier 1 rate limit exceeded (max 12 req/min).',
      };
    }

    if (!isEngineAllowedForPinnedTier(engine, agent.pinnedTier)) {
      return this._normalized401('PROFILE_DOWNGRADE_BLOCKED', {
        agentId,
        engine,
        pinnedTier: agent.pinnedTier,
      });
    }

    const reqFp = computeRequestFingerprint(method, pathQuery, rawBody);

    // [STEP 4A] Engine 1: Asymmetric PoP (Tier 3 / Tier 2)
    if (engine === ENGINES.ASYM_POP_V3) {
      if (!jti) return this._normalized401('MISSING_JTI', { agentId });
      if (alg !== agent.pinnedAlg) {
        return this._normalized401('ALG_MISMATCH', { agentId, alg, pinnedAlg: agent.pinnedAlg });
      }
      const transcript = buildPopTranscript({
        agentId: agent.agentId,
        tier: agent.pinnedTier,
        ts,
        jti,
        idemKey,
        reqFp,
      });
      // Verify-before-state-write!
      if (!verifyAsymmetric(agent.publicKeyPem, agent.pinnedAlg, transcript, proof)) {
        return this._normalized401('BAD_SIGNATURE', { agentId, alg });
      }

      // Check existing idempotency fingerprint mismatch first
      if (idemKey) {
        const existing = this._checkIdempotencyReplay(agentId, idemKey, reqFp);
        if (existing) {
          if (existing.status === 422) return existing;
          // Same (idem_key, req_fp) replay -> return cached response without freezing
          return existing;
        }
      }

      // 65s volatile jti SETNX
      this._pruneExpired(this.jtiCache);
      const jtiHash = toHex(blake3(Buffer.from(`${agentId}:${jti}`, 'utf8')));
      if (this.jtiCache.has(jtiHash)) {
        // Wire replay without idempotency cache hit -> reject cleanly without freezing
        return this._normalized401('JTI_REPLAYED', { agentId });
      }
      this.jtiCache.set(jtiHash, this.nowMs() + JTI_TTL_MS);

      const okRes = {
        status: 200,
        ok: true,
        engine: ENGINES.ASYM_POP_V3,
        tier: agent.pinnedTier,
        alg: agent.pinnedAlg,
        agentId: agent.agentId,
        reqFp,
        persistentWrites: 0,
      };
      this._storeIdempotencyResponse(agentId, idemKey, reqFp, okRes);
      return okRes;
    }

    // [STEP 4B] Engine 2: Hardened Symmetric Ratchet (Tier 1)
    if (engine === ENGINES.SYM_RATCHET_V3) {
      if (typeof n !== 'number' || !Number.isInteger(n) || n < 0) {
        return this._normalized401('MALFORMED_COUNTER', { agentId });
      }
      const tsBucket = Math.floor(ts / 30);
      const transcript = buildRatchetTranscript({
        agentId: agent.agentId,
        n,
        tsBucket,
        idemKey,
        reqFp,
      });

      // 4B-1. MAX_FORWARD_SKIP = 0 (CVE-2026-59644 defense)
      if (n > agent.currentN) {
        return this._normalized401('COUNTER_AHEAD_OF_SERVER', {
          agentId,
          presentedN: n,
          currentN: agent.currentN,
        });
      }

      // 4B-2. Multi-step behind counter (n < currentN - 1)
      if (n < agent.currentN - 1) {
        if (!agent.kTrapHex || !trapTag) {
          return this._normalized401('BAD_TRAP_TAG', { agentId });
        }
        const expectedTrap = computeV3TrapTag(Buffer.from(agent.kTrapHex, 'hex'), transcript);
        if (!constantTimeEqualHex(expectedTrap, trapTag)) {
          return this._normalized401('BAD_TRAP_TAG', { agentId });
        }
        // Check 65s recent accepted wire-replay cache
        this._pruneExpired(this.recentAccepted);
        const recentKey = toHex(blake3(Buffer.from(`${agentId}:${n}:${idemKey}:${reqFp}`, 'utf8')));
        if (this.recentAccepted.has(recentKey)) {
          const replay = idemKey ? this._checkIdempotencyReplay(agentId, idemKey, reqFp) : null;
          if (replay) return replay;
          return this._normalized401('WIRE_REPLAY_IGNORED', { agentId, n });
        }
        // Valid k_trap + fresh ts + uncached (n, idem_key, req_fp) -> Multi-step clone confirmed!
        this._freezeAutonomous(agent, 'MULTI_STEP_CLONE', { presentedN: n, currentN: agent.currentN });
        return this._normalized401('MULTI_STEP_CLONE', { agentId });
      }

      // 4B-3. Normal window (currentN or currentN - 1): Verify MAC BEFORE state mutation!
      const isCurrent = n === agent.currentN;
      const candidateSeedHex = isCurrent ? agent.currentSeedHex : agent.prevSeedHex;
      if (!candidateSeedHex) {
        return this._normalized401('NO_PREV_SEED', { agentId });
      }
      const expectedMac = computeV3RatchetMac(Buffer.from(candidateSeedHex, 'hex'), transcript);
      if (!constantTimeEqualHex(expectedMac, proof)) {
        return this._normalized401('BAD_MAC', { agentId, presentedN: n });
      }

      // 4B-4. Atomic transition after MAC verification
      if (isCurrent) {
        // Check idempotency key mismatch before advancing
        if (idemKey) {
          const existing = this._checkIdempotencyReplay(agentId, idemKey, reqFp);
          if (existing && existing.status === 422) return existing;
        }
        const nextSeedBuf = deriveV3StepSeed(Buffer.from(agent.currentSeedHex, 'hex'), agent.currentN + 1);
        agent.prevSeedHex = agent.currentSeedHex;
        agent.prevN = agent.currentN;
        agent.prevIdemKey = idemKey;
        agent.prevReqFp = reqFp;
        agent.currentSeedHex = toHex(nextSeedBuf);
        agent.currentN = agent.currentN + 1;

        this._pruneExpired(this.recentAccepted);
        const recentKey = toHex(blake3(Buffer.from(`${agentId}:${n}:${idemKey}:${reqFp}`, 'utf8')));
        this.recentAccepted.set(recentKey, this.nowMs() + RECENT_TTL_MS);

        // Enforce Tier 1 strict read-only scope (still emits rotation headers!)
        const isWriteAction =
          String(method).toUpperCase() !== 'GET' &&
          String(method).toUpperCase() !== 'HEAD' &&
          !String(action).startsWith('read:');
        if (isWriteAction || String(action).startsWith('write:') || String(action).startsWith('admin:')) {
          const denied = {
            status: 403,
            code: 'TIER1_READ_ONLY_DENIED',
            detail: 'Tier 1 agents are restricted to read-only operations.',
            rotated: true,
            consumedCounter: n,
            nextHint: `tb=${tsBucket};n=${agent.currentN}`,
          };
          this._storeIdempotencyResponse(agentId, idemKey, reqFp, denied);
          return denied;
        }

        const okRes = {
          status: 200,
          ok: true,
          engine: ENGINES.SYM_RATCHET_V3,
          tier: TIERS.TIER_1,
          agentId: agent.agentId,
          rotated: true,
          consumedCounter: n,
          nextHint: `tb=${tsBucket};n=${agent.currentN}`,
          reqFp,
        };
        this._storeIdempotencyResponse(agentId, idemKey, reqFp, okRes);
        return okRes;
      }

      // Prev step (n === prevN)
      if (idemKey && idemKey === agent.prevIdemKey && reqFp === agent.prevReqFp) {
        // Identical (idem_key, req_fp) retry or Wire Replay -> NO FREEZE!
        const replay = this._checkIdempotencyReplay(agentId, idemKey, reqFp);
        if (replay) return replay;
        return {
          status: 200,
          ok: true,
          engine: ENGINES.SYM_RATCHET_V3,
          tier: TIERS.TIER_1,
          agentId: agent.agentId,
          rotated: true,
          consumedCounter: n,
          nextHint: `tb=${tsBucket};n=${agent.currentN}`,
          idempotentReplay: true,
        };
      }
      if (idemKey && idemKey === agent.prevIdemKey && reqFp !== agent.prevReqFp) {
        // Same idem_key with altered payload -> 422 mismatch
        return {
          status: 422,
          code: 'IDEMPOTENCY_FINGERPRINT_MISMATCH',
          detail: 'Idempotency key reused with a different request fingerprint.',
        };
      }

      // Valid prev_seed MAC + new idem_key or different payload -> TRUE CLONE CONFLICT!
      this._freezeAutonomous(agent, 'SYM_CLONE_CONFLICT', { presentedN: n, prevN: agent.prevN });
      return this._normalized401('SYM_CLONE_CONFLICT', { agentId });
    }

    return this._normalized401('UNSUPPORTED_ENGINE', { agentId, engine });
  }

  /**
   * Phase 2: Silent Key Enrollment (one-way promotion Tier 1 -> Tier 2/3, destroys symmetric seeds)
   */
  enrollKey({ agentId, newTier, pinnedAlg, publicKeyPem }) {
    const agent = this.agents.get(agentId);
    if (!agent || agent.status !== 'ACTIVE') {
      return this._normalized401('AGENT_INACTIVE_OR_UNKNOWN', { agentId });
    }
    if (!TIER_RANK[newTier] || TIER_RANK[newTier] <= TIER_RANK[agent.pinnedTier]) {
      return {
        status: 400,
        code: 'INVALID_TIER_PROMOTION',
        detail: 'Key enrollment must strictly promote assurance tier.',
      };
    }
    if (!SUPPORTED_ASYM_ALGS.includes(pinnedAlg) || !publicKeyPem) {
      return {
        status: 400,
        code: 'INVALID_KEY_PARAMETERS',
        detail: 'Supported algorithms are Ed25519 and ES256.',
      };
    }
    // One-way promotion + immediate destruction of legacy symmetric secrets
    agent.pinnedTier = newTier;
    agent.pinnedAlg = pinnedAlg;
    agent.publicKeyPem = publicKeyPem;
    agent.currentSeedHex = null;
    agent.prevSeedHex = null;
    agent.kTrapHex = null;
    this._audit('SILENT_KEY_ENROLLED', { agentId, newTier, pinnedAlg });
    return {
      status: 200,
      ok: true,
      agentId,
      pinned_tier: agent.pinnedTier,
      pinned_alg: agent.pinnedAlg,
      symmetric_seed_destroyed: true,
    };
  }

  /**
   * Phase 4: Tier 2 Control-Plane Session Renewal (draft-gerber one-time proof)
   */
  renewTier2Session({ agentId, counter, nonce, signature }) {
    const agent = this.agents.get(agentId);
    if (!agent || agent.status !== 'ACTIVE') {
      return this._normalized401('AGENT_INACTIVE_OR_UNKNOWN', { agentId });
    }
    if (agent.pinnedTier !== TIERS.TIER_2) {
      return this._normalized401('RENEW_NOT_APPLICABLE_FOR_TIER', {
        agentId,
        pinnedTier: agent.pinnedTier,
      });
    }
    if (typeof counter !== 'number' || !Number.isInteger(counter) || counter < 1 || !nonce) {
      return this._normalized401('MALFORMED_RENEW_PROOF', { agentId });
    }

    // 1) Asymmetric signature check FIRST (no freeze on invalid sig -> anti-DoS)
    const transcript = buildRenewTranscript({ agentId, counter, nonce });
    if (!verifyAsymmetric(agent.publicKeyPem, agent.pinnedAlg, transcript, signature)) {
      return this._normalized401('BAD_RENEW_SIG', { agentId });
    }

    // 2) Atomic (counter, nonce) evaluation
    this._pruneExpired(agent.renewRecentProofs);
    const proofKey = `${counter}:${nonce}`;
    if (agent.renewRecentProofs.has(proofKey)) {
      // Exact same (counter, nonce) retried after response loss -> HTTP 400 duplicate_request, NO FREEZE
      return {
        status: 400,
        code: 'duplicate_request',
        detail: 'Duplicate one-time renewal proof; session state unchanged.',
      };
    }
    if (counter === agent.renewLastCounter + 1) {
      agent.renewLastCounter = counter;
      agent.renewRecentProofs.set(proofKey, this.nowMs() + 10 * 60_000);
      return {
        status: 200,
        ok: true,
        agentId,
        renewed: true,
        counter,
      };
    }
    if (counter <= agent.renewLastCounter) {
      // Valid signature + counter <= last + NEW nonce -> second SW key holder proven -> FREEZE!
      this._freezeAutonomous(agent, 'TIER2_SW_CLONE_CONFLICT', {
        counter,
        lastCounter: agent.renewLastCounter,
      });
      return this._normalized401('TIER2_SW_CLONE_CONFLICT', { agentId });
    }

    return this._normalized401('RENEW_COUNTER_SKIP_DENIED', {
      agentId,
      counter,
      lastCounter: agent.renewLastCounter,
    });
  }
}
