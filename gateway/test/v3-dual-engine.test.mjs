import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { InMemoryAtomicCasStore } from '../src/redis-store.mjs';
import { createGatewayServer } from '../src/server.mjs';
import {
  V3DualEngineStore,
  TIERS,
  ENGINES,
  computeRequestFingerprint,
  buildPopTranscript,
  buildRatchetTranscript,
  buildRenewTranscript,
  deriveV3StepSeed,
  deriveV3TrapKey,
  computeV3RatchetMac,
  computeV3TrapTag,
  signAsymmetric,
} from '../src/v3-engine.mjs';

function makeEd25519() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  return {
    publicKeyPem: publicKey.export({ type: 'spki', format: 'pem' }).toString(),
    privateKey,
  };
}

function makeEs256() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  return {
    publicKeyPem: publicKey.export({ type: 'spki', format: 'pem' }).toString(),
    privateKey,
  };
}

test('UFQ-ID v0.3 Engine 1: Tier 3 Ed25519 & ES256 stateless PoP, alg/tier pinning, wire-replay immunity, 422 req_fp mismatch, normalized 401', async () => {
  let nowMs = 1_797_600_000_000;
  const v3Store = new V3DualEngineStore({ nowMs: () => nowMs });
  const server = createGatewayServer({ store: new InMemoryAtomicCasStore(), v3Store });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const base = `http://127.0.0.1:${server.address().port}`;

  try {
    const ed = makeEd25519();
    const ec = makeEs256();
    v3Store.registerAgent({
      agentId: 'agent_t3_ed',
      pinnedTier: TIERS.TIER_3,
      pinnedAlg: 'Ed25519',
      publicKeyPem: ed.publicKeyPem,
    });
    v3Store.registerAgent({
      agentId: 'agent_t3_es256',
      pinnedTier: TIERS.TIER_3,
      pinnedAlg: 'ES256',
      publicKeyPem: ec.publicKeyPem,
    });

    const ts = Math.floor(nowMs / 1000);

    // 1. Ed25519 valid stateless PoP -> 200 with 0 persistent writes
    const body1 = JSON.stringify({ op: 'deploy' });
    const fp1 = computeRequestFingerprint('POST', '/v3/verify', body1);
    const sigEd = signAsymmetric(
      ed.privateKey,
      'Ed25519',
      buildPopTranscript({
        agentId: 'agent_t3_ed',
        tier: TIERS.TIER_3,
        ts,
        jti: 'jti-ed-1',
        idemKey: 'idem-ed-1',
        reqFp: fp1,
      })
    );
    const rEd = await fetch(`${base}/v3/verify`, {
      method: 'POST',
      headers: {
        'X-UFQ-Engine': ENGINES.ASYM_POP_V3,
        'X-UFQ-Alg': 'Ed25519',
        'X-UFQ-Agent': 'agent_t3_ed',
        'X-UFQ-Ts': String(ts),
        'X-UFQ-Jti': 'jti-ed-1',
        'X-UFQ-Idempotency-Key': 'idem-ed-1',
        'X-UFQ-Proof': sigEd,
      },
      body: body1,
    });
    assert.equal(rEd.status, 200);
    const jEd = await rEd.json();
    assert.equal(jEd.persistentWrites, 0);
    assert.equal(jEd.alg, 'Ed25519');

    // 2. ES256 (TPM / Secure Enclave native) valid stateless PoP -> 200
    const body2 = JSON.stringify({ op: 'pulse' });
    const fp2 = computeRequestFingerprint('POST', '/v3/verify', body2);
    const sigEs = signAsymmetric(
      ec.privateKey,
      'ES256',
      buildPopTranscript({
        agentId: 'agent_t3_es256',
        tier: TIERS.TIER_3,
        ts,
        jti: 'jti-es-1',
        idemKey: 'idem-es-1',
        reqFp: fp2,
      })
    );
    const rEs = await fetch(`${base}/v3/verify`, {
      method: 'POST',
      headers: {
        'X-UFQ-Engine': ENGINES.ASYM_POP_V3,
        'X-UFQ-Alg': 'ES256',
        'X-UFQ-Agent': 'agent_t3_es256',
        'X-UFQ-Ts': String(ts),
        'X-UFQ-Jti': 'jti-es-1',
        'X-UFQ-Idempotency-Key': 'idem-es-1',
        'X-UFQ-Proof': sigEs,
      },
      body: body2,
    });
    assert.equal(rEs.status, 200);
    assert.equal((await rEs.json()).alg, 'ES256');

    // 3. Exact Wire Replay (same jti, idemKey, reqFp) -> 200 idempotent replay, agent NOT frozen
    const rReplay = await fetch(`${base}/v3/verify`, {
      method: 'POST',
      headers: {
        'X-UFQ-Engine': ENGINES.ASYM_POP_V3,
        'X-UFQ-Alg': 'Ed25519',
        'X-UFQ-Agent': 'agent_t3_ed',
        'X-UFQ-Ts': String(ts),
        'X-UFQ-Jti': 'jti-ed-1',
        'X-UFQ-Idempotency-Key': 'idem-ed-1',
        'X-UFQ-Proof': sigEd,
      },
      body: body1,
    });
    assert.equal(rReplay.status, 200);
    assert.equal(rReplay.headers.get('x-ufq-idempotent-replay'), '1');
    assert.equal(v3Store.getAgent('agent_t3_ed').status, 'ACTIVE');

    // 4. Same X-UFQ-Idempotency-Key with DIFFERENT body (req_fp mismatch) -> HTTP 422
    const tamperedBody = JSON.stringify({ op: 'delete_all' });
    const tamperedFp = computeRequestFingerprint('POST', '/v3/verify', tamperedBody);
    const sigTampered = signAsymmetric(
      ed.privateKey,
      'Ed25519',
      buildPopTranscript({
        agentId: 'agent_t3_ed',
        tier: TIERS.TIER_3,
        ts,
        jti: 'jti-ed-2',
        idemKey: 'idem-ed-1',
        reqFp: tamperedFp,
      })
    );
    const r422 = await fetch(`${base}/v3/verify`, {
      method: 'POST',
      headers: {
        'X-UFQ-Engine': ENGINES.ASYM_POP_V3,
        'X-UFQ-Alg': 'Ed25519',
        'X-UFQ-Agent': 'agent_t3_ed',
        'X-UFQ-Ts': String(ts),
        'X-UFQ-Jti': 'jti-ed-2',
        'X-UFQ-Idempotency-Key': 'idem-ed-1',
        'X-UFQ-Proof': sigTampered,
      },
      body: tamperedBody,
    });
    assert.equal(r422.status, 422);
    assert.equal((await r422.json()).code, 'IDEMPOTENCY_FINGERPRINT_MISMATCH');

    // 5. Profile Pinning downgrade attack (Tier 3 submitting SYM_RATCHET_V3) -> normalized 401 AUTH_FAILED
    const rDowngrade = await fetch(`${base}/v3/verify`, {
      method: 'GET',
      headers: {
        'X-UFQ-Engine': ENGINES.SYM_RATCHET_V3,
        'X-UFQ-Agent': 'agent_t3_ed',
        'X-UFQ-Ts': String(ts),
        'X-UFQ-Counter': '0',
        'X-UFQ-Proof': 'deadbeef',
      },
    });
    assert.equal(rDowngrade.status, 401);
    const pDowngrade = await rDowngrade.json();
    assert.equal(pDowngrade.code, 'AUTH_FAILED');

    // 6. Unknown agent returns IDENTICAL external 401 AUTH_FAILED (no enumeration oracle)
    const rUnknown = await fetch(`${base}/v3/verify`, {
      method: 'GET',
      headers: {
        'X-UFQ-Engine': ENGINES.ASYM_POP_V3,
        'X-UFQ-Alg': 'Ed25519',
        'X-UFQ-Agent': 'ghost_agent_999',
        'X-UFQ-Ts': String(ts),
        'X-UFQ-Jti': 'jti-ghost',
        'X-UFQ-Proof': 'invalid',
      },
    });
    assert.equal(rUnknown.status, 401);
    const pUnknown = await rUnknown.json();
    assert.equal(pUnknown.code, pDowngrade.code);

    // Internal audit logs preserve exact granular reasons
    assert.ok(v3Store.auditLogs.some((l) => l.reason === 'PROFILE_DOWNGRADE_BLOCKED'));
    assert.ok(v3Store.auditLogs.some((l) => l.reason === 'AGENT_INACTIVE_OR_UNKNOWN'));
  } finally {
    server.close();
  }
});

test('UFQ-ID v0.3 Engine 2 (Tier 1): MAX_FORWARD_SKIP=0, k_trap anti-DoS vs multi-step clone freeze, read-only 403, Silent Key Enrollment', async () => {
  let nowMs = 1_797_600_000_000;
  const v3Store = new V3DualEngineStore({ nowMs: () => nowMs });
  const server = createGatewayServer({ store: new InMemoryAtomicCasStore(), v3Store });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const base = `http://127.0.0.1:${server.address().port}`;

  try {
    const s0 = crypto.randomBytes(32);
    const epochKey = crypto.randomBytes(32);
    const kTrap = deriveV3TrapKey(epochKey);

    v3Store.registerAgent({
      agentId: 'agent_t1_browser',
      pinnedTier: TIERS.TIER_1,
      seedHex: s0.toString('hex'),
      epochKeyHex: epochKey.toString('hex'),
      initialCounter: 0,
    });

    const ts = Math.floor(nowMs / 1000);
    const tb = Math.floor(ts / 30);

    // 1. MAX_FORWARD_SKIP = 0: counter ahead of server (n=5000) rejected immediately, agent stays ACTIVE
    const rSkip = await fetch(`${base}/v3/verify`, {
      method: 'GET',
      headers: {
        'X-UFQ-Engine': ENGINES.SYM_RATCHET_V3,
        'X-UFQ-Agent': 'agent_t1_browser',
        'X-UFQ-Ts': String(ts),
        'X-UFQ-Counter': '5000',
        'X-UFQ-Idempotency-Key': 'skip-1',
        'X-UFQ-Proof': '00'.repeat(32),
      },
    });
    assert.equal(rSkip.status, 401);
    assert.equal(v3Store.getAgent('agent_t1_browser').status, 'ACTIVE');
    assert.equal(v3Store.getAgent('agent_t1_browser').currentN, 0);

    // 2. Step 0 valid GET -> 200 + rotation headers
    const fpGet = computeRequestFingerprint('GET', '/v3/verify', '');
    const t0 = buildRatchetTranscript({ agentId: 'agent_t1_browser', n: 0, tsBucket: tb, idemKey: 'idem-0', reqFp: fpGet });
    const mac0 = computeV3RatchetMac(s0, t0);
    const r0 = await fetch(`${base}/v3/verify`, {
      method: 'GET',
      headers: {
        'X-UFQ-Engine': ENGINES.SYM_RATCHET_V3,
        'X-UFQ-Agent': 'agent_t1_browser',
        'X-UFQ-Ts': String(ts),
        'X-UFQ-Counter': '0',
        'X-UFQ-Idempotency-Key': 'idem-0',
        'X-UFQ-Proof': mac0,
      },
    });
    assert.equal(r0.status, 200);
    assert.equal(r0.headers.get('x-ufq-rotated'), '1');
    assert.equal(r0.headers.get('x-ufq-counter'), '0');

    // 3. Step 1 write action on Tier 1 -> 403 TIER1_READ_ONLY_DENIED WITH X-UFQ-Rotated: 1
    const s1 = deriveV3StepSeed(s0, 1);
    const fpWrite = computeRequestFingerprint('POST', '/v3/verify', '{"x":1}');
    const t1 = buildRatchetTranscript({ agentId: 'agent_t1_browser', n: 1, tsBucket: tb, idemKey: 'idem-1', reqFp: fpWrite });
    const mac1 = computeV3RatchetMac(s1, t1);
    const r1 = await fetch(`${base}/v3/verify`, {
      method: 'POST',
      headers: {
        'X-UFQ-Engine': ENGINES.SYM_RATCHET_V3,
        'X-UFQ-Agent': 'agent_t1_browser',
        'X-UFQ-Ts': String(ts),
        'X-UFQ-Counter': '1',
        'X-UFQ-Idempotency-Key': 'idem-1',
        'X-UFQ-Action': 'write:config',
        'X-UFQ-Proof': mac1,
      },
      body: '{"x":1}',
    });
    assert.equal(r1.status, 403);
    assert.equal(r1.headers.get('x-ufq-rotated'), '1');
    assert.equal(r1.headers.get('x-ufq-counter'), '1');

    // 4. External forged n=0 (< currentN - 1 = 1) with BAD trap_tag -> 401, NOT frozen!
    const rBadTrap = await fetch(`${base}/v3/verify`, {
      method: 'GET',
      headers: {
        'X-UFQ-Engine': ENGINES.SYM_RATCHET_V3,
        'X-UFQ-Agent': 'agent_t1_browser',
        'X-UFQ-Ts': String(ts),
        'X-UFQ-Counter': '0',
        'X-UFQ-Idempotency-Key': 'attacker-new-idem',
        'X-UFQ-Proof': 'ff'.repeat(32),
        'X-UFQ-Trap-Tag': 'aa'.repeat(32),
      },
    });
    assert.equal(rBadTrap.status, 401);
    assert.equal(v3Store.getAgent('agent_t1_browser').status, 'ACTIVE');

    // 5. Silent Key Enrollment (Tier 1 -> Tier 2) destroys symmetric seed one-way
    const swKey = makeEs256();
    const rEnroll = await fetch(`${base}/v3/enroll-key`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        agent_id: 'agent_t1_browser',
        new_tier: TIERS.TIER_2,
        pinned_alg: 'ES256',
        public_key_pem: swKey.publicKeyPem,
      }),
    });
    assert.equal(rEnroll.status, 200);
    const enrolled = await rEnroll.json();
    assert.equal(enrolled.pinned_tier, TIERS.TIER_2);
    assert.equal(enrolled.symmetric_seed_destroyed, true);
    assert.equal(v3Store.getAgent('agent_t1_browser').currentSeedHex, null);

    // 6. Tier 2 Control-Plane Renewal (draft-gerber one-time proof)
    const sigRenew1 = signAsymmetric(
      swKey.privateKey,
      'ES256',
      buildRenewTranscript({ agentId: 'agent_t1_browser', counter: 1, nonce: 'nonce-A' })
    );
    const rRenew1 = await fetch(`${base}/v3/renew`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ agent_id: 'agent_t1_browser', counter: 1, nonce: 'nonce-A', signature: sigRenew1 }),
    });
    assert.equal(rRenew1.status, 200);

    // Exact duplicate (counter=1, nonce='nonce-A') -> 400 duplicate_request, NOT frozen!
    const rRenewDup = await fetch(`${base}/v3/renew`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ agent_id: 'agent_t1_browser', counter: 1, nonce: 'nonce-A', signature: sigRenew1 }),
    });
    assert.equal(rRenewDup.status, 400);
    assert.equal((await rRenewDup.json()).code, 'duplicate_request');
    assert.equal(v3Store.getAgent('agent_t1_browser').status, 'ACTIVE');

    // Disk-snapshot clone: same counter=1 with NEW nonce='nonce-CLONE' -> autonomous FROZEN!
    const sigClone = signAsymmetric(
      swKey.privateKey,
      'ES256',
      buildRenewTranscript({ agentId: 'agent_t1_browser', counter: 1, nonce: 'nonce-CLONE' })
    );
    const rRenewClone = await fetch(`${base}/v3/renew`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ agent_id: 'agent_t1_browser', counter: 1, nonce: 'nonce-CLONE', signature: sigClone }),
    });
    assert.equal(rRenewClone.status, 401);
    assert.equal(v3Store.getAgent('agent_t1_browser').status, 'FROZEN');

    // 7. Separate Tier 1 agent: Genuine multi-step clone (valid k_trap + uncached idemKey) -> FROZEN!
    v3Store.registerAgent({
      agentId: 'agent_t1_clone_test',
      pinnedTier: TIERS.TIER_1,
      seedHex: s0.toString('hex'),
      epochKeyHex: epochKey.toString('hex'),
      initialCounter: 2,
    });
    const tClone = buildRatchetTranscript({
      agentId: 'agent_t1_clone_test',
      n: 0,
      tsBucket: tb,
      idemKey: 'legit-delayed-idem',
      reqFp: fpGet,
    });
    const validTrap = computeV3TrapTag(kTrap, tClone);
    const rMultiClone = await fetch(`${base}/v3/verify`, {
      method: 'GET',
      headers: {
        'X-UFQ-Engine': ENGINES.SYM_RATCHET_V3,
        'X-UFQ-Agent': 'agent_t1_clone_test',
        'X-UFQ-Ts': String(ts),
        'X-UFQ-Counter': '0',
        'X-UFQ-Idempotency-Key': 'legit-delayed-idem',
        'X-UFQ-Proof': '11'.repeat(32),
        'X-UFQ-Trap-Tag': validTrap,
      },
    });
    assert.equal(rMultiClone.status, 401);
    assert.equal(v3Store.getAgent('agent_t1_clone_test').status, 'FROZEN');
  } finally {
    server.close();
  }
});
