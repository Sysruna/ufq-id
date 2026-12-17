import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import Redis from 'ioredis';
import { extractUfqId, extractSessionId } from '../src/ingress.mjs';
import { InMemoryAtomicCasStore, RedisLuaCasStore } from '../src/redis-store.mjs';
import { createGatewayServer } from '../src/server.mjs';
import { deriveRootSeed, deriveStep, deriveResyncProof } from '../../bindings/typescript/src/index.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const vf = JSON.parse(fs.readFileSync(path.resolve(__dirname, '../../test-vectors/v0.1.0-draft.vectors.json'), 'utf8'));

test('SPA channel-agnostic extraction across query, JSON, form, and filename without payload mutation', () => {
  const sampleId = vf.vectors[0].expected_id_n;

  assert.deepEqual(extractUfqId({ url: `/v1/verify?ufq_id=${sampleId}&foo=bar` }), { id: sampleId, channel: 'query' });

  const jsonPayload = JSON.stringify({ ufq_id: sampleId, message: 'keep-intact' });
  assert.deepEqual(
    extractUfqId({ contentType: 'application/json', rawBody: jsonPayload }),
    { id: sampleId, channel: 'json' }
  );

  const formPayload = `ufq_id=${sampleId}&note=hello`;
  assert.deepEqual(
    extractUfqId({ contentType: 'application/x-www-form-urlencoded', rawBody: formPayload }),
    { id: sampleId, channel: 'form' }
  );

  assert.deepEqual(
    extractUfqId({ headers: { 'x-ufq-filename': `${sampleId}_audit.pdf` } }),
    { id: sampleId, channel: 'filename' }
  );
});

async function runGatewaySuite(store, label) {
  let fixedTb = 59915600;
  const server = createGatewayServer({ store, nowTb: () => fixedTb });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const port = server.address().port;
  const base = `http://127.0.0.1:${port}`;

  try {
    const kInitHex = vf.root_seed_vector.input_k_init;
    const rootSeedHex = vf.root_seed_vector.expected_root_seed_s0;
    const sessionId = `sess_${label}_${Date.now()}`;

    // 1. Concurrent TOFU Claim Race Condition: 5 parallel claims -> exactly ONE 200, FOUR 409 Conflict
    const claimReqs = Array.from({ length: 5 }, () =>
      fetch(`${base}/v1/claim`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ k_init: kInitHex, session_id: sessionId, root_seed: rootSeedHex }),
      }).then(async (r) => ({ status: r.status, hint: r.headers.get('x-ufq-next-hint'), body: await r.json() }))
    );
    const claimResults = await Promise.all(claimReqs);
    assert.equal(claimResults.filter((r) => r.status === 200).length, 1, `${label}: exactly 1 claim must succeed`);
    assert.equal(claimResults.filter((r) => r.status === 409).length, 4, `${label}: 4 duplicate claims must return 409`);

    // 2. Concurrent Ratchet Replay Race: 5 parallel requests with ID_0 -> exactly ONE 200, FOUR 401
    const id0 = vf.vectors[0].expected_id_n;
    const rawJson = JSON.stringify({ ufq_id: id0, data: 'untouched' });
    const verifyReqs = Array.from({ length: 5 }, () =>
      fetch(`${base}/v1/verify`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-UFQ-Session': sessionId },
        body: rawJson,
      }).then(async (r) => ({ status: r.status, hint: r.headers.get('x-ufq-next-hint'), body: await r.json() }))
    );
    const verifyResults = await Promise.all(verifyReqs);
    const winner = verifyResults.find((r) => r.status === 200);
    assert.ok(winner, `${label}: one verify must succeed`);
    assert.equal(verifyResults.filter((r) => r.status === 200).length, 1);
    assert.equal(verifyResults.filter((r) => r.status === 401).length, 4);
    assert.equal(winner.hint, 'tb=59915600;n=1');
    assert.equal(winner.body.payload_preserved, rawJson);

    // 3. Sliding Window Out-of-Sync (422 /v1/resync)
    // Advance server time bucket by +4 so ID_1 (computed at tb=59915600) is out of T_b ± 1
    fixedTb = 59915604;
    const id1OldTb = vf.vectors[1].expected_id_n;
    const r422 = await fetch(`${base}/v1/verify?ufq_id=${id1OldTb}`, {
      method: 'POST',
      headers: { 'X-UFQ-Session': sessionId },
    });
    assert.equal(r422.status, 422);
    const p422 = await r422.json();
    assert.equal(p422.resync_url, '/v1/resync');

    // 4. POST /v1/resync with valid BLAKE3 proof -> 200 & realigned hint
    const s1 = Buffer.from(vf.vectors[0].expected_next_seed, 'hex');
    const proofHex = deriveResyncProof(s1, fixedTb, 10);
    const rResync = await fetch(`${base}/v1/resync`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ session_id: sessionId, new_tb: fixedTb, new_counter: 10, proof: proofHex }),
    });
    assert.equal(rResync.status, 200);
    assert.equal(rResync.headers.get('x-ufq-next-hint'), `tb=${fixedTb};n=10`);

    // 5. Verify next ID after resync succeeds cleanly
    const { id: idAfterResync } = deriveStep(s1, fixedTb, 10);
    const rOk = await fetch(`${base}/v1/verify`, {
      method: 'POST',
      headers: { 'X-UFQ-Session': sessionId, 'X-UFQ-Filename': `${idAfterResync}_doc.bin` },
    });
    assert.equal(rOk.status, 200);
    assert.equal(rOk.headers.get('x-ufq-next-hint'), `tb=${fixedTb};n=11`);

    // 6. AuthZEN Policy Guard denial returns 403 without leaking secrets
    const { id: idNext } = deriveStep(deriveStep(s1, fixedTb, 10).nextSeed, fixedTb, 11);
    const r403 = await fetch(`${base}/v1/verify?ufq_id=${idNext}`, {
      method: 'POST',
      headers: { 'X-UFQ-Session': sessionId, 'X-UFQ-Action': 'admin:delete_all' },
    });
    assert.equal(r403.status, 403);
  } finally {
    server.close();
  }
}

test('In-Memory Atomic CAS Gateway: TOFU race (409), replay race (401), drift (422), resync, AuthZEN (403)', async () => {
  const store = new InMemoryAtomicCasStore();
  await runGatewaySuite(store, 'mem');
});

test('Live Redis Lua EVALSHA CAS Gateway (when REDIS_URL is set)', { skip: !process.env.REDIS_URL }, async () => {
  const redis = new Redis(process.env.REDIS_URL);
  try {
    await redis.flushdb();
    const store = new RedisLuaCasStore(redis);
    await runGatewaySuite(store, 'redis');
  } finally {
    await redis.quit();
  }
});

test('Headerless SPA extraction (X-UFQ-ID header + ufq_session query/form)', () => {
  const sampleId = vf.vectors[0].expected_id_n;
  assert.deepEqual(extractUfqId({ headers: { 'x-ufq-id': sampleId } }), { id: sampleId, channel: 'header' });
  assert.equal(extractSessionId({ url: `/v1/verify?ufq_session=sess_q_1&ufq_id=${sampleId}` }), 'sess_q_1');
  assert.equal(
    extractSessionId({ contentType: 'application/x-www-form-urlencoded', rawBody: 'ufq_session=sess_f_1&ufq_id=x' }),
    'sess_f_1'
  );
  assert.equal(extractSessionId({ headers: { 'x-ufq-session': 'sess_h_1' } }), 'sess_h_1');
});

test('Audit hardening: counter drift (422), resync replay blocked (401), 404 RFC 9457, Browser-Only Agent flow', async () => {
  let fixedTb = 59915600;
  const store = new InMemoryAtomicCasStore({ maxCounterDrift: 64 });
  const server = createGatewayServer({ store, nowTb: () => fixedTb });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const base = `http://127.0.0.1:${server.address().port}`;

  try {
    // 404 RFC 9457 returns Not Found (not Bad Request)
    const r404 = await fetch(`${base}/v1/nonexistent`);
    assert.equal(r404.status, 404);
    const p404 = await r404.json();
    assert.equal(p404.title, 'Not Found');
    assert.equal(p404.code, 'NOT_FOUND');

    const kInitHex = vf.root_seed_vector.input_k_init;
    const s0Hex = vf.root_seed_vector.expected_root_seed_s0;
    const s0 = Buffer.from(s0Hex, 'hex');
    const sessionId = `sess_browser_${Date.now()}`;

    const rClaim = await fetch(`${base}/v1/claim`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ k_init: kInitHex, session_id: sessionId, root_seed: s0Hex }),
    });
    assert.equal(rClaim.status, 200);

    // Browser GET /browser renders HTML form with Cache-Control: no-store
    const rPage = await fetch(`${base}/browser?ufq_session=${sessionId}`);
    assert.equal(rPage.status, 200);
    assert.match(rPage.headers.get('cache-control') || '', /no-store/);
    assert.match(await rPage.text(), /<form method="POST" action="\/browser\/verify">/);

    // Browser POST /browser/verify succeeds without custom HTTP headers
    const step0 = deriveStep(s0, fixedTb, 0);
    const rVerify = await fetch(`${base}/browser/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ ufq_session: sessionId, ufq_id: step0.id, payload: 'hello' }).toString(),
    });
    assert.equal(rVerify.status, 200);
    assert.equal(rVerify.headers.get('x-ufq-next-hint'), `tb=${fixedTb};n=1`);
    const verifyHtml = await rVerify.text();
    assert.match(verifyHtml, /tb=59915600;n=1/);
    assert.ok(!verifyHtml.includes(s0Hex), 'Root seed must never appear in HTML');

    // Counter drift (> 64) inside T_b ± 1 returns 422 COUNTER_DRIFT_OUT_OF_WINDOW and shows Resync form
    const drifted = deriveStep(step0.nextSeed, fixedTb, 70);
    const rDrift = await fetch(`${base}/browser/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ ufq_session: sessionId, ufq_id: drifted.id }).toString(),
    });
    assert.equal(rDrift.status, 422);
    const driftHtml = await rDrift.text();
    assert.match(driftHtml, /COUNTER_DRIFT_OUT_OF_WINDOW/);
    assert.match(driftHtml, /action="\/browser\/resync"/);

    // Browser resync recovers cleanly
    const proofHex = deriveResyncProof(step0.nextSeed, fixedTb, 70);
    const rResync = await fetch(`${base}/browser/resync`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        ufq_session: sessionId,
        new_tb: String(fixedTb),
        new_counter: '70',
        proof: proofHex,
      }).toString(),
    });
    assert.equal(rResync.status, 200);
    assert.equal(rResync.headers.get('x-ufq-next-hint'), `tb=${fixedTb};n=70`);

    // Replaying the exact same resync proof MUST be rejected with 401
    const rResyncReplay = await fetch(`${base}/v1/resync`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ session_id: sessionId, new_tb: fixedTb, new_counter: 70, proof: proofHex }),
    });
    assert.equal(rResyncReplay.status, 401);
    const pReplay = await rResyncReplay.json();
    assert.equal(pReplay.code, 'RESYNC_PROOF_REPLAYED');
    assert.ok(!JSON.stringify(pReplay).includes(proofHex), 'Proof must never leak in error body');

    // Non-monotonic resync counter (lower than current) MUST be rejected with 401
    const backwardProof = deriveResyncProof(step0.nextSeed, fixedTb, 5);
    const rBack = await fetch(`${base}/v1/resync`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ session_id: sessionId, new_tb: fixedTb, new_counter: 5, proof: backwardProof }),
    });
    assert.equal(rBack.status, 401);
    assert.equal((await rBack.json()).code, 'NON_MONOTONIC_RESYNC_COUNTER');
  } finally {
    server.close();
  }
});
