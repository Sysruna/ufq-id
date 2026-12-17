import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { DynamicIdEngine, deriveRootSeed, deriveStep } from '../src/index.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const vectorsPath = path.resolve(__dirname, '../../../test-vectors/v0.1.0-draft.vectors.json');
const vf = JSON.parse(fs.readFileSync(vectorsPath, 'utf8'));

test('cross-language JSON test vectors match bit-for-bit', () => {
  const kInit = Buffer.from(vf.root_seed_vector.input_k_init, 'hex');
  const ss = Buffer.from(vf.root_seed_vector.input_shared_secret, 'hex');
  const s0 = deriveRootSeed(ss, kInit);
  assert.equal(Buffer.from(s0).toString('hex'), vf.root_seed_vector.expected_root_seed_s0);

  for (const v of vf.vectors) {
    const seed = Buffer.from(v.input_seed_s0, 'hex');
    const { id, nextSeed } = deriveStep(seed, v.time_bucket_tb, v.counter_n);
    assert.equal(id, v.expected_id_n, `ID mismatch on ${v.vector_id}`);
    assert.equal(Buffer.from(nextSeed).toString('hex'), v.expected_next_seed, `Seed mismatch on ${v.vector_id}`);
  }
});

test('DynamicIdEngine TOFU claim, monotonic chain, and destroy zeroization', () => {
  const engine = new DynamicIdEngine();
  const kInit = Buffer.from(vf.root_seed_vector.input_k_init, 'hex');
  const ss = Buffer.from(vf.root_seed_vector.input_shared_secret, 'hex');
  engine.claimFirstUse(kInit, ss);

  // Double claim must fail
  assert.throws(() => engine.claimFirstUse(kInit, ss), /already claimed/);

  for (const v of vf.vectors) {
    const id = engine.nextId(v.time_bucket_tb, v.counter_n);
    assert.equal(id, v.expected_id_n);
  }

  // Non-monotonic replay must fail
  assert.throws(() => engine.nextId(59915602, 42), /monotonic/);

  engine.destroy();
  assert.equal(engine.isDestroyed, true);
  assert.throws(() => engine.nextId(59915602, 43), /destroyed/);
});
