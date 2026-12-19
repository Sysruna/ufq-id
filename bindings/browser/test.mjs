import test from 'node:test';
import assert from 'node:assert/strict';
import { BrowserUfqRatchet, UFQ_ERRORS, UfqStateError } from './ufq-id-browser.mjs';

test('BrowserUfqRatchet derives and verifies tokens across epochs', async () => {
  const client = new BrowserUfqRatchet('sysruna-test-seed-key-0123456789');
  const server = new BrowserUfqRatchet('sysruna-test-seed-key-0123456789');

  const t1 = await client.deriveToken('session-a');
  assert.equal(t1.epoch, 1);
  assert.equal(await server.verifyToken(t1.epoch, t1.token, 'session-a'), true);

  await assert.rejects(() => server.verifyToken(t1.epoch, t1.token, 'session-a'), (err) => err instanceof UfqStateError && err.code === UFQ_ERRORS.ERR_REPLAY_DETECTED);
  await assert.rejects(() => server.verifyToken(5, 'ufq_5_deadbeef', 'session-a'), (err) => err instanceof UfqStateError && err.code === UFQ_ERRORS.ERR_EPOCH_MISMATCH);
  await assert.rejects(() => server.verifyToken(2, 'ufq_2_wronghash', 'session-a'), (err) => err instanceof UfqStateError && err.code === UFQ_ERRORS.ERR_HASH_MISMATCH);
});
