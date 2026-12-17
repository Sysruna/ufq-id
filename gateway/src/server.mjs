import http from 'node:http';
import { extractUfqId } from './ingress.mjs';
import { buildProblem } from './rfc9457.mjs';
import { AllowListPolicyGuard } from './policy.mjs';

export function createGatewayServer({ store, policyGuard = new AllowListPolicyGuard(), nowTb = () => Math.floor(Date.now() / 30000) }) {
  return http.createServer(async (req, res) => {
    const url = req.url || '/';
    const chunks = [];
    for await (const c of req) chunks.push(c);
    const rawBody = Buffer.concat(chunks).toString('utf8');

    const sendJson = (status, obj, extraHeaders = {}) => {
      const ct = status >= 400 ? 'application/problem+json' : 'application/json';
      res.writeHead(status, { 'Content-Type': ct, ...extraHeaders });
      res.end(JSON.stringify(obj));
    };

    try {
      if (req.method === 'POST' && url.startsWith('/v1/claim')) {
        const body = JSON.parse(rawBody || '{}');
        const out = await store.claimTofu({
          kInitHex: body.k_init,
          sessionId: body.session_id,
          rootSeedHex: body.root_seed,
          initialTb: nowTb(),
        });
        if (out.status !== 200) return sendJson(out.status, buildProblem(out.status, out.code, '/v1/claim'));
        return sendJson(200, { ok: true, session_id: out.sessionId }, { 'X-UFQ-Next-Hint': out.nextHint });
      }

      if (req.method === 'POST' && url.startsWith('/v1/resync')) {
        const body = JSON.parse(rawBody || '{}');
        const decision = await policyGuard.evaluate({
          subjectId: body.session_id || 'unknown',
          action: 'resync:session',
          resourceId: '/v1/resync',
        });
        if (!decision.decision) return sendJson(403, buildProblem(403, 'POLICY_DENIED', '/v1/resync'));

        const out = await store.resync({
          sessionId: body.session_id,
          newTb: Number(body.new_tb),
          newCounter: Number(body.new_counter),
          proofHex: body.proof,
        });
        if (out.status !== 200) return sendJson(out.status, buildProblem(out.status, out.code, '/v1/resync'));
        return sendJson(200, { ok: true, resynced: true }, { 'X-UFQ-Next-Hint': out.nextHint });
      }

      if (url.startsWith('/v1/verify')) {
        const extracted = extractUfqId({
          url,
          headers: req.headers,
          contentType: req.headers['content-type'] || '',
          rawBody,
        });
        if (!extracted) {
          return sendJson(401, buildProblem(401, 'MISSING_UFQ_ID', '/v1/verify'));
        }
        const sessionId = String(req.headers['x-ufq-session'] || '');
        const out = await store.verifyAndAdvance({
          sessionId,
          candidateId: extracted.id,
          serverTb: nowTb(),
        });
        if (out.status !== 200) return sendJson(out.status, buildProblem(out.status, out.code, '/v1/verify'));

        // Decoupled AuthZEN policy evaluation after cryptographic ID verification
        const decision = await policyGuard.evaluate({
          subjectId: sessionId,
          action: String(req.headers['x-ufq-action'] || 'verify:ingress'),
          resourceId: '/v1/verify',
        });
        if (!decision.decision) return sendJson(403, buildProblem(403, 'POLICY_DENIED', '/v1/verify'));

        return sendJson(
          200,
          { ok: true, channel: extracted.channel, payload_preserved: rawBody },
          { 'X-UFQ-Next-Hint': out.nextHint }
        );
      }

      return sendJson(404, buildProblem(404, 'NOT_FOUND', url));
    } catch {
      return sendJson(400, buildProblem(400, 'BAD_REQUEST', url));
    }
  });
}
