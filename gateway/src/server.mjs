import http from 'node:http';
import { extractUfqId, extractSessionId } from './ingress.mjs';
import { buildProblem } from './rfc9457.mjs';
import { AllowListPolicyGuard } from './policy.mjs';
import { V3DualEngineStore } from './v3-engine.mjs';

function escapeHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function renderBrowserPage({ title, status = 200, message = '', nextHint = '', showResync = false, sessionId = '' }) {
  const resyncForm = showResync
    ? `
    <section>
      <h2>Resync Session (422 Recovery)</h2>
      <p>Your time bucket or counter drifted outside the allowed window. Submit a valid resync proof to realign:</p>
      <form method="POST" action="/browser/resync">
        <label>Session ID <input name="ufq_session" value="${escapeHtml(sessionId)}" required /></label><br/>
        <label>New Time Bucket (T_b) <input name="new_tb" type="number" required /></label><br/>
        <label>New Counter (n) <input name="new_counter" type="number" required /></label><br/>
        <label>Resync Proof (hex) <input name="proof" required /></label><br/>
        <button type="submit">Resync Session</button>
      </form>
    </section>`
    : '';

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="referrer" content="no-referrer" />
  <title>${escapeHtml(title)} — UFQ-ID</title>
</head>
<body>
  <main>
    <h1>${escapeHtml(title)}</h1>
    <p data-status="${status}">Status: <strong>${status}</strong>${message ? ` — ${escapeHtml(message)}` : ''}</p>
    ${nextHint ? `<p id="next-hint">Next Hint: <code>${escapeHtml(nextHint)}</code></p>` : ''}
    ${resyncForm}
    <section>
      <h2>Verify Request (Browser-Only Agent Form)</h2>
      <p>No custom HTTP headers required. Do not refresh or use browser Back after submitting a one-time token.</p>
      <form method="POST" action="/browser/verify">
        <label>Session ID <input name="ufq_session" value="${escapeHtml(sessionId)}" required /></label><br/>
        <label>UFQ-ID Token <input name="ufq_id" placeholder="ufq1_..." required /></label><br/>
        <label>Payload (optional) <input name="payload" /></label><br/>
        <button type="submit">Submit One-Time ID</button>
      </form>
    </section>
  </main>
</body>
</html>`;
}

export function createGatewayServer({ store, v3Store = new V3DualEngineStore(), policyGuard = new AllowListPolicyGuard(), nowTb = () => Math.floor(Date.now() / 30000) }) {
  return http.createServer(async (req, res) => {
    const url = req.url || '/';
    const chunks = [];
    for await (const c of req) chunks.push(c);
    const rawBody = Buffer.concat(chunks).toString('utf8');

    const sendJson = (status, obj, extraHeaders = {}) => {
      const ct = status >= 400 ? 'application/problem+json' : 'application/json';
      res.writeHead(status, { 'Content-Type': ct, 'Cache-Control': 'no-store, max-age=0', ...extraHeaders });
      res.end(JSON.stringify(obj));
    };

    const sendHtml = (status, html, extraHeaders = {}) => {
      res.writeHead(status, {
        'Content-Type': 'text/html; charset=utf-8',
        'Cache-Control': 'no-store, max-age=0',
        'Referrer-Policy': 'no-referrer',
        ...extraHeaders,
      });
      res.end(html);
    };

    try {
      // Browser-only agent relay (zero JS, no custom headers required)
      if (req.method === 'GET' && url.startsWith('/browser')) {
        const q = url.includes('?') ? new URLSearchParams(url.slice(url.indexOf('?') + 1)) : new URLSearchParams();
        return sendHtml(
          200,
          renderBrowserPage({
            title: 'UFQ-ID Browser Relay',
            status: 200,
            message: 'Ready',
            nextHint: q.get('next_hint') || '',
            sessionId: q.get('ufq_session') || '',
          })
        );
      }

      if (req.method === 'POST' && url.startsWith('/browser/verify')) {
        const extracted = extractUfqId({
          url,
          headers: req.headers,
          contentType: req.headers['content-type'] || '',
          rawBody,
        });
        const sessionId = extractSessionId({
          url,
          headers: req.headers,
          contentType: req.headers['content-type'] || '',
          rawBody,
        });
        if (!extracted || !sessionId) {
          return sendHtml(
            401,
            renderBrowserPage({
              title: 'Verification Failed',
              status: 401,
              message: 'Missing UFQ-ID or session_id',
              sessionId,
            })
          );
        }
        const out = await store.verifyAndAdvance({
          sessionId,
          candidateId: extracted.id,
          serverTb: nowTb(),
        });
        if (out.status !== 200) {
          return sendHtml(
            out.status,
            renderBrowserPage({
              title: out.status === 422 ? 'Window Out of Sync' : 'Verification Rejected',
              status: out.status,
              message: out.code,
              showResync: out.status === 422,
              sessionId,
            })
          );
        }
        const decision = await policyGuard.evaluate({
          subjectId: sessionId,
          action: 'verify:ingress',
          resourceId: '/browser/verify',
        });
        const browserRotationHeaders = {
          'X-UFQ-Rotated': '1',
          'X-UFQ-Counter': String(out.consumedCounter ?? ''),
          'X-UFQ-Next-Hint': out.nextHint,
        };
        if (out.idempotentReplay) {
          browserRotationHeaders['X-UFQ-Idempotent-Replay'] = '1';
        }
        if (!decision.decision) {
          return sendHtml(
            403,
            renderBrowserPage({
              title: 'Policy Denied',
              status: 403,
              message: 'POLICY_DENIED',
              nextHint: out.nextHint,
              sessionId,
            }),
            browserRotationHeaders
          );
        }
        return sendHtml(
          200,
          renderBrowserPage({
            title: 'Verified',
            status: 200,
            message: `Accepted via ${extracted.channel}. Advance to the next one-time token before submitting again.`,
            nextHint: out.nextHint,
            sessionId,
          }),
          browserRotationHeaders
        );
      }

      if (req.method === 'POST' && url.startsWith('/browser/resync')) {
        const params = new URLSearchParams(rawBody);
        const sessionId = (params.get('ufq_session') || '').trim();
        const newTb = Number(params.get('new_tb'));
        const newCounter = Number(params.get('new_counter'));
        const proofHex = (params.get('proof') || '').trim();
        const out = await store.resync({
          sessionId,
          newTb,
          newCounter,
          proofHex,
          serverTb: nowTb(),
        });
        if (out.status !== 200) {
          return sendHtml(
            out.status,
            renderBrowserPage({
              title: 'Resync Failed',
              status: out.status,
              message: out.code,
              showResync: true,
              sessionId,
            })
          );
        }
        return sendHtml(
          200,
          renderBrowserPage({
            title: 'Resynced',
            status: 200,
            message: 'Session realigned. Use the next hint below.',
            nextHint: out.nextHint,
            sessionId,
          }),
          { 'X-UFQ-Next-Hint': out.nextHint }
        );
      }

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
          serverTb: nowTb(),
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
        const sessionId = extractSessionId({
          url,
          headers: req.headers,
          contentType: req.headers['content-type'] || '',
          rawBody,
        });
        const idempotencyKey = String(req.headers['x-ufq-idempotency-key'] || '').trim();
        const out = await store.verifyAndAdvance({
          sessionId,
          candidateId: extracted.id,
          serverTb: nowTb(),
          idempotencyKey,
        });
        if (out.status !== 200) return sendJson(out.status, buildProblem(out.status, out.code, '/v1/verify'));

        const rotationHeaders = {
          'X-UFQ-Rotated': '1',
          'X-UFQ-Counter': String(out.consumedCounter ?? 0),
          'X-UFQ-Next-Hint': out.nextHint,
          ...(out.idempotentReplay ? { 'X-UFQ-Idempotent-Replay': '1' } : {}),
        };

        // Decoupled AuthZEN policy evaluation after cryptographic ID verification
        // CRITICAL: Even on 403 policy denial, include rotationHeaders so clients never desync!
        const decision = await policyGuard.evaluate({
          subjectId: sessionId,
          action: String(req.headers['x-ufq-action'] || 'verify:ingress'),
          resourceId: '/v1/verify',
        });
        if (!decision.decision) {
          return sendJson(403, buildProblem(403, 'POLICY_DENIED', '/v1/verify'), rotationHeaders);
        }

        return sendJson(
          200,
          { ok: true, channel: extracted.channel, payload_preserved: rawBody },
          rotationHeaders
        );
      }

      if (url.startsWith('/v3/verify')) {
        const engine = String(req.headers['x-ufq-engine'] || '').trim();
        const alg = req.headers['x-ufq-alg'] ? String(req.headers['x-ufq-alg']).trim() : null;
        const agentId = String(req.headers['x-ufq-agent'] || '').trim();
        const ts = Number(req.headers['x-ufq-ts']);
        const jti = req.headers['x-ufq-jti'] ? String(req.headers['x-ufq-jti']).trim() : null;
        const n = req.headers['x-ufq-counter'] !== undefined ? Number(req.headers['x-ufq-counter']) : null;
        const idemKey = String(req.headers['x-ufq-idempotency-key'] || '').trim();
        const proof = String(req.headers['x-ufq-proof'] || '').trim();
        const trapTag = req.headers['x-ufq-trap-tag'] ? String(req.headers['x-ufq-trap-tag']).trim() : null;
        const action = String(req.headers['x-ufq-action'] || (req.method === 'GET' ? 'read:default' : 'write:default'));

        const out = v3Store.verifyRequest({
          engine,
          alg,
          agentId,
          ts,
          jti,
          n,
          idemKey,
          proof,
          trapTag,
          method: req.method,
          pathQuery: url,
          rawBody,
          action,
        });

        const extraHeaders = {};
        if (out.rotated) {
          extraHeaders['X-UFQ-Rotated'] = '1';
          extraHeaders['X-UFQ-Counter'] = String(out.consumedCounter ?? 0);
          extraHeaders['X-UFQ-Next-Hint'] = out.nextHint || '';
        }
        if (out.idempotentReplay) {
          extraHeaders['X-UFQ-Idempotent-Replay'] = '1';
        }
        if (out.status >= 400) {
          return sendJson(out.status, buildProblem(out.status, out.code, '/v3/verify', out.detail), extraHeaders);
        }
        return sendJson(200, out, extraHeaders);
      }

      if (req.method === 'POST' && url.startsWith('/v3/enroll-key')) {
        const body = JSON.parse(rawBody || '{}');
        const out = v3Store.enrollKey({
          agentId: body.agent_id,
          newTier: body.new_tier,
          pinnedAlg: body.pinned_alg,
          publicKeyPem: body.public_key_pem,
        });
        if (out.status >= 400) return sendJson(out.status, buildProblem(out.status, out.code, '/v3/enroll-key', out.detail));
        return sendJson(200, out);
      }

      if (req.method === 'POST' && url.startsWith('/v3/renew')) {
        const body = JSON.parse(rawBody || '{}');
        const out = v3Store.renewTier2Session({
          agentId: body.agent_id,
          counter: Number(body.counter),
          nonce: body.nonce,
          signature: body.signature,
        });
        if (out.status >= 400) return sendJson(out.status, buildProblem(out.status, out.code, '/v3/renew', out.detail));
        return sendJson(200, out);
      }

      return sendJson(404, buildProblem(404, 'NOT_FOUND', url));
    } catch {
      return sendJson(400, buildProblem(400, 'BAD_REQUEST', url));
    }
  });
}
