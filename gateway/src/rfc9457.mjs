import crypto from 'node:crypto';

/**
 * RFC 9457 Problem Details builder aligned with Sysruna problem.schema.json (0.2.2).
 * Strictly prohibits including seeds, keys, or raw tokens in detail strings.
 */
export function buildProblem(status, code, instance = undefined, detailOverride = undefined) {
  const catalog = {
    401: {
      type: 'urn:x-sysruna:problem:replay-or-invalid-signature',
      title: 'Unauthorized',
      detail: 'Identifier is replayed, unknown, or failed cryptographic verification.',
      retryable: false,
    },
    403: {
      type: 'urn:x-sysruna:problem:policy-denied',
      title: 'Forbidden',
      detail: 'Access denied by AuthZEN policy guard.',
      retryable: false,
    },
    404: {
      type: 'urn:x-sysruna:problem:not-found',
      title: 'Not Found',
      detail: 'Requested gateway endpoint does not exist.',
      retryable: false,
    },
    409: {
      type: 'urn:x-sysruna:problem:conflict',
      title: 'Conflict',
      detail: 'Session or registration key already exists.',
      retryable: false,
    },
    413: {
      type: 'urn:x-sysruna:problem:payload-too-large',
      title: 'Payload Too Large',
      detail: 'Request body exceeds 64 KB gateway limit.',
      retryable: false,
    },
    422: {
      type: 'urn:x-sysruna:problem:window-out-of-sync',
      title: 'Unprocessable Entity',
      detail: 'Time bucket, counter, or idempotency fingerprint mismatch.',
      resync_url: '/v1/resync',
      retryable: false,
    },
    429: {
      type: 'urn:x-sysruna:problem:rate-limit-exceeded',
      title: 'Too Many Requests',
      detail: 'Gateway rate limit exceeded. Retry after backoff.',
      retryable: true,
    },
  };

  const entry = catalog[status] || {
    type: 'urn:x-sysruna:problem:invalid-request',
    title: 'Bad Request',
    detail: 'Request could not be processed.',
    retryable: status >= 500 || status === 429,
  };

  const body = {
    ...entry,
    ...(detailOverride ? { detail: detailOverride } : {}),
    status,
    code,
    trace_id: crypto.randomUUID(),
  };
  if (instance) body.instance = instance;
  return body;
}
