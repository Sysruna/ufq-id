/**
 * RFC 9457 Problem Details builder.
 * Strictly prohibits including seeds, keys, or raw tokens in detail strings.
 */
export function buildProblem(status, code, instance = undefined) {
  const catalog = {
    401: {
      type: 'https://ufq-id.dev/problems/replay-or-invalid-signature',
      title: 'Unauthorized',
      detail: 'Identifier is replayed, unknown, or failed cryptographic verification.',
    },
    403: {
      type: 'https://ufq-id.dev/problems/policy-denied',
      title: 'Forbidden',
      detail: 'Access denied by AuthZEN policy guard.',
    },
    404: {
      type: 'https://ufq-id.dev/problems/not-found',
      title: 'Not Found',
      detail: 'Requested gateway endpoint does not exist.',
    },
    409: {
      type: 'https://ufq-id.dev/problems/k-init-already-claimed',
      title: 'Conflict',
      detail: 'Initial registration key has already been claimed.',
    },
    422: {
      type: 'https://ufq-id.dev/problems/window-out-of-sync',
      title: 'Unprocessable Entity',
      detail: 'Time bucket or monotonic counter drifted outside the allowed window.',
      resync_url: '/v1/resync',
    },
  };

  const entry = catalog[status] || {
    type: 'https://ufq-id.dev/problems/invalid-request',
    title: 'Bad Request',
    detail: 'Request could not be processed.',
  };

  const body = { ...entry, status, code };
  if (instance) body.instance = instance;
  return body;
}
