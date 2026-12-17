const UFQ_REGEX = /ufq1_[A-Za-z0-9_-]{27}/;

/**
 * Channel-Agnostic Plaintext Ingress (SPA) extractor.
 * Extracts `ufq1_...` from URL query, JSON body, form-urlencoded body, or filename
 * WITHOUT mutating the original payload.
 */
export function extractUfqId({ url = '', headers = {}, contentType = '', rawBody = '' }) {
  // 1. URL query parameters
  if (url.includes('?')) {
    const query = url.slice(url.indexOf('?') + 1);
    const params = new URLSearchParams(query);
    if (params.has('ufq_id')) {
      const m = params.get('ufq_id')?.match(UFQ_REGEX);
      if (m) return { id: m[0], channel: 'query' };
    }
    for (const val of params.values()) {
      const m = val.match(UFQ_REGEX);
      if (m) return { id: m[0], channel: 'query' };
    }
  }

  // 2. Filename headers (X-UFQ-Filename / Content-Disposition)
  const fnameHeader = headers['x-ufq-filename'] || headers['content-disposition'] || '';
  if (fnameHeader) {
    const m = String(fnameHeader).match(UFQ_REGEX);
    if (m) return { id: m[0], channel: 'filename' };
  }

  // 3. JSON body (read-only parse; rawBody untouched)
  const ct = String(contentType || headers['content-type'] || '').toLowerCase();
  if (rawBody && ct.includes('application/json')) {
    try {
      const parsed = JSON.parse(rawBody);
      if (typeof parsed?.ufq_id === 'string') {
        const m = parsed.ufq_id.match(UFQ_REGEX);
        if (m) return { id: m[0], channel: 'json' };
      }
      const m = rawBody.match(UFQ_REGEX);
      if (m) return { id: m[0], channel: 'json' };
    } catch {
      // Ignore malformed JSON
    }
  }

  // 4. Form-urlencoded body
  if (rawBody && ct.includes('application/x-www-form-urlencoded')) {
    const params = new URLSearchParams(rawBody);
    for (const val of params.values()) {
      const m = val.match(UFQ_REGEX);
      if (m) return { id: m[0], channel: 'form' };
    }
  }

  return null;
}
