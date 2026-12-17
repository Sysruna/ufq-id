const UFQ_REGEX = /ufq1_[A-Za-z0-9_-]{27}/;

/**
 * Channel-Agnostic Plaintext Ingress (SPA) extractor.
 * Extracts `ufq1_...` from header, URL query, filename, JSON body, or form-urlencoded body
 * WITHOUT mutating the original payload.
 */
export function extractUfqId({ url = '', headers = {}, contentType = '', rawBody = '' }) {
  // 0. Explicit header (X-UFQ-ID)
  const hId = headers['x-ufq-id'];
  if (hId) {
    const m = String(hId).match(UFQ_REGEX);
    if (m) return { id: m[0], channel: 'header' };
  }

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

/**
 * Extracts session ID from custom header (X-UFQ-Session), URL query (?ufq_session=...),
 * JSON body (`session_id` / `ufq_session`), or HTML form (`ufq_session`).
 * Enables browser-only agents that cannot set custom HTTP headers.
 */
export function extractSessionId({ url = '', headers = {}, contentType = '', rawBody = '' }) {
  const fromHeader = headers['x-ufq-session'];
  if (fromHeader && String(fromHeader).trim()) {
    return String(fromHeader).trim();
  }

  if (url.includes('?')) {
    const params = new URLSearchParams(url.slice(url.indexOf('?') + 1));
    const qVal = params.get('ufq_session') || params.get('session_id');
    if (qVal && qVal.trim()) return qVal.trim();
  }

  const ct = String(contentType || headers['content-type'] || '').toLowerCase();
  if (rawBody && ct.includes('application/x-www-form-urlencoded')) {
    const params = new URLSearchParams(rawBody);
    const fVal = params.get('ufq_session') || params.get('session_id');
    if (fVal && fVal.trim()) return fVal.trim();
  }

  if (rawBody && ct.includes('application/json')) {
    try {
      const parsed = JSON.parse(rawBody);
      const jVal = parsed?.session_id || parsed?.ufq_session;
      if (typeof jVal === 'string' && jVal.trim()) return jVal.trim();
    } catch {
      // Ignore malformed JSON
    }
  }

  return '';
}
