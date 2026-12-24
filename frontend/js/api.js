/**
 * Thin fetch wrapper around the AgentGuard HTTP API.
 * All endpoints live on the same origin; browser cookies authenticate operators.
 */

export class ApiError extends Error {
  constructor(message, status = 0, payload = null) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.payload = payload;
  }
}

const PUBLIC_PATHS = ['/auth/login', '/auth/logout', '/auth/me', '/chat/'];

function isPublicPath(path) {
  return PUBLIC_PATHS.some((prefix) => path === prefix || path.startsWith(prefix));
}

export function buildQuery(params = {}) {
  const qs = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value === undefined || value === null || value === '') continue;
    qs.set(key, String(value));
  }
  const text = qs.toString();
  return text ? `?${text}` : '';
}

function extractDetail(payload, fallback) {
  if (!payload) return fallback;
  if (typeof payload === 'string') return payload.slice(0, 400);
  if (typeof payload.detail === 'string') return payload.detail;
  if (Array.isArray(payload.detail)) {
    return payload.detail.map((item) => item?.msg || JSON.stringify(item)).join('; ').slice(0, 400);
  }
  if (Array.isArray(payload.errors) && payload.errors.length) {
    return payload.errors.map((item) => item.msg || '').filter(Boolean).join('; ') || fallback;
  }
  return fallback;
}

export async function api(path, { method = 'GET', body, headers = {}, silent401 = false } = {}) {
  const options = { method, credentials: 'same-origin', headers: { Accept: 'application/json', ...headers } };
  if (body !== undefined) {
    options.headers['Content-Type'] = 'application/json';
    options.body = JSON.stringify(body);
  }
  let response;
  try {
    response = await fetch(path, options);
  } catch (err) {
    throw new ApiError('Network error - is the AgentGuard server reachable?', 0);
  }
  let payload = null;
  const contentType = response.headers.get('content-type') || '';
  if (contentType.includes('application/json')) {
    try {
      payload = await response.json();
    } catch (err) {
      payload = null;
    }
  } else if (response.status !== 204) {
    payload = await response.text();
  }
  if (!response.ok) {
    const detail = extractDetail(payload, response.statusText || 'Request failed');
    if (response.status === 401 && !silent401 && !isPublicPath(path)) {
      window.dispatchEvent(new CustomEvent('ag:unauthorized'));
    }
    const error = new ApiError(detail, response.status, payload);
    if (response.status === 429 && response.headers.get('retry-after')) {
      error.retryAfter = response.headers.get('retry-after');
    }
    throw error;
  }
  return payload;
}

export async function downloadFile(path, filename) {
  const response = await fetch(path, { credentials: 'same-origin' });
  if (!response.ok) {
    throw new ApiError(`Download failed (${response.status})`, response.status);
  }
  const blob = await response.blob();
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  setTimeout(() => URL.revokeObjectURL(url), 2000);
}
