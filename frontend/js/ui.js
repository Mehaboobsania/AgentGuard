/**
 * Shared UI helpers: safe DOM construction, icons, badges, formatting,
 * toasts, modals and confirmation dialogs. No inline event handlers or
 * inline styles are emitted, so the strict CSP stays intact.
 */

const SVG_NS = 'http://www.w3.org/2000/svg';

export function escapeHtml(value) {
  if (value === null || value === undefined) return '';
  return String(value)
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

/** Create an element: h('div', {class: 'x', dataset: {id: 1}}, child, 'text') */
export function h(tag, attrs = {}, ...children) {
  const el = document.createElement(tag);
  for (const [key, value] of Object.entries(attrs || {})) {
    if (value === undefined || value === null || value === false) continue;
    if (key === 'class') el.className = value;
    else if (key === 'text') el.textContent = value;
    else if (key === 'html') el.innerHTML = value;
    else if (key === 'dataset') Object.assign(el.dataset, value);
    else if (key.startsWith('on') && typeof value === 'function') el.addEventListener(key.slice(2).toLowerCase(), value);
    else if (key === 'checked' || key === 'disabled' || key === 'selected' || key === 'readOnly') el[key] = Boolean(value);
    else if (key === 'value') el.value = value;
    else if (value === true) el.setAttribute(key, '');
    else el.setAttribute(key, String(value));
  }
  for (const child of children.flat()) {
    if (child === null || child === undefined || child === false) continue;
    el.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
  return el;
}

export function clear(el) {
  while (el.firstChild) el.removeChild(el.firstChild);
  return el;
}

export function svgEl(tag, attrs = {}) {
  const el = document.createElementNS(SVG_NS, tag);
  for (const [key, value] of Object.entries(attrs)) {
    if (value === undefined || value === null) continue;
    el.setAttribute(key, String(value));
  }
  return el;
}

/* ------------------------------------------------------------------ icons */
const ICON_PATHS = {
  dashboard: 'M3 3h7v7H3zM14 3h7v4h-7zM14 11h7v10h-7zM3 14h7v7H3z',
  agents: 'M12 8V4H8M4 8h16v12H4zM9 12h.01M15 12h.01M9 16h6',
  shield: 'M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z',
  shieldCheck: 'M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10zM9 12l2 2 4-4',
  sliders: 'M4 21v-7M4 10V3M12 21v-9M12 8V3M20 21v-5M20 12V3M2 14h4M10 8h4M18 16h4',
  checkSquare: 'M9 11l3 3L22 4M21 12v7a2 2 0 01-2 2H5a2 2 0 01-2-2V5a2 2 0 012-2h11',
  activity: 'M22 12h-4l-3 9L9 3l-3 9H2',
  scroll: 'M8 21h12a2 2 0 002-2v-2H10v2a2 2 0 11-4 0V5a2 2 0 10-4 0v3h4M19 17V5a2 2 0 00-2-2H4M15 7h4M15 11h4',
  bell: 'M18 8A6 6 0 006 8c0 7-3 9-3 9h18s-3-2-3-9M13.73 21a2 2 0 01-3.46 0',
  flask: 'M9 3h6M10 3v6l-5.5 9.5A2 2 0 006.2 21h11.6a2 2 0 001.7-2.5L14 9V3M8.5 15h7',
  message: 'M21 15a2 2 0 01-2 2H7l-4 4V5a2 2 0 012-2h14a2 2 0 012 2z',
  gear: 'M12 15a3 3 0 100-6 3 3 0 000 6zM19.4 15a1.65 1.65 0 00.33 1.82l.06.06a2 2 0 11-2.83 2.83l-.06-.06a1.65 1.65 0 00-1.82-.33 1.65 1.65 0 00-1 1.51V21a2 2 0 11-4 0v-.09A1.65 1.65 0 008 19.4a1.65 1.65 0 00-1.82.33l-.06.06a2 2 0 11-2.83-2.83l.06-.06a1.65 1.65 0 00.33-1.82 1.65 1.65 0 00-1.51-1H2a2 2 0 110-4h.09A1.65 1.65 0 004.6 8a1.65 1.65 0 00-.33-1.82l-.06-.06a2 2 0 112.83-2.83l.06.06a1.65 1.65 0 001.82.33H9a1.65 1.65 0 001-1.51V2a2 2 0 114 0v.09a1.65 1.65 0 001 1.51 1.65 1.65 0 001.82-.33l.06-.06a2 2 0 112.83 2.83l-.06.06a1.65 1.65 0 00-.33 1.82V9a1.65 1.65 0 001.51 1H22a2 2 0 110 4h-.09a1.65 1.65 0 00-1.51 1z',
  logout: 'M9 21H5a2 2 0 01-2-2V5a2 2 0 012-2h4M16 17l5-5-5-5M21 12H9',
  menu: 'M3 12h18M3 6h18M3 18h18',
  x: 'M18 6L6 18M6 6l12 12',
  refresh: 'M23 4v6h-6M1 20v-6h6M3.51 9a9 9 0 0114.85-3.36L23 10M1 14l4.64 4.36A9 9 0 0020.49 15',
  plus: 'M12 5v14M5 12h14',
  play: 'M5 3l14 9-14 9z',
  search: 'M11 19a8 8 0 100-16 8 8 0 000 16zM21 21l-4.35-4.35',
  alert: 'M10.29 3.86L1.82 18a2 2 0 001.71 3h16.94a2 2 0 001.71-3L13.71 3.86a2 2 0 00-3.42 0zM12 9v4M12 17h.01',
  lock: 'M5 11h14v10H5zM8 11V7a4 4 0 018 0v4',
  unlocked: 'M5 11h14v10H5zM8 11V7a4 4 0 017.5-2',
  key: 'M21 2l-2 2m-7.61 7.61a5.5 5.5 0 11-7.778 7.778 5.5 5.5 0 017.777-7.777zm0 0L15.5 7.5m0 0l3 3L22 7l-3-3m-3.5 3.5L19 4',
  clock: 'M12 22a10 10 0 100-20 10 10 0 000 20zM12 6v6l4 2',
  copy: 'M9 9h13v13H9zM5 15H4a2 2 0 01-2-2V4a2 2 0 012-2h9a2 2 0 012 2v1',
  download: 'M21 15v4a2 2 0 01-2 2H5a2 2 0 01-2-2v-4M7 10l5 5 5-5M12 15V3',
  trash: 'M3 6h18M8 6V4a2 2 0 012-2h4a2 2 0 012 2v2M19 6l-1 14a2 2 0 01-2 2H8a2 2 0 01-2-2L5 6M10 11v6M14 11v6',
  edit: 'M11 4H4a2 2 0 00-2 2v14a2 2 0 002 2h14a2 2 0 002-2v-7M18.5 2.5a2.121 2.121 0 013 3L12 15l-4 1 1-4 9.5-9.5z',
  check: 'M20 6L9 17l-5-5',
  zap: 'M13 2L3 14h9l-1 8 10-12h-9l1-8z',
  send: 'M22 2L11 13M22 2l-7 20-4-9-9-4 20-7z',
  eye: 'M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8zM12 15a3 3 0 100-6 3 3 0 000 6z',
  down: 'M6 9l6 6 6-6',
  right: 'M9 18l6-6-6-6',
  terminal: 'M4 17l6-6-6-6M12 19h8',
  server: 'M2 4h20v7H2zM2 13h20v7H2zM6 7.5h.01M6 16.5h.01',
  user: 'M20 21v-2a4 4 0 00-4-4H8a4 4 0 00-4 4v2M12 11a4 4 0 100-8 4 4 0 000 8z',
  send2: 'M22 2L11 13M22 2l-7 20-4-9-9-4 20-7z',
  ban: 'M12 22a10 10 0 100-20 10 10 0 000 20zM4.93 4.93l14.14 14.14',
  history: 'M3 3v5h5M3.05 13A9 9 0 106 5.3L3 8M12 7v5l4 2',
};

export function icon(name, size = 18, strokeWidth = 2) {
  const paths = ICON_PATHS[name] || ICON_PATHS.shield;
  return `<svg xmlns="${SVG_NS}" width="${size}" height="${size}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="${strokeWidth}" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${paths.split('M').filter(Boolean).map((d) => `<path d="M${d}"/>`).join('')}</svg>`;
}

export function iconEl(name, size = 18) {
  const span = document.createElement('span');
  span.innerHTML = icon(name, size);
  return span.firstElementChild;
}

/* ------------------------------------------------------------- formatting */
export function fmtTime(value) {
  if (!value) return '--';
  const date = parseDate(value);
  if (!date) return String(value);
  return date.toLocaleString(undefined, { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit' });
}

export function fmtShortTime(value) {
  if (!value) return '--';
  const date = parseDate(value);
  if (!date) return String(value);
  return date.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit', second: '2-digit' });
}

export function fmtDate(value) {
  if (!value) return '--';
  const date = parseDate(value);
  if (!date) return String(value);
  return date.toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' });
}

export function parseDate(value) {
  if (!value) return null;
  if (value instanceof Date) return value;
  let text = String(value);
  // Backend naive timestamps are UTC.
  if (/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?$/.test(text)) text += 'Z';
  const date = new Date(text);
  return Number.isNaN(date.getTime()) ? null : date;
}

export function timeAgo(value) {
  const date = parseDate(value);
  if (!date) return '--';
  const seconds = Math.round((Date.now() - date.getTime()) / 1000);
  if (seconds < 5) return 'just now';
  if (seconds < 60) return `${seconds}s ago`;
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return `${minutes}m ago`;
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return `${hours}h ago`;
  const days = Math.floor(hours / 24);
  if (days < 30) return `${days}d ago`;
  return fmtDate(value);
}

export function fmtMoney(value) {
  const num = Number(value);
  if (!Number.isFinite(num)) return String(value ?? '--');
  return `\u20b9${num.toLocaleString('en-IN', { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`;
}

export function fmtNumber(value) {
  const num = Number(value);
  return Number.isFinite(num) ? num.toLocaleString() : String(value ?? '');
}

export function titleCase(value) {
  return String(value ?? '').toLowerCase().replace(/(^|[\s_-])([a-z])/g, (m, sep, ch) => `${sep === '_' ? ' ' : sep}${ch.toUpperCase()}`).trim();
}

export function shortHash(value, len = 12) {
  if (!value) return '--';
  return value.length > len ? `${value.slice(0, len)}\u2026` : value;
}

export function pretty(value) {
  if (value === undefined) return '';
  try {
    return JSON.stringify(value, null, 2);
  } catch (err) {
    return String(value);
  }
}

export function humanizeKey(key) {
  return String(key).replaceAll('_', ' ').replace(/\b\w/g, (c) => c.toUpperCase());
}

/* ----------------------------------------------------------------- badges */
const DECISION_TONES = { ALLOW: 'green', DENY: 'red', REQUIRE_APPROVAL: 'amber' };
const STATUS_TONES = {
  EXECUTED: 'green', BLOCKED: 'red', PENDING_APPROVAL: 'amber', WAITING_APPROVAL: 'amber',
  DENIED: 'red', EXPIRED: 'neutral', FAILED: 'red', RECEIVED: 'blue',
  ACTIVE: 'green', DISABLED: 'amber', REVOKED: 'red',
  PENDING: 'amber', APPROVED: 'green', CONSUMED: 'cyan', REJECTED: 'red',
  OPEN: 'red', ACKNOWLEDGED: 'green',
  LOW: 'blue', MEDIUM: 'amber', HIGH: 'red', CRITICAL: 'solid-red',
};
const ROLE_TONES = { admin: 'violet', approver: 'blue', auditor: 'cyan' };

export function badge(text, tone = '') {
  return `<span class="badge ${tone}">${escapeHtml(text)}</span>`;
}

export function decisionBadge(decision) {
  if (!decision) return badge('--');
  return badge(String(decision).replaceAll('_', ' '), DECISION_TONES[decision] || '');
}

export function statusBadge(status) {
  if (!status) return badge('--');
  return badge(String(status).replaceAll('_', ' '), STATUS_TONES[String(status).toUpperCase()] || '');
}

export function riskBadge(level) {
  if (!level) return badge('--');
  return badge(String(level), STATUS_TONES[String(level).toUpperCase()] || '');
}

export function roleBadge(role) {
  return badge(titleCase(role), ROLE_TONES[role] || '');
}

export function severityBadge(level) {
  return riskBadge(level);
}

/* ------------------------------------------------------------------ toasts */
export function toast(message, tone = 'info', timeout = 4200) {
  const stack = document.getElementById('toasts');
  if (!stack) return;
  const node = document.createElement('div');
  node.className = `toast ${tone}`;
  node.textContent = message;
  stack.appendChild(node);
  setTimeout(() => {
    node.style.opacity = '0';
    setTimeout(() => node.remove(), 200);
  }, timeout);
}

/* ------------------------------------------------------------------ modals */
let openModalCount = 0;

export function openModal({ title, content, size = '', footer = [], onClose = null, closeOnBackdrop = true }) {
  const backdrop = document.createElement('div');
  backdrop.className = 'modal-backdrop';
  const modal = document.createElement('div');
  modal.className = `modal ${size}`.trim();
  modal.setAttribute('role', 'dialog');
  modal.setAttribute('aria-modal', 'true');
  modal.setAttribute('aria-label', title || 'Dialog');

  const head = document.createElement('div');
  head.className = 'modal-head';
  const titleEl = document.createElement('div');
  titleEl.className = 'modal-title';
  titleEl.textContent = title || '';
  const closeBtn = document.createElement('button');
  closeBtn.className = 'modal-close';
  closeBtn.type = 'button';
  closeBtn.setAttribute('aria-label', 'Close dialog');
  closeBtn.innerHTML = icon('x', 18);
  closeBtn.addEventListener('click', () => close());
  head.append(titleEl, closeBtn);

  const body = document.createElement('div');
  body.className = 'modal-body';
  if (content instanceof Node) body.appendChild(content);
  else body.innerHTML = content || '';

  modal.append(head, body);

  if (footer && footer.length) {
    const foot = document.createElement('div');
    foot.className = 'modal-foot';
    for (const item of footer) foot.appendChild(item instanceof Node ? item : document.createTextNode(String(item)));
    modal.appendChild(foot);
  }

  let closed = false;
  function onKey(event) {
    if (event.key === 'Escape') close();
  }
  function close() {
    if (closed) return;
    closed = true;
    document.removeEventListener('keydown', onKey);
    backdrop.remove();
    openModalCount = Math.max(0, openModalCount - 1);
    if (onClose) onClose();
  }
  backdrop.addEventListener('mousedown', (event) => {
    if (closeOnBackdrop && event.target === backdrop) close();
  });
  document.addEventListener('keydown', onKey);

  backdrop.appendChild(modal);
  document.body.appendChild(backdrop);
  openModalCount += 1;
  const focusable = modal.querySelector('input, select, textarea, button:not(.modal-close)');
  if (focusable) setTimeout(() => focusable.focus(), 30);
  return { close, modal, body, titleEl };
}

export function confirmDialog({ title, message, confirmLabel = 'Confirm', tone = 'danger' }) {
  return new Promise((resolve) => {
    let settled = false;
    const finish = (value) => {
      if (settled) return;
      settled = true;
      dialog.close();
      resolve(value);
    };
    const cancel = h('button', { class: 'btn btn-ghost', type: 'button', onclick: () => finish(false) }, 'Cancel');
    const ok = h('button', { class: `btn ${tone === 'danger' ? 'btn-danger' : 'btn-primary'}`, type: 'button', onclick: () => finish(true) }, confirmLabel);
    const content = h('div', { class: 'stack' }, h('p', { class: 'text-2' }, message || ''));
    const dialog = openModal({ title, content, footer: [cancel, ok], onClose: () => { if (!settled) { settled = true; resolve(false); } } });
  });
}

export async function copyText(text, label = 'Copied to clipboard') {
  try {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(text);
    } else {
      const area = document.createElement('textarea');
      area.value = text;
      area.setAttribute('readonly', '');
      area.className = 'hidden';
      document.body.appendChild(area);
      area.select();
      document.execCommand('copy');
      area.remove();
    }
    toast(label, 'success', 2200);
  } catch (err) {
    toast('Could not copy to clipboard', 'error');
  }
}

export function loadingBlock(label = 'Loading...') {
  return `<div class="loading-block"><span class="spinner lg"></span><span>${escapeHtml(label)}</span></div>`;
}

export function emptyState(title, desc = '', iconName = 'shield') {
  return `<div class="empty"><div class="empty-icon">${icon(iconName, 20)}</div><div class="empty-title">${escapeHtml(title)}</div>${desc ? `<div class="empty-desc">${escapeHtml(desc)}</div>` : ''}</div>`;
}

/** Minimal, XSS-safe markdown rendering for assistant chat replies. */
export function renderMarkdown(text) {
  const lines = String(text || '').split('\n');
  let html = '';
  let inList = false;
  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line) {
      if (inList) { html += '</ul>'; inList = false; }
      continue;
    }
    let content = escapeHtml(line)
      .replace(/\*\*(.+?)\*\*/g, '<strong>$1</strong>')
      .replace(/\*(.+?)\*/g, '<em>$1</em>')
      .replace(/`([^`]+)`/g, '<code>$1</code>');
    if (/^[-*]\s+/.test(line)) {
      if (!inList) { html += '<ul>'; inList = true; }
      html += `<li>${content.replace(/^[-*]\s+/, '')}</li>`;
    } else {
      if (inList) { html += '</ul>'; inList = false; }
      html += `<p>${content}</p>`;
    }
  }
  if (inList) html += '</ul>';
  return html;
}

/** Attach a delegated click handler based on data-action attributes. */
export function delegate(root, selector, eventName, handler) {
  root.addEventListener(eventName, (event) => {
    const target = event.target.closest(selector);
    if (target && root.contains(target)) handler(event, target);
  });
}

/** Simple debounce used for live refresh triggers. */
export function debounce(fn, wait = 250) {
  let timer = null;
  return (...args) => {
    clearTimeout(timer);
    timer = setTimeout(() => fn(...args), wait);
  };
}

/** Re-render helper for views: calls refresh() on matching WS events or timer. */
export function bindRefresh(root, refresh, events = ['gateway_action', 'approval_created', 'approval_approved', 'approval_denied', 'alert_created', 'kill_switch_changed', 'agent_updated', 'policy_created', 'policy_updated', 'policy_deleted', 'customer_chat_action'], intervalMs = 15000) {
  let disposed = false;
  const listener = debounce(() => { if (!disposed && document.body.contains(root)) refresh(); }, 300);
  window.addEventListener('ag:ws', listener);
  const timer = setInterval(() => { if (disposed || !document.body.contains(root)) { cleanup(); return; } refresh({ silent: true }); }, intervalMs);
  function cleanup() {
    disposed = true;
    window.removeEventListener('ag:ws', listener);
    clearInterval(timer);
  }
  return cleanup;
}
