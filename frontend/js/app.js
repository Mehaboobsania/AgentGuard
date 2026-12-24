/**
 * AgentGuard Console entry point: hash router, application shell, WebSocket
 * wiring and session lifecycle. No dependencies, no build step.
 */
import { api } from './api.js';
import {
  confirmDialog, debounce, h, icon, loadingBlock, toast,
} from './ui.js';
import {
  connectWS, disconnectWS, loadMe, refreshStatus, scheduleCountRefresh, setUser, state, updateCounters, canApprove,
} from './store.js';
import * as loginView from './views/login.js';
import * as dashboardView from './views/dashboard.js';
import * as agentsView from './views/agents.js';
import * as policiesView from './views/policies.js';
import * as approvalsView from './views/approvals.js';
import * as activityView from './views/activity.js';
import * as auditView from './views/audit.js';
import * as alertsView from './views/alerts.js';
import * as sandboxView from './views/sandbox.js';
import * as customerView from './views/customer.js';
import * as settingsView from './views/settings.js';

const ROUTES = {
  login: { title: 'Sign in', view: null, public: true },
  customer: { title: 'Customer portal', view: customerView, public: true },
  dashboard: { title: 'Security overview', view: dashboardView },
  agents: { title: 'Agents', view: agentsView },
  policies: { title: 'Policies', view: policiesView },
  approvals: { title: 'Approvals', view: approvalsView },
  activity: { title: 'Action activity', view: activityView },
  audit: { title: 'Audit trail', view: auditView },
  threats: { title: 'Threat center', view: alertsView },
  sandbox: { title: 'AI Sandbox', view: sandboxView },
  settings: { title: 'Settings', view: settingsView },
};

const NAV = [
  { section: 'Monitor' },
  { route: 'dashboard', label: 'Overview', icon: 'dashboard' },
  { route: 'activity', label: 'Action activity', icon: 'history' },
  { route: 'threats', label: 'Threat center', icon: 'bell', counter: 'alerts' },
  { route: 'audit', label: 'Audit trail', icon: 'scroll' },
  { section: 'Control' },
  { route: 'approvals', label: 'Approvals', icon: 'checkSquare', counter: 'pending' },
  { route: 'agents', label: 'Agents', icon: 'agents' },
  { route: 'policies', label: 'Policies', icon: 'sliders' },
  { route: 'sandbox', label: 'AI Sandbox', icon: 'flask' },
  { section: 'Explore' },
  { route: 'customer', label: 'Customer portal', icon: 'message' },
  { route: 'settings', label: 'Settings', icon: 'gear' },
];

const appEl = document.getElementById('app');
let pendingHash = null;
let currentCleanup = null;

const ctx = {
  params: {},
  navigate,
  get user() { return state.user; },
  onLogin(user) {
    setUser(user);
    connectWS();
    refreshStatus().then((status) => updateCounters(status)).catch(() => {});
    const target = pendingHash && pendingHash !== '#/login' ? pendingHash : '#/dashboard';
    pendingHash = null;
    navigate(target);
  },
};

function parseHash() {
  const raw = (window.location.hash || '').replace(/^#\/?/, '');
  const parts = raw.split('/').filter(Boolean).map((part) => {
    try { return decodeURIComponent(part); } catch (err) { return part; }
  });
  const name = parts[0] || (state.user ? 'dashboard' : 'login');
  const params = {};
  if (name === 'agents' && parts[1]) params.id = parts[1];
  return { name, params, hash: window.location.hash || '' };
}

function navigate(hash) {
  const target = hash.startsWith('#') ? hash : `#${hash.startsWith('/') ? '' : '/'}${hash}`;
  if (window.location.hash === target) {
    renderRoute();
  } else {
    window.location.hash = target;
  }
}

function runCleanup() {
  if (typeof currentCleanup === 'function') {
    try { currentCleanup(); } catch (err) { /* ignore */ }
  }
  currentCleanup = null;
}

/* ------------------------------------------------------------------- shell */
function buildSidebar(activeRoute) {
  const sidebar = h('aside', { class: 'sidebar', id: 'sidebar', 'aria-label': 'Primary navigation' });
  const brand = h('a', { class: 'brand', href: '#/dashboard' });
  brand.innerHTML = `<img class="brand-mark" src="/favicon.svg" alt=""><div><div class="brand-name">AgentGuard</div><div class="brand-sub">AI Security Gateway</div></div>`;

  const nav = h('nav', { class: 'nav' });
  for (const item of NAV) {
    if (item.section) {
      nav.append(h('div', { class: 'nav-section' }, item.section));
      continue;
    }
    const link = h('a', { class: `nav-item ${activeRoute === item.route ? 'active' : ''}`, href: `#/${item.route}` });
    link.innerHTML = `${icon(item.icon, 18)}<span>${item.label}</span>${item.counter === 'pending' ? '<span class="nav-count hidden" id="count-pending">0</span>' : ''}${item.counter === 'alerts' ? '<span class="nav-count hidden" id="count-alerts">0</span>' : ''}`;
    nav.append(link);
  }

  const user = state.user || {};
  const initials = String(user.name || '?').split(/\s+/).map((part) => part[0]).slice(0, 2).join('').toUpperCase();
  const foot = h('div', { class: 'sidebar-foot' });
  foot.innerHTML = `<div class="user-chip"><div class="avatar">${initials}</div><div class="user-meta"><div class="user-name">${user.name || ''}</div><div class="user-role">${user.role || ''}</div></div></div>`;
  const logout = h('button', { class: 'btn btn-ghost btn-sm btn-block', type: 'button' });
  logout.innerHTML = `${icon('logout', 14)} Sign out`;
  logout.addEventListener('click', async () => {
    try { await api('/auth/logout', { method: 'POST', silent401: true }); } catch (err) { /* ignore */ }
    setUser(null);
    disconnectWS();
    toast('Signed out', 'info', 2000);
    pendingHash = null;
    navigate('#/login');
  });
  foot.append(logout);

  sidebar.append(brand, nav, foot);
  return sidebar;
}

function buildTopbar(title) {
  const bar = h('header', { class: 'topbar' });
  const menu = h('button', { class: 'btn btn-ghost btn-icon menu-toggle', type: 'button', 'aria-label': 'Toggle navigation' });
  menu.innerHTML = icon('menu', 18);
  menu.addEventListener('click', () => document.getElementById('sidebar')?.classList.toggle('open'));
  const titleWrap = h('div');
  titleWrap.innerHTML = `<div class="topbar-title">${escapeTitle(title)}</div>`;
  const spacer = h('div', { class: 'topbar-spacer' });

  const right = h('div', { class: 'row-wrap' });
  if (state.user?.role === 'admin') {
    const killBtn = h('button', { class: 'btn btn-sm', type: 'button', id: 'kill-switch-btn' });
    killBtn.addEventListener('click', onToggleKillSwitch);
    right.append(killBtn);
  }
  const pill = h('div', { class: 'ws-pill', title: 'Live console updates over an authenticated WebSocket' });
  pill.innerHTML = `<span class="ws-dot" id="ws-dot"></span><span class="ws-label" id="ws-label">${state.wsConnected ? 'Live' : 'Connecting'}</span>`;
  right.append(pill);
  bar.append(menu, titleWrap, spacer, right);
  return bar;
}

function escapeTitle(text) {
  return String(text || '').replace(/[&<>"']/g, (ch) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[ch]));
}

function paintKillSwitchButton() {
  const btn = document.getElementById('kill-switch-btn');
  if (!btn) return;
  const active = Boolean(state.status?.kill_switch_active);
  btn.className = `btn btn-sm ${active ? 'btn-danger' : 'btn-ghost'}`;
  btn.innerHTML = `${icon(active ? 'ban' : 'zap', 14)} <span>Kill switch: ${active ? 'ON' : 'OFF'}</span>`;
}

async function onToggleKillSwitch() {
  const active = Boolean(state.status?.kill_switch_active);
  const enable = !active;
  const ok = await confirmDialog({
    title: enable ? 'Engage global kill switch?' : 'Release global kill switch?',
    message: enable
      ? 'Every autonomous agent action will be denied immediately at the policy stage, across all agents. Pending approvals cannot execute while the switch is active.'
      : 'Gateway policy evaluation resumes for all agents. Denied actions remain blocked by their policies and the decision is recorded in the audit chain.',
    confirmLabel: enable ? 'Engage kill switch' : 'Release kill switch',
    tone: enable ? 'danger' : 'primary',
  });
  if (!ok) return;
  const btn = document.getElementById('kill-switch-btn');
  if (btn) btn.disabled = true;
  try {
    await api('/system/kill-switch', { method: 'POST', body: { enabled: enable } });
    toast(`Global kill switch ${enable ? 'engaged' : 'released'}`, enable ? 'warning' : 'success');
    await refreshStatus();
    paintKillSwitchButton();
  } catch (err) {
    toast(err.message, 'error');
  } finally {
    if (btn) btn.disabled = false;
  }
}

function renderShell(routeName, params) {
  runCleanup();
  const meta = ROUTES[routeName];
  const shell = h('div', { class: 'app-shell' });
  const sidebar = buildSidebar(routeName);
  const main = h('main', { class: 'main' });
  const topbar = buildTopbar(meta.title);
  const viewRoot = h('div', { class: 'content', id: 'view-root' });
  main.append(topbar, viewRoot);
  shell.append(sidebar, main);

  // Close the mobile drawer whenever a nav link is used.
  sidebar.addEventListener('click', (event) => {
    if (event.target.closest('a')) sidebar.classList.remove('open');
  });

  appEl.replaceChildren(shell);
  paintKillSwitchButton();
  updateCounters(state.status);

  ctx.params = params || {};
  meta.view.render(viewRoot, ctx);

  // Track when the view root is replaced so views can stop polling timers.
  const observer = new MutationObserver(() => {
    if (!document.body.contains(viewRoot)) {
      viewRoot.dispatchEvent(new CustomEvent('ag:root-detached'));
      observer.disconnect();
    }
  });
  observer.observe(appEl, { childList: true, subtree: true });
  currentCleanup = () => { viewRoot.dispatchEvent(new CustomEvent('ag:root-detached')); observer.disconnect(); };
}

function renderPublicCustomer() {
  runCleanup();
  const shell = h('div', { class: 'main' });
  const bar = h('header', { class: 'topbar' });
  bar.innerHTML = `<a class="brand brand-inline" href="#/login"><img class="brand-mark" src="/favicon.svg" alt=""><div><div class="brand-name">AgentGuard</div><div class="brand-sub">Customer portal</div></div></a><div class="topbar-spacer"></div>`;
  const signIn = h('a', { class: 'btn btn-ghost btn-sm', href: '#/login' });
  signIn.innerHTML = `${icon('lock', 14)} Operator sign in`;
  bar.append(signIn);
  const viewRoot = h('div', { class: 'content', id: 'view-root' });
  shell.append(bar, viewRoot);
  appEl.replaceChildren(shell);
  ctx.params = {};
  customerView.render(viewRoot, ctx);
  const observer = new MutationObserver(() => {
    if (!document.body.contains(viewRoot)) {
      viewRoot.dispatchEvent(new CustomEvent('ag:root-detached'));
      observer.disconnect();
    }
  });
  observer.observe(appEl, { childList: true, subtree: true });
  currentCleanup = () => { viewRoot.dispatchEvent(new CustomEvent('ag:root-detached')); observer.disconnect(); };
}

/* ------------------------------------------------------------------ router */
function closeOpenModals() {
  if (document.querySelector('.modal-backdrop')) {
    document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape' }));
  }
}

function renderRoute() {
  closeOpenModals();
  const { name, params, hash } = parseHash();

  if (name === 'login' || !ROUTES[name]) {
    if (state.user && name === 'login') { navigate('#/dashboard'); return; }
    if (!ROUTES[name]) {
      if (!state.user) { pendingHash = '#/dashboard'; navigate('#/login'); return; }
      navigate('#/dashboard');
      return;
    }
    runCleanup();
    loginView.render(appEl, ctx);
    document.title = 'Sign in - AgentGuard Console';
    return;
  }

  if (name === 'customer') {
    const meta = ROUTES.customer;
    if (state.user) {
      renderShell('customer', params);
    } else {
      renderPublicCustomer();
    }
    document.title = `${meta.title} - AgentGuard`;
    return;
  }

  if (!state.user) {
    pendingHash = hash || '#/dashboard';
    navigate('#/login');
    return;
  }

  renderShell(name, params);
  document.title = `${ROUTES[name].title} - AgentGuard Console`;
}

/* ------------------------------------------------------------------ events */
const onWsMessage = debounce((event) => {
  const message = event.detail || {};
  if (message.event_type === 'kill_switch_changed') {
    if (state.status) state.status.kill_switch_active = Boolean(message.enabled);
    paintKillSwitchButton();
  }
  if (message.event_type === 'security_alert') {
    toast(`Security alert: ${message.title || message.severity || 'gateway event'}`, 'error', 5000);
  } else if (message.event_type === 'action_blocked') {
    toast(`Blocked: ${message.agent_name || 'agent'} -> ${message.tool || 'tool'}`, 'warning', 3500);
  }
}, 120);

window.addEventListener('ag:ws', onWsMessage);

window.addEventListener('ag:unauthorized', () => {
  if (!state.user && (window.location.hash || '').startsWith('#/login')) return;
  if (!state.user && (window.location.hash || '').startsWith('#/customer')) return;
  const wasSignedIn = Boolean(state.user);
  setUser(null);
  disconnectWS();
  if (wasSignedIn) {
    toast('Your session has expired. Please sign in again.', 'warning');
    navigate('#/login');
  } else if (!(window.location.hash || '').startsWith('#/customer')) {
    navigate('#/login');
  }
});

window.addEventListener('hashchange', renderRoute);

async function boot() {
  appEl.innerHTML = `<div class="loading-block boot-loading"><span class="spinner lg"></span><span>Starting AgentGuard Console...</span></div>`;
  await loadMe();
  if (state.user) {
    connectWS();
    refreshStatus().then((status) => updateCounters(status)).catch(() => {});
  }
  renderRoute();
  scheduleCountRefresh();
}

boot();
