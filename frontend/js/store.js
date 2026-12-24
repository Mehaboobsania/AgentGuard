/**
 * Client-side application state, role helpers, and the authenticated
 * WebSocket feed. No framework, no build step.
 */
import { api } from './api.js';

export const state = {
  user: null,
  status: null,
  agents: [],
  tools: [],
  ws: null,
  wsConnected: false,
  wsRetry: 0,
  wsTimer: null,
  heartbeat: null,
  lastEventAt: null,
};

export function role() {
  return state.user?.role || '';
}

export function isAdmin() { return role() === 'admin'; }
export function isApprover() { return role() === 'admin' || role() === 'approver'; }
export function isReader() { return Boolean(state.user); }

export function canManage() { return isAdmin(); }
export function canApprove() { return isApprover(); }
export function canRun() { return isApprover(); }

export async function loadMe() {
  try {
    const data = await api('/auth/me', { silent401: true });
    state.user = data.user;
    return state.user;
  } catch (err) {
    state.user = null;
    return null;
  }
}

export async function refreshStatus() {
  try {
    state.status = await api('/system/status');
  } catch (err) {
    // status is non-critical for rendering
  }
  return state.status;
}

export async function refreshAgents() {
  state.agents = await api('/agents');
  return state.agents;
}

export async function refreshTools() {
  state.tools = await api('/tools');
  return state.tools;
}

export function agentName(id) {
  if (!id) return '--';
  const found = state.agents.find((agent) => agent.id === id || agent.name === id);
  return found ? found.name : id;
}

/* ------------------------------------------------------------------ WebSocket */
function updateWsIndicator() {
  const dot = document.getElementById('ws-dot');
  const label = document.getElementById('ws-label');
  if (dot) {
    dot.classList.toggle('on', state.wsConnected);
    dot.classList.toggle('off', !state.wsConnected);
  }
  if (label) label.textContent = state.wsConnected ? 'Live' : 'Reconnecting';
}

export function connectWS() {
  disconnectWS();
  if (!state.user) return;
  const scheme = window.location.protocol === 'https:' ? 'wss' : 'ws';
  const url = `${scheme}://${window.location.host}/ws`;
  let socket;
  try {
    socket = new WebSocket(url);
  } catch (err) {
    scheduleReconnect();
    return;
  }
  state.ws = socket;
  socket.addEventListener('open', () => {
    state.wsConnected = true;
    state.wsRetry = 0;
    updateWsIndicator();
    state.heartbeat = setInterval(() => {
      if (socket.readyState === WebSocket.OPEN) socket.send('ping');
    }, 25000);
  });
  socket.addEventListener('message', (event) => {
    let message = null;
    try {
      message = JSON.parse(event.data);
    } catch (err) {
      return;
    }
    if (!message || message.event_type === 'pong') return;
    state.lastEventAt = Date.now();
    window.dispatchEvent(new CustomEvent('ag:ws', { detail: message }));
    if (message.event_type === 'connected') return;
    // Refresh sidebar counters on relevant events (debounced globally).
    scheduleCountRefresh();
  });
  socket.addEventListener('close', (event) => {
    state.wsConnected = false;
    state.ws = null;
    clearInterval(state.heartbeat);
    updateWsIndicator();
    if (event.code === 4401) {
      window.dispatchEvent(new CustomEvent('ag:unauthorized'));
      return;
    }
    if (state.user) scheduleReconnect();
  });
  socket.addEventListener('error', () => {
    try { socket.close(); } catch (err) { /* ignore */ }
  });
}

function scheduleReconnect() {
  clearTimeout(state.wsTimer);
  state.wsRetry = Math.min(state.wsRetry + 1, 6);
  const delay = Math.min(1000 * 2 ** (state.wsRetry - 1), 15000);
  state.wsTimer = setTimeout(() => {
    if (state.user && !state.wsConnected) connectWS();
  }, delay);
}

export function disconnectWS() {
  clearTimeout(state.wsTimer);
  clearInterval(state.heartbeat);
  if (state.ws) {
    const socket = state.ws;
    state.ws = null;
    socket.onclose = null;
    try { socket.close(); } catch (err) { /* ignore */ }
  }
  state.wsConnected = false;
  updateWsIndicator();
}

let countTimer = null;
export function scheduleCountRefresh() {
  clearTimeout(countTimer);
  countTimer = setTimeout(async () => {
    if (!state.user) return;
    try {
      const status = await api('/system/status', { silent401: true });
      state.status = status;
      updateCounters(status);
    } catch (err) { /* ignore */ }
  }, 400);
}

export function updateCounters(status) {
  const pending = document.getElementById('count-pending');
  const alerts = document.getElementById('count-alerts');
  if (pending) {
    const value = status?.total_pending || 0;
    pending.textContent = String(value);
    pending.classList.toggle('hidden', !value);
  }
  if (alerts) {
    const value = status?.alerts_open || 0;
    alerts.textContent = String(value);
    alerts.classList.toggle('hidden', !value);
  }
}

export function setUser(user) {
  state.user = user;
}
