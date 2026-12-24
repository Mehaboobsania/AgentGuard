/** Overview dashboard: KPIs, decision trend, risk and threat breakdowns, recent activity. */
import { api } from '../api.js';
import {
  badge, bindRefresh, clear, decisionBadge, escapeHtml, fmtTime, icon, loadingBlock, openModal,
  riskBadge, statusBadge, timeAgo, toast,
} from '../ui.js';
import { COLORS, applyBarWidths, donut, hbars, legend, paintSwatches, stackedBars } from '../charts.js';
import { actionDetailHtml, errorBanner, sectionTitle } from './shared.js';
import { isAdmin, refreshStatus, updateCounters } from '../store.js';

export function render(root, ctx) {
  root.innerHTML = `
    <div class="page-head">
      <div>
        <div class="page-title">Security overview</div>
        <div class="page-desc">Live posture of the AgentGuard enforcement point. Every number below is computed from persisted gateway decisions, alerts and audit events.</div>
      </div>
      <div class="row-wrap">
        <button class="btn btn-ghost" data-action="refresh">${icon('refresh', 15)} Refresh</button>
        <a class="btn btn-primary" href="#/sandbox">${icon('flask', 15)} Open AI Sandbox</a>
      </div>
    </div>
    <div id="dash-alerts"></div>
    <div class="grid grid-kpi mb-2" id="dash-kpis">${loadingBlock('Loading metrics...')}</div>
    <div class="grid grid-2-1 mb-2">
      <div class="panel">
        <div class="panel-head"><span class="panel-title">${icon('activity', 16)} Decisions - last 24 hours</span><span class="small muted" id="dash-trend-sub"></span></div>
        <div class="panel-body" id="dash-trend">${loadingBlock('Loading trend...')}</div>
      </div>
      <div class="panel">
        <div class="panel-head"><span class="panel-title">${icon('shield', 16)} Risk distribution</span></div>
        <div class="panel-body" id="dash-risk"></div>
      </div>
    </div>
    <div class="grid grid-3 mb-2">
      <div class="panel">
        <div class="panel-head"><span class="panel-title">${icon('terminal', 16)} Top tools</span></div>
        <div class="panel-body" id="dash-tools"></div>
      </div>
      <div class="panel">
        <div class="panel-head"><span class="panel-title">${icon('zap', 16)} Top threat indicators</span></div>
        <div class="panel-body" id="dash-threats"></div>
      </div>
      <div class="panel">
        <div class="panel-head"><span class="panel-title">${icon('bell', 16)} Open alerts by severity</span></div>
        <div class="panel-body" id="dash-alerts-sev"></div>
      </div>
    </div>
    <div class="grid grid-2-1">
      <div class="panel">
        <div class="panel-head"><span class="panel-title">${icon('history', 16)} Recent gateway activity</span><a class="small" href="#/activity">View all actions</a></div>
        <div class="panel-body flush" id="dash-recent">${loadingBlock('Loading activity...')}</div>
      </div>
      <div class="panel">
        <div class="panel-head"><span class="panel-title">${icon('checkSquare', 16)} Pending approvals</span><a class="small" href="#/approvals">Open queue</a></div>
        <div class="panel-body flush" id="dash-pending">${loadingBlock('Loading queue...')}</div>
      </div>
    </div>`;

  const kpisEl = root.querySelector('#dash-kpis');
  const alertsEl = root.querySelector('#dash-alerts');
  const trendEl = root.querySelector('#dash-trend');
  const riskEl = root.querySelector('#dash-risk');
  const toolsEl = root.querySelector('#dash-tools');
  const threatsEl = root.querySelector('#dash-threats');
  const sevEl = root.querySelector('#dash-alerts-sev');
  const recentEl = root.querySelector('#dash-recent');
  const pendingEl = root.querySelector('#dash-pending');
  const trendSub = root.querySelector('#dash-trend-sub');

  let loadedOnce = false;

  async function load({ silent = false } = {}) {
    if (!silent || !loadedOnce) {
      // keep previous content while silently refreshing
    }
    try {
      const [status, metrics, actions, pending] = await Promise.all([
        api('/system/status', { silent401: true }),
        api('/system/metrics', { silent401: true }),
        api('/actions?limit=8', { silent401: true }),
        api('/approvals?status=PENDING', { silent401: true }),
      ]);
      loadedOnce = true;
      updateCounters(status);
      renderBanners(alertsEl, status);
      renderKpis(kpisEl, status, metrics);
      renderTrend(trendEl, trendSub, metrics);
      renderRisk(riskEl, metrics);
      renderTools(toolsEl, metrics);
      renderThreats(threatsEl, metrics);
      renderSeverity(sevEl, metrics);
      renderRecent(recentEl, actions.items || []);
      renderPending(pendingEl, pending || []);
    } catch (err) {
      if (err.status === 401) return;
      if (!loadedOnce) {
        kpisEl.innerHTML = errorBanner(err.message);
      } else if (!silent) {
        toast(err.message || 'Could not refresh dashboard', 'error');
      }
    }
  }

  root.addEventListener('click', async (event) => {
    const refreshBtn = event.target.closest('[data-action="refresh"]');
    if (refreshBtn) { load(); return; }
    const killBtn = event.target.closest('[data-action="disable-kill"]');
    if (killBtn) {
      killBtn.disabled = true;
      try {
        await api('/system/kill-switch', { method: 'POST', body: { enabled: false } });
        toast('Global kill switch disabled', 'success');
        await load();
      } catch (err) { toast(err.message, 'error'); killBtn.disabled = false; }
      return;
    }
    const row = event.target.closest('[data-action-id]');
    if (row) {
      try {
        const action = await api(`/actions/${encodeURIComponent(row.dataset.actionId)}`);
        openModal({ title: `Action ${action.request_id || action.id}`, content: actionDetailHtml(action), size: 'wide' });
      } catch (err) { toast(err.message, 'error'); }
    }
  });

  const stop = bindRefresh(root, () => load({ silent: true }));
  root.addEventListener('ag:root-detached', stop, { once: true });
  // Stop polling when the view is replaced by the router.
  const observer = new MutationObserver(() => {
    if (!document.body.contains(root)) { stop(); observer.disconnect(); }
  });
  observer.observe(document.body, { childList: true });

  load();
}

function renderBanners(el, status) {
  const parts = [];
  if (status.kill_switch_active) {
    parts.push(`<div class="banner red">
      <span class="effect-DENY">${icon('ban', 22)}</span>
      <div class="grow"><div class="banner-title">Global kill switch is ACTIVE</div><div class="banner-text">All autonomous agent actions are being blocked at the policy stage. No tool can execute until it is turned off.</div></div>
      ${isAdmin() ? `<button class="btn btn-danger" data-action="disable-kill">Disable kill switch</button>` : '<span class="badge red">admin required</span>'}
    </div>`);
  }
  if (!status.audit_chain_verified) {
    parts.push(`<div class="banner red"><span class="effect-DENY">${icon('alert', 22)}</span><div class="grow"><div class="banner-title">Audit chain verification failed</div><div class="banner-text">${escapeHtml(status.audit_chain_message || '')}</div></div><a class="btn" href="#/audit">Inspect audit trail</a></div>`);
  }
  el.innerHTML = parts.join('');
}

function renderKpis(el, status, metrics) {
  const totals = metrics.decision_totals || {};
  const kpis = [
    { label: 'Actions processed', value: status.actions_processed, sub: `${status.agents} agents / ${status.policies} policies`, icon: 'activity', tone: '' },
    { label: 'Allowed', value: status.total_allowed, sub: `${fmtNum(totals.ALLOW)} ALLOW decisions`, icon: 'check', tone: 'green' },
    { label: 'Blocked', value: status.total_blocked, sub: `${status.threats_blocked} high/critical threats`, icon: 'ban', tone: 'red' },
    { label: 'Awaiting approval', value: status.total_pending, sub: `${status.total_require_approval} approval-gated total`, icon: 'clock', tone: 'amber' },
    { label: 'Open alerts', value: status.alerts_open, sub: 'Unacknowledged security alerts', icon: 'bell', tone: 'violet' },
    { label: 'Audit chain', value: status.audit_chain_verified ? 'Verified' : 'Broken', sub: `${status.audit_chain?.total_events ?? 0} events chained`, icon: status.audit_chain_verified ? 'shieldCheck' : 'alert', tone: status.audit_chain_verified ? 'cyan' : 'red' },
  ];
  el.innerHTML = kpis.map((kpi) => `
    <div class="panel kpi ${kpi.tone}">
      <div class="kpi-top"><span>${escapeHtml(kpi.label)}</span><span class="kpi-icon">${icon(kpi.icon, 16)}</span></div>
      <div class="kpi-value">${escapeHtml(typeof kpi.value === 'number' ? fmtNum(kpi.value) : String(kpi.value))}</div>
      <div class="kpi-sub">${escapeHtml(kpi.sub)}</div>
    </div>`).join('');
}

function fmtNum(value) {
  const num = Number(value || 0);
  return num.toLocaleString();
}

function renderTrend(el, sub, metrics) {
  const rows = metrics.decisions_by_hour || [];
  const totals = metrics.decision_totals || {};
  sub.textContent = `${fmtNum(totals.ALLOW || 0)} allowed / ${fmtNum(totals.REQUIRE_APPROVAL || 0)} approval / ${fmtNum(totals.DENY || 0)} denied`;
  el.innerHTML = `${stackedBars(rows)}${legend([
    { label: 'Allowed', color: COLORS.ALLOW },
    { label: 'Require approval', color: COLORS.REQUIRE_APPROVAL },
    { label: 'Denied', color: COLORS.DENY },
  ])}`;
  paintSwatches(el);
}

function renderRisk(el, metrics) {
  const dist = metrics.risk_distribution || {};
  const segments = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].map((level) => ({
    label: level, value: dist[level] || 0, color: COLORS[level],
  }));
  const total = segments.reduce((sum, seg) => sum + seg.value, 0);
  el.innerHTML = `<div class="row risk-flex">
      <div class="grow center">${donut(segments, { centerLabel: 'actions' })}</div>
      <div class="grow stack gap-sm">
        ${segments.map((seg) => `<div class="row-between small"><span class="row"><span class="legend-swatch" data-swatch="${seg.color}"></span> ${escapeHtml(seg.label)}</span><span class="strong mono">${fmtNum(seg.value)}</span></div>`).join('')}
        <div class="divider"></div>
        <div class="row-between small muted"><span>Total assessed</span><span class="mono">${fmtNum(total)}</span></div>
      </div>
    </div>`;
  paintSwatches(el);
}

function renderTools(el, metrics) {
  const items = (metrics.top_tools || []).map((item) => ({ label: item.tool, value: item.total }));
  el.innerHTML = items.length ? hbars(items) : '<div class="empty small">No tool calls recorded yet.</div>';
  applyBarWidths(el);
}

function renderThreats(el, metrics) {
  const items = (metrics.top_threat_codes || []).map((item) => ({ label: item.code, value: item.count, tone: 'red' }));
  el.innerHTML = items.length ? hbars(items) : '<div class="empty small">No threat indicators detected yet.</div>';
  applyBarWidths(el);
}

function renderSeverity(el, metrics) {
  const map = metrics.alerts_open_by_severity || {};
  const levels = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'];
  const items = levels.map((level) => ({ label: level, value: map[level] || 0, tone: level === 'CRITICAL' || level === 'HIGH' ? 'red' : level === 'MEDIUM' ? 'amber' : 'green' }));
  if (!items.some((item) => item.value > 0)) {
    el.innerHTML = '<div class="empty small">No open security alerts. All clear.</div>';
    return;
  }
  el.innerHTML = hbars(items);
  applyBarWidths(el);
}

function renderRecent(el, items) {
  if (!items.length) {
    el.innerHTML = '<div class="empty"><div class="empty-title">No actions yet</div><div class="empty-desc">Submit an action through the gateway or run a demo scenario to see it here.</div></div>';
    return;
  }
  el.innerHTML = `<div class="table-wrap"><table class="table compact">
    <thead><tr><th>Time</th><th>Agent</th><th>Tool</th><th>Decision</th><th>Status</th><th>Risk</th></tr></thead>
    <tbody>${items.map((a) => `<tr class="clickable" data-action-id="${escapeHtml(a.id)}">
      <td class="nowrap small muted">${escapeHtml(timeAgo(a.created_at))}</td>
      <td class="small">${escapeHtml(a.agent_name)}</td>
      <td><span class="chip">${escapeHtml(a.tool)}</span></td>
      <td>${decisionBadge(a.decision)}</td>
      <td>${statusBadge(a.status)}</td>
      <td>${riskBadge(a.risk_level)} <span class="small muted mono">${escapeHtml(String(a.risk_score ?? 0))}</span></td>
    </tr>`).join('')}</tbody></table></div>`;
}

function renderPending(el, items) {
  if (!items.length) {
    el.innerHTML = '<div class="empty small">Nothing waiting for human review.</div>';
    return;
  }
  el.innerHTML = `<div>${items.slice(0, 5).map((item) => `
    <a class="approval-item" href="#/approvals" data-approval-id="${escapeHtml(item.id)}">
      <div class="approval-item-top"><span class="approval-item-title">${escapeHtml(item.action || item.tool)}</span>${riskBadge(item.risk_level)}</div>
      <div class="approval-item-meta"><span class="chip neutral">${escapeHtml(item.requested_by_agent)}</span><span>${escapeHtml(timeAgo(item.requested_at))}</span><span class="mono">risk ${escapeHtml(String(item.risk_score ?? 0))}</span></div>
    </a>`).join('')}</div>`;
}
