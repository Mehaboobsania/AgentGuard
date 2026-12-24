/** Threat center: security alerts raised by deterministic threat detection and gateway blocks. */
import { api, buildQuery } from '../api.js';
import {
  badge, bindRefresh, confirmDialog, escapeHtml, fmtTime, icon, loadingBlock, openModal, pretty,
  riskBadge, statusBadge, timeAgo, toast,
} from '../ui.js';
import { canApprove, scheduleCountRefresh } from '../store.js';

export function render(root, ctx) {
  root.innerHTML = `
    <div class="page-head">
      <div><div class="page-title">Threat center</div><div class="page-desc">Security alerts raised by the gateway: prompt injection and exfiltration attempts, cross-customer access, blocked bursts, policy violations and kill-switch activity. Alerts do not change decisions on their own; they surface what deterministic controls already stopped.</div></div>
      <div class="row-wrap"><button class="btn btn-ghost" data-action="refresh">${icon('refresh', 15)} Refresh</button></div>
    </div>
    <div class="grid grid-kpi mb-2" id="alert-stats">${loadingBlock('Loading alerts...')}</div>
    <div class="filters">
      <div class="field"><label class="label" for="alf-status">Status</label><select class="select" id="alf-status"><option value="">All</option><option value="OPEN">Open</option><option value="ACKNOWLEDGED">Acknowledged</option></select></div>
      <div class="field"><label class="label" for="alf-severity">Severity</label><select class="select" id="alf-severity"><option value="">All</option><option value="CRITICAL">Critical</option><option value="HIGH">High</option><option value="MEDIUM">Medium</option><option value="LOW">Low</option></select></div>
      <div class="field"><label class="label" for="alf-type">Alert type</label><input class="input" id="alf-type" placeholder="e.g. threat_blocked"></div>
      <div class="field"><label class="label">&nbsp;</label><button class="btn btn-ghost" data-action="clear">Clear</button></div>
    </div>
    <div class="panel"><div class="panel-body flush" id="alerts-body">${loadingBlock('Loading alerts...')}</div></div>`;

  const statsEl = root.querySelector('#alert-stats');
  const bodyEl = root.querySelector('#alerts-body');
  const f = { status: root.querySelector('#alf-status'), severity: root.querySelector('#alf-severity'), type: root.querySelector('#alf-type') };
  let alerts = [];

  async function load({ silent = false } = {}) {
    try {
      const [data, allOpen] = await Promise.all([
        api(`/alerts${buildQuery({ status: f.status.value, severity: f.severity.value, alert_type: f.type.value.trim(), limit: 200 })}`, { silent401: true }),
        api('/system/metrics', { silent401: true }),
      ]);
      alerts = data.items || [];
      renderStats(data, allOpen);
      renderList(data);
      scheduleCountRefresh();
    } catch (err) {
      if (err.status !== 401 && !silent) bodyEl.innerHTML = `<div class="empty">${escapeHtml(err.message)}</div>`;
    }
  }

  function renderStats(data, metrics) {
    const bySev = metrics.alerts_open_by_severity || {};
    const open = data.open ?? 0;
    statsEl.innerHTML = `
      <div class="panel kpi red"><div class="kpi-top">Open alerts <span class="kpi-icon">${icon('bell', 16)}</span></div><div class="kpi-value">${open}</div><div class="kpi-sub">Awaiting triage or acknowledgement</div></div>
      <div class="panel kpi amber"><div class="kpi-top">Critical + high <span class="kpi-icon">${icon('alert', 16)}</span></div><div class="kpi-value">${(bySev.CRITICAL || 0) + (bySev.HIGH || 0)}</div><div class="kpi-sub">${bySev.CRITICAL || 0} critical / ${bySev.HIGH || 0} high open</div></div>
      <div class="panel kpi"><div class="kpi-top">Total matching <span class="kpi-icon">${icon('activity', 16)}</span></div><div class="kpi-value">${data.total ?? 0}</div><div class="kpi-sub">Alerts under current filters</div></div>
      <div class="panel kpi violet"><div class="kpi-top">Top indicator <span class="kpi-icon">${icon('zap', 16)}</span></div><div class="kpi-value kpi-value-sm">${escapeHtml(metrics.top_threat_codes?.[0]?.code || 'None')}</div><div class="kpi-sub">${escapeHtml(String(metrics.top_threat_codes?.[0]?.count || 0))} recent detections</div></div>`;
  }

  function renderList(data) {
    if (!alerts.length) {
      bodyEl.innerHTML = `<div class="empty"><div class="empty-icon">${icon('shieldCheck', 20)}</div><div class="empty-title">No alerts found</div><div class="empty-desc">${data.total ? 'Try different filters.' : 'Nothing suspicious has been detected yet. Attempt a prompt injection in the AI Sandbox to see alerts appear here.'}</div></div>`;
      return;
    }
    bodyEl.innerHTML = `<div class="table-wrap"><table class="table">
      <thead><tr><th>Severity</th><th>Alert</th><th>Agent</th><th>Tool</th><th>Status</th><th>Raised</th><th class="right">Action</th></tr></thead>
      <tbody>${alerts.map((alert) => `<tr class="clickable" data-alert-id="${escapeHtml(alert.id)}">
        <td>${riskBadge(alert.severity)}</td>
        <td><div class="strong">${escapeHtml(alert.title)}</div><div class="small muted">${escapeHtml(alert.description || '')}</div><div class="xsmall muted mono">${escapeHtml(alert.alert_type)}${alert.request_id ? ` &middot; ${escapeHtml(alert.request_id)}` : ''}</div></td>
        <td class="small">${escapeHtml(alert.agent_name || '--')}</td>
        <td>${alert.tool ? `<span class="chip">${escapeHtml(alert.tool)}</span>` : '<span class="muted">--</span>'}</td>
        <td>${statusBadge(alert.status)}${alert.acknowledged_by ? `<div class="xsmall muted">by ${escapeHtml(alert.acknowledged_by)}</div>` : ''}</td>
        <td class="nowrap"><div class="small">${escapeHtml(timeAgo(alert.created_at))}</div><div class="xsmall muted">${escapeHtml(fmtTime(alert.created_at))}</div></td>
        <td class="right">${alert.status === 'OPEN' && canApprove() ? `<button class="btn btn-sm btn-success" data-action="ack" data-alert-id="${escapeHtml(alert.id)}">${icon('check', 13)} Acknowledge</button>` : (alert.status === 'OPEN' ? '<span class="small muted">approver required</span>' : badge('DONE', 'green'))}</td>
      </tr>`).join('')}</tbody></table></div>`;
  }

  let searchTimer = null;
  f.status.addEventListener('change', () => load());
  f.severity.addEventListener('change', () => load());
  f.type.addEventListener('input', () => { clearTimeout(searchTimer); searchTimer = setTimeout(() => load(), 350); });

  root.addEventListener('click', async (event) => {
    if (event.target.closest('[data-action="refresh"]')) { load(); return; }
    if (event.target.closest('[data-action="clear"]')) { f.status.value = ''; f.severity.value = ''; f.type.value = ''; load(); return; }
    const ackBtn = event.target.closest('[data-action="ack"]');
    if (ackBtn) {
      event.stopPropagation();
      const id = ackBtn.dataset.alertId;
      const alert = alerts.find((a) => a.id === id);
      const ok = await confirmDialog({ title: 'Acknowledge alert?', message: `Mark '${alert?.title || 'this alert'}' as triaged. The decision is recorded in the audit chain.`, confirmLabel: 'Acknowledge', tone: 'primary' });
      if (!ok) return;
      try {
        await api(`/alerts/${encodeURIComponent(id)}/acknowledge`, { method: 'POST' });
        toast('Alert acknowledged', 'success');
        await load();
      } catch (err) { toast(err.message, 'error'); }
      return;
    }
    const row = event.target.closest('[data-alert-id]');
    if (row) {
      const alert = alerts.find((a) => a.id === row.dataset.alertId);
      if (alert) openAlertModal(alert);
    }
  });

  function openAlertModal(alert) {
    const content = document.createElement('div');
    content.innerHTML = `
      <div class="row-wrap mb-2">${riskBadge(alert.severity)} ${statusBadge(alert.status)} <span class="chip neutral">${escapeHtml(alert.alert_type)}</span></div>
      <div class="strong mb-2">${escapeHtml(alert.title)}</div>
      <p class="text-2 small mb-2">${escapeHtml(alert.description || '')}</p>
      <dl class="kv mb-2">
        <dt>Alert ID</dt><dd class="mono break">${escapeHtml(alert.id)}</dd>
        <dt>Raised</dt><dd>${escapeHtml(fmtTime(alert.created_at))} (${escapeHtml(timeAgo(alert.created_at))})</dd>
        <dt>Agent</dt><dd>${escapeHtml(alert.agent_name || '--')} <span class="mono xsmall muted">${escapeHtml(alert.agent_id || '')}</span></dd>
        <dt>Tool</dt><dd>${escapeHtml(alert.tool || '--')}</dd>
        <dt>Request ID</dt><dd class="mono break">${escapeHtml(alert.request_id || '--')}</dd>
        <dt>Acknowledged</dt><dd>${alert.acknowledged_by ? `${escapeHtml(alert.acknowledged_by)} at ${escapeHtml(fmtTime(alert.acknowledged_at))}` : 'Not yet'}</dd>
      </dl>
      <h4 class="mb-2">Alert metadata</h4>
      <pre class="code-block">${escapeHtml(pretty(alert.metadata || {}))}</pre>`;
    openModal({ title: `Alert - ${alert.title}`, content, size: 'wide' });
  }

  load();
  const stop = bindRefresh(root, () => load({ silent: true }), undefined, 15000);
  const observer = new MutationObserver(() => {
    if (!document.body.contains(root)) { stop(); observer.disconnect(); }
  });
  observer.observe(document.body, { childList: true });
}
