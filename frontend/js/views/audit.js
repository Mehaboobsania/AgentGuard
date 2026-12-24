/** Tamper-evident audit trail: search, verify the hash chain, inspect and export. */
import { api, buildQuery, downloadFile } from '../api.js';
import {
  badge, bindRefresh, copyText, decisionBadge, escapeHtml, fmtTime, icon, loadingBlock, openModal,
  pretty, timeAgo, toast,
} from '../ui.js';
import { errorBanner } from './shared.js';
import { refreshAgents, state } from '../store.js';

const EVENT_TYPES = [
  'action_blocked', 'action_executed', 'approval_requested', 'approval_granted', 'approval_denied',
  'approval_expired', 'approval_auto_denied', 'execution_error', 'security_alert', 'alert_acknowledged',
  'operator_login', 'operator_login_failed', 'operator_logout', 'agent_created', 'agent_updated',
  'agent_kill_switch_changed', 'agent_credential_issued', 'agent_credential_revoked', 'policy_created',
  'policy_updated', 'policy_deleted', 'kill_switch_changed', 'settings_updated', 'llm_config_updated',
  'company_database_reset',
];

const DECISION_TONES = { ALLOW: 'green', DENY: 'red', REQUIRE_APPROVAL: 'amber', ACKNOWLEDGED: 'blue' };
const PAGE_SIZE = 50;

export async function render(root, ctx) {
  root.innerHTML = `
    <div class="page-head">
      <div><div class="page-title">Audit trail</div><div class="page-desc">An append-only, SHA-256 hash-chained log. Every event commits to the previous event's hash across all fields, so edits, deletions or reordering are detectable. Operators can log in, but the chain is the evidence.</div></div>
      <div class="row-wrap">
        <button class="btn btn-ghost" data-action="verify">${icon('shieldCheck', 15)} Verify chain</button>
        <button class="btn btn-ghost" data-action="export-json">${icon('download', 15)} Export JSON</button>
        <button class="btn btn-ghost" data-action="export-csv">${icon('download', 15)} Export CSV</button>
        <button class="btn btn-ghost" data-action="refresh">${icon('refresh', 15)} Refresh</button>
      </div>
    </div>
    <div id="audit-chain" class="mb-2">${loadingBlock('Verifying chain...')}</div>
    <div class="filters">
      <div class="field"><label class="label" for="auf-type">Event type</label><input class="input" id="auf-type" list="event-types" placeholder="All event types"><datalist id="event-types">${EVENT_TYPES.map((t) => `<option value="${t}"></option>`).join('')}</datalist></div>
      <div class="field"><label class="label" for="auf-decision">Decision</label><select class="select" id="auf-decision"><option value="">All</option><option value="ALLOW">ALLOW</option><option value="DENY">DENY</option><option value="REQUIRE_APPROVAL">REQUIRE_APPROVAL</option><option value="ACKNOWLEDGED">ACKNOWLEDGED</option></select></div>
      <div class="field"><label class="label" for="auf-agent">Agent</label><select class="select" id="auf-agent"><option value="">All agents</option></select></div>
      <div class="field"><label class="label" for="auf-tool">Tool</label><input class="input" id="auf-tool" placeholder="e.g. refund_customer"></div>
      <div class="field grow"><label class="label" for="auf-q">Search</label><input class="input" id="auf-q" placeholder="Message, agent or tool text..."></div>
      <div class="field"><label class="label">&nbsp;</label><button class="btn btn-ghost" data-action="clear">Clear</button></div>
    </div>
    <div class="panel"><div class="panel-body flush" id="audit-body">${loadingBlock('Loading audit events...')}</div><div id="audit-pager"></div></div>`;

  const chainEl = root.querySelector('#audit-chain');
  const bodyEl = root.querySelector('#audit-body');
  const pagerEl = root.querySelector('#audit-pager');
  const f = {
    type: root.querySelector('#auf-type'), decision: root.querySelector('#auf-decision'),
    agent: root.querySelector('#auf-agent'), tool: root.querySelector('#auf-tool'), q: root.querySelector('#auf-q'),
  };
  let offset = 0;
  let total = 0;
  let events = [];
  let verifyInfo = null;

  try {
    const agents = await refreshAgents();
    f.agent.innerHTML = '<option value="">All agents</option>' + agents.map((a) => `<option value="${escapeHtml(a.name)}">${escapeHtml(a.name)}</option>`).join('');
  } catch (err) { /* optional */ }

  function params() {
    return {
      event_type: f.type.value.trim(), decision: f.decision.value, agent: f.agent.value,
      tool: f.tool.value.trim(), q: f.q.value.trim(),
    };
  }

  async function verify(showToast = false) {
    try {
      verifyInfo = await api('/audit-events/verify', { silent401: true });
      paintChain();
      if (showToast) {
        toast(verifyInfo.verified ? verifyInfo.message : verifyInfo.message, verifyInfo.verified ? 'success' : 'error', 5000);
      }
    } catch (err) {
      if (err.status !== 401) chainEl.innerHTML = errorBanner(err.message);
    }
  }

  function paintChain() {
    if (!verifyInfo) return;
    const ok = verifyInfo.verified;
    chainEl.innerHTML = `<div class="banner ${ok ? 'green' : 'red'}">
      <span class="${ok ? 'effect-ALLOW' : 'effect-DENY'}">${icon(ok ? 'shieldCheck' : 'alert', 24)}</span>
      <div class="grow">
        <div class="banner-title">${ok ? 'Audit chain intact' : 'AUDIT CHAIN INTEGRITY FAILURE'}</div>
        <div class="banner-text">${escapeHtml(verifyInfo.message || '')}${verifyInfo.broken_at ? ` &middot; broken at event ${escapeHtml(verifyInfo.broken_at)} (seq ${escapeHtml(String(verifyInfo.broken_seq))})` : ''}</div>
        <div class="xsmall muted mt-1 break">Head hash: <span class="mono">${escapeHtml(verifyInfo.head_hash || 'GENESIS')}</span></div>
      </div>
      <div class="row-wrap hide-sm">
        <span class="chip neutral">${escapeHtml(String(verifyInfo.events_checked ?? 0))} / ${escapeHtml(String(verifyInfo.total_events ?? 0))} verified</span>
        ${ok ? badge('VERIFIED', 'green') : badge('TAMPERED', 'red')}
        <button class="btn btn-sm btn-ghost" data-copy-head>${icon('copy', 13)} Copy head</button>
      </div>
    </div>`;
  }

  async function load({ silent = false } = {}) {
    try {
      const data = await api(`/audit-events${buildQuery({ ...params(), limit: PAGE_SIZE, offset })}`, { silent401: true });
      total = data.total || 0;
      events = data.items || [];
      if (!events.length) {
        bodyEl.innerHTML = `<div class="empty"><div class="empty-icon">${icon('scroll', 20)}</div><div class="empty-title">No audit events found</div><div class="empty-desc">${total ? 'This page is empty.' : 'Adjust the filters or trigger some activity.'}</div></div>`;
      } else {
        bodyEl.innerHTML = `<div class="table-wrap"><table class="table">
          <thead><tr><th>Seq</th><th>Time</th><th>Event</th><th>Actor</th><th>Tool</th><th>Decision</th><th>Message</th><th>Event hash</th></tr></thead>
          <tbody>${events.map((ev) => `<tr class="clickable" data-event-id="${escapeHtml(ev.id)}">
            <td class="mono small muted">#${escapeHtml(String(ev.seq))}</td>
            <td class="nowrap"><div class="small">${escapeHtml(timeAgo(ev.created_at))}</div><div class="xsmall muted">${escapeHtml(fmtTime(ev.created_at))}</div></td>
            <td><span class="chip neutral">${escapeHtml(ev.event_type)}</span></td>
            <td class="small">${escapeHtml(ev.agent_name || ev.user_id || 'system')}</td>
            <td>${ev.tool ? `<span class="chip">${escapeHtml(ev.tool)}</span>` : '<span class="muted small">--</span>'}</td>
            <td>${ev.decision ? badge(ev.decision.replaceAll('_', ' '), DECISION_TONES[ev.decision] || '') : '<span class="muted small">--</span>'}</td>
            <td class="small text-2 break">${escapeHtml(ev.message || '')}</td>
            <td><button class="link-btn mono xsmall" data-copy-hash="${escapeHtml(ev.current_event_hash)}" title="Copy full hash">${escapeHtml(String(ev.current_event_hash || '').slice(0, 12))}&hellip;</button></td>
          </tr>`).join('')}</tbody></table></div>`;
      }
      const from = total === 0 ? 0 : offset + 1;
      const to = Math.min(offset + PAGE_SIZE, total);
      pagerEl.innerHTML = `<div class="pagination">
        <span class="small muted">Showing ${from}-${to} of ${total} events</span>
        <div class="row"><button class="btn btn-sm btn-ghost" data-page="prev" ${offset <= 0 ? 'disabled' : ''}>&larr; Newer</button><button class="btn btn-sm btn-ghost" data-page="next" ${to >= total ? 'disabled' : ''}>Older &rarr;</button></div>
      </div>`;
    } catch (err) {
      if (err.status !== 401 && !silent) bodyEl.innerHTML = `<div class="empty">${escapeHtml(err.message)}</div>`;
    }
  }

  function applyFilters() { offset = 0; load(); }
  f.decision.addEventListener('change', applyFilters);
  f.agent.addEventListener('change', applyFilters);
  f.type.addEventListener('change', applyFilters);
  let searchTimer = null;
  [f.tool, f.q].forEach((el) => el.addEventListener('input', () => { clearTimeout(searchTimer); searchTimer = setTimeout(applyFilters, 350); }));

  pagerEl.addEventListener('click', (event) => {
    const btn = event.target.closest('[data-page]');
    if (!btn || btn.disabled) return;
    offset = Math.max(0, offset + (btn.dataset.page === 'next' ? PAGE_SIZE : -PAGE_SIZE));
    load();
  });

  root.addEventListener('click', async (event) => {
    const copyHash = event.target.closest('[data-copy-hash]');
    if (copyHash) { event.stopPropagation(); copyText(copyHash.dataset.copyHash, 'Event hash copied'); return; }
    if (event.target.closest('[data-copy-head]')) { copyText(verifyInfo?.head_hash || 'GENESIS', 'Head hash copied'); return; }
    const actionBtn = event.target.closest('[data-action]');
    if (actionBtn) {
      const action = actionBtn.dataset.action;
      if (action === 'refresh') { await Promise.all([verify(), load()]); return; }
      if (action === 'verify') { await verify(true); return; }
      if (action === 'export-json' || action === 'export-csv') {
        const fmt = action === 'export-csv' ? 'csv' : 'json';
        try {
          await downloadFile(`/audit-events/export${buildQuery({ ...params(), format: fmt, limit: 5000 })}`, `agentguard-audit-events.${fmt}`);
          toast(`Audit export (${fmt.toUpperCase()}) downloaded`, 'success');
        } catch (err) { toast(err.message, 'error'); }
        return;
      }
      if (action === 'clear') {
        f.type.value = ''; f.decision.value = ''; f.agent.value = ''; f.tool.value = ''; f.q.value = '';
        applyFilters();
        return;
      }
    }
    const row = event.target.closest('[data-event-id]');
    if (row) {
      const ev = events.find((item) => item.id === row.dataset.eventId);
      if (ev) openEventModal(ev);
    }
  });

  function openEventModal(ev) {
    const content = document.createElement('div');
    const fields = [
      ['Sequence', `#${ev.seq}`], ['Event ID', ev.id], ['Timestamp', fmtTime(ev.created_at)],
      ['Event type', ev.event_type], ['Request ID', ev.request_id || '--'],
      ['Agent', ev.agent_name || '--'], ['Agent ID', ev.agent_id || '--'], ['User ID', ev.user_id || '--'],
      ['Tool', ev.tool || '--'], ['Resource', ev.resource || '--'], ['Decision', ev.decision || '--'],
      ['Risk', ev.risk_score != null ? `${ev.risk_score} / ${ev.risk_level || '--'}` : '--'],
      ['Threat', ev.threat_score != null ? String(ev.threat_score) : '--'],
      ['Execution status', ev.execution_status || '--'], ['Approver', ev.approver || '--'],
      ['Policies triggered', ev.policies_triggered || '--'],
    ];
    content.innerHTML = `
      <div class="callout ${ev.decision === 'DENY' ? 'red' : ''} mb-2">${escapeHtml(ev.message || '')}</div>
      <dl class="kv mb-2">${fields.map(([k, v]) => `<dt>${escapeHtml(k)}</dt><dd class="break">${escapeHtml(String(v ?? '--'))}</dd>`).join('')}</dl>
      <h4 class="mb-2">Arguments</h4>
      <pre class="code-block mb-2">${escapeHtml(pretty(ev.arguments || {}))}</pre>
      <h4 class="mb-2">Hash chain link</h4>
      <div class="callout mb-2"><div class="xsmall muted">Previous event hash</div><div class="hash">${escapeHtml(ev.previous_event_hash || '')}</div><div class="xsmall muted mt-2">Current event hash</div><div class="hash">${escapeHtml(ev.current_event_hash || '')}</div></div>`;
    openModal({ title: `Audit event #${ev.seq} - ${ev.event_type}`, content, size: 'wide' });
  }

  verify();
  load();
  const stop = bindRefresh(root, () => { verify(); load({ silent: true }); }, undefined, 20000);
  const observer = new MutationObserver(() => {
    if (!document.body.contains(root)) { stop(); observer.disconnect(); }
  });
  observer.observe(document.body, { childList: true });
}
