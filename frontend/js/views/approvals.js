/** Human-in-the-loop approval queue with full explainability context. */
import { api } from '../api.js';
import {
  badge, bindRefresh, clear, decisionBadge, escapeHtml, fmtTime, h, icon, loadingBlock, openModal,
  parseDate, riskBadge, statusBadge, timeAgo, toast,
} from '../ui.js';
import { fullExplainHtml, policyHtml } from './shared.js';
import { canApprove, scheduleCountRefresh } from '../store.js';

export function render(root, ctx) {
  root.innerHTML = `
    <div class="page-head">
      <div><div class="page-title">Approvals</div><div class="page-desc">Actions paused by policy, threat or risk escalation. Approvals are expiring, single-use, and re-authorized against current policy, kill switches and threat detection at decision time - an approval can never bypass the gateway.</div></div>
      <div class="row-wrap"><button class="btn btn-ghost" data-action="refresh">${icon('refresh', 15)} Refresh</button></div>
    </div>
    <div class="tabs" id="appr-tabs"></div>
    <div class="approval-layout">
      <div class="panel approval-list" id="appr-list">${loadingBlock('Loading queue...')}</div>
      <div class="panel" id="appr-detail"><div class="empty"><div class="empty-title">Select an approval request</div><div class="empty-desc">Choose an item from the queue to inspect its policy, risk and threat context.</div></div></div>
    </div>`;

  const tabsEl = root.querySelector('#appr-tabs');
  const listEl = root.querySelector('#appr-list');
  const detailEl = root.querySelector('#appr-detail');

  let tab = 'pending';
  let approvals = [];
  let selectedId = null;

  function visible() {
    if (tab === 'pending') return approvals.filter((a) => a.status === 'PENDING');
    if (tab === 'history') return approvals.filter((a) => a.status !== 'PENDING');
    return approvals;
  }

  function paintTabs() {
    const pendingCount = approvals.filter((a) => a.status === 'PENDING').length;
    const historyCount = approvals.length - pendingCount;
    tabsEl.innerHTML = `
      <button class="tab ${tab === 'pending' ? 'active' : ''}" data-tab="pending">Pending <span class="tab-count">${pendingCount}</span></button>
      <button class="tab ${tab === 'history' ? 'active' : ''}" data-tab="history">Decided &amp; expired <span class="tab-count">${historyCount}</span></button>
      <button class="tab ${tab === 'all' ? 'active' : ''}" data-tab="all">All <span class="tab-count">${approvals.length}</span></button>`;
  }

  function paintList() {
    const items = visible();
    if (!items.length) {
      listEl.innerHTML = `<div class="empty"><div class="empty-icon">${icon('checkSquare', 20)}</div><div class="empty-title">${tab === 'pending' ? 'Queue is clear' : 'Nothing here yet'}</div><div class="empty-desc">${tab === 'pending' ? 'No actions are waiting for human authorization.' : 'Decided and expired requests will appear here.'}</div></div>`;
      return;
    }
    listEl.innerHTML = items.map((item) => `
      <button class="approval-item ${item.id === selectedId ? 'selected' : ''}" data-approval-id="${escapeHtml(item.id)}">
        <div class="approval-item-top"><span class="approval-item-title">${escapeHtml(item.action || item.tool)}</span>${statusBadge(item.status)}</div>
        <div class="approval-item-meta">
          ${riskBadge(item.risk_level)}<span class="mono">risk ${escapeHtml(String(item.risk_score ?? 0))}</span>
          ${item.threat_level && item.threat_level !== 'NONE' ? `<span class="chip red">threat ${escapeHtml(item.threat_level)}</span>` : ''}
        </div>
        <div class="approval-item-meta"><span class="chip neutral">${escapeHtml(item.requested_by_agent)}</span><span>${escapeHtml(timeAgo(item.requested_at))}</span></div>
      </button>`).join('');
  }

  async function loadDetail(id) {
    if (!id) {
      detailEl.innerHTML = `<div class="empty"><div class="empty-title">Select an approval request</div><div class="empty-desc">Choose an item from the queue to inspect its context.</div></div>`;
      return;
    }
    detailEl.innerHTML = `<div class="loading-block"><span class="spinner lg"></span><span>Loading request...</span></div>`;
    let item;
    try {
      item = await api(`/approvals/${encodeURIComponent(id)}`);
    } catch (err) {
      detailEl.innerHTML = `<div class="empty"><div class="empty-title">Request unavailable</div><div class="empty-desc">${escapeHtml(err.message)}</div></div>`;
      return;
    }
    if (selectedId !== id) return;
    const pending = item.status === 'PENDING';
    const approver = canApprove();
    const explain = item.explainability || {};
    const policy = explain.policy || {};
    const expiryDate = parseDate(item.expires_at);
    const expiresMs = expiryDate ? expiryDate.getTime() - Date.now() : null;

    detailEl.innerHTML = `
      <div class="panel-head">
        <div>
          <div class="row-wrap"><span class="panel-title">${escapeHtml(item.action || item.tool)}</span>${statusBadge(item.status)}${riskBadge(item.risk_level)}${decisionBadge(policy.decision || 'REQUIRE_APPROVAL')}</div>
          <div class="small muted mt-1">Requested by <strong>${escapeHtml(item.requested_by_agent)}</strong> ${escapeHtml(fmtTime(item.requested_at))}${pending && expiresMs !== null ? ` &middot; expires ${expiresMs > 0 ? `in ${Math.max(1, Math.round(expiresMs / 60000))} min` : 'now'} (${escapeHtml(fmtTime(item.expires_at))})` : ''}</div>
        </div>
      </div>
      <div class="panel-body">
        <div class="callout ${pending ? 'amber' : item.status === 'APPROVED' || item.status === 'CONSUMED' ? 'green' : 'red'} mb-2"><strong>Why it was paused:</strong> ${escapeHtml(item.reason || '--')}</div>
        <dl class="kv mb-2">
          <dt>Approval ID</dt><dd class="mono break">${escapeHtml(item.id)}</dd>
          <dt>Action request</dt><dd class="mono break">${escapeHtml(item.request_id || item.action_request_id)}</dd>
          <dt>Arguments</dt><dd><pre class="code-block">${escapeHtml(JSON.stringify(item.arguments || {}, null, 2))}</pre></dd>
          <dt>Source</dt><dd>${escapeHtml(item.source || '--')}</dd>
          <dt>Risk</dt><dd>${riskBadge(item.risk_level)} <span class="mono small">${escapeHtml(String(item.risk_score ?? 0))}/100</span></dd>
          <dt>Threat</dt><dd>${riskBadge(item.threat_level || 'NONE')} <span class="mono small">${escapeHtml(String(item.threat_score ?? 0))}/100</span></dd>
          ${item.approved_by ? `<dt>Decided by</dt><dd>${escapeHtml(item.approved_by)} ${item.approved_at ? `<span class="muted small">at ${escapeHtml(fmtTime(item.approved_at))}</span>` : ''}</dd>` : ''}
          ${item.decision_note ? `<dt>Approver note</dt><dd>${escapeHtml(item.decision_note)}</dd>` : ''}
          ${item.rejection_reason ? `<dt>Rejection reason</dt><dd class="effect-DENY">${escapeHtml(item.rejection_reason)}</dd>` : ''}
          ${item.consumed_at ? `<dt>Consumed at</dt><dd>${escapeHtml(fmtTime(item.consumed_at))}</dd>` : ''}
        </dl>
        ${pending ? (approver ? `
          <div class="panel mb-2">
            <div class="panel-body stack">
              <div class="field"><label class="label" for="decision-note">Decision note (optional for approval, recommended for denial)</label><textarea class="textarea" id="decision-note" maxlength="500" placeholder="e.g. Verified with the customer and finance policy FIN-204."></textarea></div>
              <div class="row-wrap">
                <button class="btn btn-success btn-lg" data-decision="approve">${icon('check', 17)} Approve &amp; execute</button>
                <button class="btn btn-danger btn-lg" data-decision="deny">${icon('ban', 17)} Deny request</button>
                <span class="small muted">Approving re-runs policy, threat detection and risk checks before execution.</span>
              </div>
            </div>
          </div>` : `<div class="callout mb-2">Your role is read-only. An administrator or approver must decide this request.</div>`) : ''}
        <h4 class="mb-2">Pipeline explainability</h4>
        ${fullExplainHtml(explain)}
      </div>`;

    if (pending && approver) {
      detailEl.querySelectorAll('[data-decision]').forEach((btn) => {
        btn.addEventListener('click', async () => {
          const decision = btn.dataset.decision;
          const note = detailEl.querySelector('#decision-note').value.trim();
          if (decision === 'deny' && !note) { toast('Add a short reason before denying', 'warning'); detailEl.querySelector('#decision-note').focus(); return; }
          btn.disabled = true;
          const original = btn.innerHTML;
          btn.innerHTML = '<span class="spinner"></span> Processing...';
          try {
            const result = await api(`/approvals/${encodeURIComponent(id)}/${decision}`, { method: 'POST', body: { note, reason: note } });
            if (decision === 'approve') {
              toast(result.status === 'EXECUTED' ? 'Approved and executed' : `Approved - final status: ${result.status}`, result.status === 'EXECUTED' ? 'success' : 'warning');
            } else {
              toast('Request denied - action was not executed', 'success');
            }
            await load();
            scheduleCountRefresh();
          } catch (err) {
            toast(err.message, 'error', 6000);
            btn.disabled = false;
            btn.innerHTML = original;
            await load();
          }
        });
      });
    }
  }

  async function load({ silent = false } = {}) {
    try {
      const data = await api('/approvals');
      approvals = Array.isArray(data) ? data : [];
      const list = visible();
      if (selectedId && !approvals.some((a) => a.id === selectedId)) selectedId = null;
      if (!selectedId) {
        const preferred = tab === 'pending' ? approvals.find((a) => a.status === 'PENDING') : list[0];
        selectedId = preferred ? preferred.id : null;
      }
      paintTabs();
      paintList();
      if (!silent || detailEl.querySelector('.loading-block')) await loadDetail(selectedId);
      else if (selectedId) {
        // Refresh the detail pane's status/metadata quietly on live events.
        const current = approvals.find((a) => a.id === selectedId);
        if (current && !['PENDING'].includes(current.status) && detailEl.querySelector('[data-decision]')) loadDetail(selectedId);
      }
      scheduleCountRefresh();
    } catch (err) {
      if (err.status !== 401) listEl.innerHTML = `<div class="empty">${escapeHtml(err.message)}</div>`;
    }
  }

  tabsEl.addEventListener('click', (event) => {
    const button = event.target.closest('[data-tab]');
    if (!button) return;
    tab = button.dataset.tab;
    const list = visible();
    if (!selectedId || !list.some((a) => a.id === selectedId)) selectedId = list.length ? list[0].id : null;
    paintTabs();
    paintList();
    loadDetail(selectedId);
  });

  listEl.addEventListener('click', (event) => {
    const button = event.target.closest('[data-approval-id]');
    if (!button) return;
    selectedId = button.dataset.approvalId;
    paintList();
    loadDetail(selectedId);
  });

  root.addEventListener('click', (event) => {
    if (event.target.closest('[data-action="refresh"]')) load();
  });

  load();
  const stop = bindRefresh(root, () => load({ silent: true }), undefined, 15000);
  const observer = new MutationObserver(() => {
    if (!document.body.contains(root)) { stop(); observer.disconnect(); }
  });
  observer.observe(document.body, { childList: true });
}
