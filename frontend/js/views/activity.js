/** Gateway action explorer with filters, pagination and per-action deep analysis. */
import { api, buildQuery } from '../api.js';
import {
  bindRefresh, decisionBadge, escapeHtml, fmtTime, icon, loadingBlock, openModal, riskBadge,
  statusBadge, timeAgo, toast,
} from '../ui.js';
import { actionDetailHtml, threatHtml } from './shared.js';
import { canRun, refreshAgents, refreshTools, state } from '../store.js';

const PAGE_SIZE = 25;

export async function render(root, ctx) {
  root.innerHTML = `
    <div class="page-head">
      <div><div class="page-title">Action activity</div><div class="page-desc">Every request submitted to the gateway, including blocked attempts and approval-gated calls. Open a row for the full pipeline trace, stored arguments and deterministic threat analysis.</div></div>
      <div class="row-wrap"><button class="btn btn-ghost" data-action="refresh">${icon('refresh', 15)} Refresh</button></div>
    </div>
    <div class="filters">
      <div class="field"><label class="label" for="af-decision">Decision</label><select class="select" id="af-decision"><option value="">All</option><option value="ALLOW">ALLOW</option><option value="REQUIRE_APPROVAL">REQUIRE_APPROVAL</option><option value="DENY">DENY</option></select></div>
      <div class="field"><label class="label" for="af-status">Status</label><select class="select" id="af-status"><option value="">All</option><option value="EXECUTED">EXECUTED</option><option value="PENDING_APPROVAL">PENDING_APPROVAL</option><option value="BLOCKED">BLOCKED</option><option value="FAILED">FAILED</option><option value="DENIED">DENIED</option></select></div>
      <div class="field"><label class="label" for="af-agent">Agent</label><select class="select" id="af-agent"><option value="">All agents</option></select></div>
      <div class="field"><label class="label" for="af-tool">Tool</label><select class="select" id="af-tool"><option value="">All tools</option></select></div>
      <div class="field"><label class="label" for="af-source">Source</label><select class="select" id="af-source"><option value="">All sources</option><option value="gateway">gateway</option><option value="customer_chat">customer_chat</option><option value="sandbox">sandbox</option><option value="demo">demo</option></select></div>
      <div class="field"><label class="label">&nbsp;</label><button class="btn btn-ghost" data-action="clear">Clear filters</button></div>
    </div>
    <div class="panel"><div class="panel-body flush" id="actions-body">${loadingBlock('Loading actions...')}</div><div id="actions-pager"></div></div>`;

  const bodyEl = root.querySelector('#actions-body');
  const pagerEl = root.querySelector('#actions-pager');
  const f = {
    decision: root.querySelector('#af-decision'), status: root.querySelector('#af-status'),
    agent: root.querySelector('#af-agent'), tool: root.querySelector('#af-tool'), source: root.querySelector('#af-source'),
  };
  let offset = 0;
  let total = 0;

  try {
    const [agents, tools] = await Promise.all([refreshAgents(), refreshTools()]);
    f.agent.innerHTML = '<option value="">All agents</option>' + agents.map((a) => `<option value="${escapeHtml(a.id)}">${escapeHtml(a.name)}</option>`).join('');
    f.tool.innerHTML = '<option value="">All tools</option>' + tools.map((t) => `<option value="${escapeHtml(t.name)}">${escapeHtml(t.name)}</option>`).join('');
  } catch (err) { /* filters still work without options */ }

  async function load({ silent = false } = {}) {
    const params = {
      limit: PAGE_SIZE, offset,
      decision: f.decision.value, status: f.status.value, agent: f.agent.value, tool: f.tool.value, source: f.source.value,
    };
    try {
      const data = await api(`/actions${buildQuery(params)}`, { silent401: true });
      total = data.total || 0;
      const items = data.items || [];
      if (!items.length) {
        bodyEl.innerHTML = `<div class="empty"><div class="empty-icon">${icon('history', 20)}</div><div class="empty-title">No actions found</div><div class="empty-desc">${total ? 'This page is empty. Go back to the first page.' : 'Adjust the filters, run a demo scenario, or submit an action through the gateway.'}</div></div>`;
      } else {
        bodyEl.innerHTML = `<div class="table-wrap"><table class="table">
          <thead><tr><th>Time</th><th>Agent</th><th>Tool</th><th>Decision</th><th>Status</th><th>Risk</th><th>Threat</th><th>Source</th><th>Duration</th></tr></thead>
          <tbody>${items.map((a) => `<tr class="clickable" data-action-id="${escapeHtml(a.id)}">
            <td class="nowrap"><div class="small">${escapeHtml(timeAgo(a.created_at))}</div><div class="xsmall muted">${escapeHtml(fmtTime(a.created_at))}</div></td>
            <td class="small">${escapeHtml(a.agent_name)}${a.approval_id ? `<div class="xsmall"><a href="#/approvals" class="muted">approval ${escapeHtml(a.approval_status || '')}</a></div>` : ''}</td>
            <td><span class="chip">${escapeHtml(a.tool)}</span></td>
            <td>${decisionBadge(a.decision)}</td>
            <td>${statusBadge(a.status)}</td>
            <td class="nowrap">${riskBadge(a.risk_level)} <span class="small muted mono">${escapeHtml(String(a.risk_score ?? 0))}</span></td>
            <td class="nowrap"><span class="small mono ${a.threat_level === 'HIGH' || a.threat_level === 'CRITICAL' ? 'effect-DENY' : 'muted'}">${escapeHtml(String(a.threat_level || 'NONE'))}</span></td>
            <td><span class="chip neutral">${escapeHtml(a.source || '--')}</span></td>
            <td class="small muted mono">${escapeHtml(String(a.duration_ms ?? 0))} ms</td>
          </tr>`).join('')}</tbody></table></div>`;
      }
      const from = total === 0 ? 0 : offset + 1;
      const to = Math.min(offset + PAGE_SIZE, total);
      pagerEl.innerHTML = `<div class="pagination">
        <span class="small muted">Showing ${from}-${to} of ${total}</span>
        <div class="row"><button class="btn btn-sm btn-ghost" data-page="prev" ${offset <= 0 ? 'disabled' : ''}>&larr; Previous</button><button class="btn btn-sm btn-ghost" data-page="next" ${to >= total ? 'disabled' : ''}>Next &rarr;</button></div>
      </div>`;
    } catch (err) {
      if (err.status !== 401 && !silent) bodyEl.innerHTML = `<div class="empty">${escapeHtml(err.message)}</div>`;
    }
  }

  function applyFilters() { offset = 0; load(); }
  Object.values(f).forEach((el) => el.addEventListener('change', applyFilters));

  pagerEl.addEventListener('click', (event) => {
    const btn = event.target.closest('[data-page]');
    if (!btn || btn.disabled) return;
    offset = Math.max(0, offset + (btn.dataset.page === 'next' ? PAGE_SIZE : -PAGE_SIZE));
    load();
  });

  root.addEventListener('click', async (event) => {
    if (event.target.closest('[data-action="refresh"]')) { load(); return; }
    if (event.target.closest('[data-action="clear"]')) {
      Object.values(f).forEach((el) => { el.value = ''; });
      applyFilters();
      return;
    }
    const row = event.target.closest('[data-action-id]');
    if (!row) return;
    try {
      const action = await api(`/actions/${encodeURIComponent(row.dataset.actionId)}`);
      openActionModal(action);
    } catch (err) { toast(err.message, 'error'); }
  });

  function openActionModal(action) {
    const content = document.createElement('div');
    content.innerHTML = `<div id="action-detail">${actionDetailHtml(action)}</div><div id="action-analysis" class="mt-2"></div>`;
    const footer = [];
    if (canRun()) {
      const analyze = document.createElement('button');
      analyze.className = 'btn';
      analyze.type = 'button';
      analyze.innerHTML = `${icon('zap', 15)} Run threat analysis`;
      analyze.addEventListener('click', async () => {
        analyze.disabled = true;
        analyze.innerHTML = '<span class="spinner"></span> Analyzing...';
        const out = content.querySelector('#action-analysis');
        out.innerHTML = '<div class="loading-block"><span class="spinner"></span><span>Deterministic analysis + optional narrative...</span></div>';
        try {
          const res = await api(`/actions/${encodeURIComponent(action.id)}/analyze`, { method: 'POST' });
          const analysis = res.analysis || {};
          out.innerHTML = `<hr class="divider"><h4 class="mb-2">Threat analysis</h4>${threatHtml(analysis.deterministic || {})}
            <div class="grid grid-2 mt-2">
              <div class="callout"><strong>Assessment:</strong> ${escapeHtml(analysis.risk_assessment || '--')}</div>
              <div class="callout green"><strong>Recommendation:</strong> ${escapeHtml(analysis.recommendation || '--')}</div>
            </div>
            <div class="row-wrap mt-2"><span class="chip neutral">category ${escapeHtml(analysis.threat_category || 'NONE')}</span><span class="chip neutral">analyzed by ${escapeHtml(analysis.analyzed_by || 'deterministic')}</span><span class="chip neutral">confidence ${escapeHtml(String(analysis.confidence ?? '--'))}</span>${analysis.llm_assessment ? `<span class="chip violet">LLM advisory: ${escapeHtml(analysis.llm_assessment.threat_category || 'NONE')}</span>` : ''}</div>
            ${analysis.llm_error ? `<div class="callout amber mt-2">LLM narrative unavailable (${escapeHtml(analysis.llm_error)}); deterministic verdict shown.</div>` : ''}
            <div class="xsmall muted mt-1">Model output is advisory and never changes the stored decision.</div>`;
        } catch (err) {
          out.innerHTML = `<div class="callout red mt-2">${escapeHtml(err.message)}</div>`;
          analyze.disabled = false;
          analyze.innerHTML = `${icon('zap', 15)} Run threat analysis`;
        }
      });
      footer.push(analyze);
    }
    const closeBtn = document.createElement('button');
    closeBtn.className = 'btn btn-ghost';
    closeBtn.type = 'button';
    closeBtn.textContent = 'Close';
    closeBtn.addEventListener('click', () => modal.close());
    footer.unshift(closeBtn);
    const modal = openModal({ title: `Action ${action.request_id || action.id}`, content, size: 'xwide', footer });
  }

  await load();
  const stop = bindRefresh(root, () => load({ silent: true }), undefined, 15000);
  const observer = new MutationObserver(() => {
    if (!document.body.contains(root)) { stop(); observer.disconnect(); }
  });
  observer.observe(document.body, { childList: true });
}
