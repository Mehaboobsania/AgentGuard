/** Policy management, what-if simulator, and LLM-assisted proposal drafting. */
import { api } from '../api.js';
import {
  badge, bindRefresh, confirmDialog, decisionBadge, escapeHtml, fmtTime, h, icon, loadingBlock,
  openModal, pretty, riskBadge, toast,
} from '../ui.js';
import { policyHtml, riskHtml, threatHtml } from './shared.js';
import { refreshAgents, refreshTools, state, isAdmin } from '../store.js';

const EFFECTS = ['ALLOW', 'REQUIRE_APPROVAL', 'DENY'];
const OPERATORS = [
  ['always', 'always (unconditional)'],
  ['lte', 'lte - less than or equal'],
  ['lt', 'lt - less than'],
  ['gte', 'gte - greater than or equal'],
  ['gt', 'gt - greater than'],
  ['eq', 'eq - equals'],
  ['neq', 'neq - not equals'],
  ['in', 'in - one of (comma separated)'],
  ['not_in', 'not_in - none of (comma separated)'],
  ['contains', 'contains - text contains'],
];
const NUMERIC_OPS = ['gt', 'gte', 'lt', 'lte'];

export async function render(root, ctx) {
  root.innerHTML = `
    <div class="page-head">
      <div><div class="page-title">Policies</div><div class="page-desc">The policy engine is default-deny: an agent needs the required permission, an enabled matching ALLOW policy, and no matching DENY policy. DENY always wins; REQUIRE_APPROVAL outranks ALLOW.</div></div>
      <div class="row-wrap">
        <button class="btn" data-action="simulate">${icon('play', 15)} Simulate</button>
        ${isAdmin() ? `<button class="btn" data-action="assist">${icon('zap', 15)} Draft with AI</button>` : ''}
        ${isAdmin() ? `<button class="btn btn-primary" data-action="create">${icon('plus', 15)} New policy</button>` : ''}
      </div>
    </div>
    <div class="filters">
      <div class="field"><label class="label" for="pf-agent">Agent scope</label><select class="select" id="pf-agent"><option value="">All agents + global</option></select></div>
      <div class="field"><label class="label" for="pf-tool">Tool</label><select class="select" id="pf-tool"><option value="">All tools</option></select></div>
      <div class="field"><label class="label" for="pf-enabled">State</label><select class="select" id="pf-enabled"><option value="">All</option><option value="true">Enabled</option><option value="false">Disabled</option></select></div>
      <div class="field"><label class="label" for="pf-effect">Effect</label><select class="select" id="pf-effect"><option value="">All effects</option>${EFFECTS.map((e) => `<option value="${e}">${e}</option>`).join('')}</select></div>
      <div class="field grow"><label class="label" for="pf-search">Search</label><input class="input" id="pf-search" placeholder="Policy name, description, condition..."></div>
    </div>
    <div class="panel"><div class="panel-body flush" id="policies-body">${loadingBlock('Loading policies...')}</div></div>`;

  const body = root.querySelector('#policies-body');
  const filters = {
    agent: root.querySelector('#pf-agent'), tool: root.querySelector('#pf-tool'),
    enabled: root.querySelector('#pf-enabled'), effect: root.querySelector('#pf-effect'),
    search: root.querySelector('#pf-search'),
  };
  let policies = [];
  let agents = [];
  let tools = [];

  async function loadFilters() {
    try {
      [agents, tools] = await Promise.all([refreshAgents(), refreshTools()]);
      filters.agent.innerHTML = '<option value="">All agents + global</option><option value="global">Global only</option>' + agents.map((a) => `<option value="${escapeHtml(a.id)}">${escapeHtml(a.name)}</option>`).join('');
      filters.tool.innerHTML = '<option value="">All tools</option>' + tools.map((t) => `<option value="${escapeHtml(t.name)}">${escapeHtml(t.name)}</option>`).join('');
    } catch (err) { /* filters degrade gracefully */ }
  }

  async function load() {
    try {
      policies = await api('/policies');
      paint();
    } catch (err) {
      if (err.status !== 401) body.innerHTML = `<div class="empty">${escapeHtml(err.message)}</div>`;
    }
  }

  function paint() {
    const query = filters.search.value.trim().toLowerCase();
    const agentId = filters.agent.value;
    const agentName = agentId && agentId !== 'global' ? (agents.find((a) => a.id === agentId)?.name || '') : '';
    const rows = policies.filter((p) => {
      if (agentId === 'global' && p.agent_id) return false;
      if (agentName && p.agent_name !== agentName) return false;
      if (filters.tool.value && p.tool !== filters.tool.value) return false;
      if (filters.enabled.value && String(Boolean(p.enabled)) !== filters.enabled.value) return false;
      if (filters.effect.value && p.effect !== filters.effect.value) return false;
      if (query) {
        const haystack = [p.name, p.description, p.tool, p.agent_name, p.effect, p.condition, p.created_by].join(' ').toLowerCase();
        if (!haystack.includes(query)) return false;
      }
      return true;
    });
    if (!rows.length) {
      body.innerHTML = `<div class="empty"><div class="empty-title">${policies.length ? 'No policies match these filters' : 'No policies defined'}</div><div class="empty-desc">${policies.length ? 'Adjust the filters above.' : 'Every tool call is denied until an explicit ALLOW policy is created.'}</div></div>`;
      return;
    }
    const admin = isAdmin();
    body.innerHTML = `<div class="table-wrap"><table class="table">
      <thead><tr><th>Priority</th><th>Policy</th><th>Scope</th><th>Tool</th><th>Effect</th><th>Condition</th><th>Enabled</th>${admin ? '<th class="right">Actions</th>' : ''}</tr></thead>
      <tbody>${rows.map((p) => `<tr>
        <td class="mono small">${escapeHtml(String(p.priority))}</td>
        <td><div class="strong">${escapeHtml(p.name)}</div>${p.description ? `<div class="small muted">${escapeHtml(p.description)}</div>` : ''}<div class="xsmall muted">by ${escapeHtml(p.created_by || 'system')} &middot; ${escapeHtml(fmtTime(p.updated_at || p.created_at))}</div></td>
        <td><span class="chip ${p.agent_id ? '' : 'neutral'}">${escapeHtml(p.agent_id ? p.agent_name : 'Global')}</span></td>
        <td><span class="chip">${escapeHtml(p.tool)}</span></td>
        <td><span class="effect-${escapeHtml(p.effect)} strong">${escapeHtml(p.effect.replaceAll('_', ' '))}</span></td>
        <td><span class="condition-pill">${escapeHtml(p.condition)}</span></td>
        <td>${admin ? `<label class="switch" title="Enable or disable this policy"><input type="checkbox" data-action="toggle" data-policy-id="${escapeHtml(p.id)}" ${p.enabled ? 'checked' : ''}><span class="small muted">${p.enabled ? 'On' : 'Off'}</span></label>` : (p.enabled ? badge('ON', 'green') : badge('OFF', 'neutral'))}</td>
        ${admin ? `<td class="right nowrap"><button class="btn btn-sm btn-ghost" data-action="edit" data-policy-id="${escapeHtml(p.id)}">${icon('edit', 13)}</button> <button class="btn btn-sm btn-danger" data-action="delete" data-policy-id="${escapeHtml(p.id)}">${icon('trash', 13)}</button></td>` : ''}
      </tr>`).join('')}</tbody></table></div>
      <div class="pagination"><span class="small muted">Showing ${rows.length} of ${policies.length} policies</span><span class="small muted">Lower priority number = evaluated first (DENY always overrides)</span></div>`;
  }

  Object.values({ agent: filters.agent, tool: filters.tool, enabled: filters.enabled, effect: filters.effect }).forEach((el) => el.addEventListener('change', paint));
  filters.search.addEventListener('input', paint);

  root.addEventListener('change', async (event) => {
    const toggle = event.target.closest('[data-action="toggle"]');
    if (!toggle) return;
    const id = toggle.dataset.policyId;
    toggle.disabled = true;
    try {
      await api(`/policies/${encodeURIComponent(id)}`, { method: 'PATCH', body: { enabled: toggle.checked } });
      toast(`Policy ${toggle.checked ? 'enabled' : 'disabled'}`, 'success');
      await load();
    } catch (err) {
      toast(err.message, 'error');
      toggle.checked = !toggle.checked;
      toggle.disabled = false;
    }
  });

  root.addEventListener('click', async (event) => {
    const target = event.target.closest('[data-action]');
    if (!target) return;
    const action = target.dataset.action;
    if (action === 'create') { openPolicyModal({ agents, tools, onDone: load }); return; }
    if (action === 'simulate') { openSimulator(agents, tools); return; }
    if (action === 'assist') { openAssist(agents, tools, load); return; }
    if (action === 'edit') {
      const policy = policies.find((p) => p.id === target.dataset.policyId);
      if (policy) openPolicyModal({ agents, tools, policy, onDone: load });
      return;
    }
    if (action === 'delete') {
      const policy = policies.find((p) => p.id === target.dataset.policyId);
      if (!policy) return;
      const ok = await confirmDialog({ title: 'Delete policy?', message: `Deleting '${policy.name}' removes it from evaluation immediately. With default-deny, matching tool calls may start failing closed.`, confirmLabel: 'Delete policy' });
      if (!ok) return;
      try { await api(`/policies/${encodeURIComponent(policy.id)}`, { method: 'DELETE' }); toast('Policy deleted', 'success'); await load(); } catch (err) { toast(err.message, 'error'); }
    }
  });

  await loadFilters();
  await load();
  const stop = bindRefresh(root, load, undefined, 20000);
  const observer = new MutationObserver(() => {
    if (!document.body.contains(root)) { stop(); observer.disconnect(); }
  });
  observer.observe(document.body, { childList: true });
}

/* ------------------------------------------------------------ create / edit */
function openPolicyModal({ agents, tools, policy = null, proposal = null, onDone }) {
  const source = policy || proposal || {};
  const content = h('div', { class: 'stack' });
  content.innerHTML = `
    <div class="form-grid">
      <div class="field span-2"><label class="label" for="pol-name">Policy name</label><input class="input" id="pol-name" maxlength="120" placeholder="e.g. Support refunds above 5,000 need approval" value="${escapeHtml(source.name || '')}"></div>
      <div class="field span-2"><label class="label" for="pol-desc">Description</label><input class="input" id="pol-desc" maxlength="1000" placeholder="Why does this rule exist?" value="${escapeHtml(source.description || '')}"></div>
      <div class="field"><label class="label" for="pol-agent">Scope</label><select class="select" id="pol-agent"><option value="global">Global (all agents)</option>${agents.map((a) => `<option value="${escapeHtml(a.name)}" ${policy && policy.agent_name === a.name ? 'selected' : ''}>${escapeHtml(a.name)}</option>`).join('')}</select></div>
      <div class="field"><label class="label" for="pol-tool">Tool</label><select class="select" id="pol-tool">${tools.map((t) => `<option value="${escapeHtml(t.name)}" ${source.tool === t.name ? 'selected' : ''}>${escapeHtml(t.name)}</option>`).join('')}</select></div>
      <div class="field"><label class="label" for="pol-effect">Effect</label><select class="select" id="pol-effect">${EFFECTS.map((e) => `<option value="${e}" ${source.effect === e ? 'selected' : ''}>${e}</option>`).join('')}</select></div>
      <div class="field"><label class="label" for="pol-priority">Priority (lower runs first)</label><input class="input" id="pol-priority" type="number" min="1" max="10000" value="${escapeHtml(String(source.priority ?? 10))}"></div>
      <div class="field"><label class="label" for="pol-op">Condition operator</label><select class="select" id="pol-op">${OPERATORS.map(([value, label]) => `<option value="${value}" ${(source.condition_operator || 'always') === value ? 'selected' : ''}>${escapeHtml(label)}</option>`).join('')}</select></div>
      <div class="field"><label class="label" for="pol-field">Condition argument</label><select class="select" id="pol-field"></select></div>
      <div class="field span-2 hidden" id="pol-value-wrap"><label class="label" for="pol-value">Condition value</label><input class="input" id="pol-value" placeholder=""><span class="hint" id="pol-value-hint"></span></div>
      <div class="field"><label class="label">State</label><label class="switch"><input type="checkbox" id="pol-enabled" ${source.enabled === false ? '' : 'checked'}> <span>Enabled immediately</span></label></div>
    </div>
    <div class="callout">New policies affect the gateway on the very next request. Use <strong>Simulate</strong> first to preview any hypothetical action.</div>`;

  const toolSelect = content.querySelector('#pol-tool');
  const opSelect = content.querySelector('#pol-op');
  const fieldSelect = content.querySelector('#pol-field');
  const valueWrap = content.querySelector('#pol-value-wrap');
  const valueInput = content.querySelector('#pol-value');
  const valueHint = content.querySelector('#pol-value-hint');
  const initialField = source.condition_field || 'always';
  const initialValue = source.condition_value ?? '';

  function currentTool() { return tools.find((t) => t.name === toolSelect.value); }

  function syncFields() {
    const tool = currentTool();
    const args = tool ? Object.keys(tool.arguments || {}) : [];
    fieldSelect.innerHTML = `<option value="always">always</option>` + args.map((arg) => {
      const spec = tool.arguments[arg];
      return `<option value="${escapeHtml(arg)}" ${arg === initialField ? 'selected' : ''}>${escapeHtml(arg)} (${escapeHtml(spec.type)}${spec.required ? ', required' : ''})</option>`;
    }).join('');
    if (initialField !== 'always' && args.includes(initialField)) fieldSelect.value = initialField;
    syncValue();
  }

  function syncValue() {
    const op = opSelect.value;
    const hasCondition = op !== 'always';
    fieldSelect.disabled = !hasCondition;
    valueWrap.classList.toggle('hidden', !hasCondition);
    if (!hasCondition) return;
    valueInput.type = NUMERIC_OPS.includes(op) ? 'number' : 'text';
    valueInput.placeholder = NUMERIC_OPS.includes(op) ? 'e.g. 5000' : op === 'in' || op === 'not_in' ? 'e.g. production, staging' : 'e.g. 6000 or production';
    valueHint.textContent = NUMERIC_OPS.includes(op)
      ? 'Numeric threshold compared against the argument value.'
      : op === 'in' || op === 'not_in' ? 'Comma-separated list of allowed/disallowed values.' : 'Compared as a number when both sides are numeric, otherwise as text.';
    if (valueInput.value === '' && initialValue !== '' && initialField !== 'always') valueInput.value = String(initialValue);
  }

  toolSelect.addEventListener('change', syncFields);
  opSelect.addEventListener('change', syncValue);
  syncFields();
  syncValue();
  if (source.condition_value_text) valueInput.value = source.condition_value_text;
  else if (initialValue !== '') valueInput.value = String(initialValue);
  if (policy && policy.agent_name && policy.agent_id) content.querySelector('#pol-agent').value = policy.agent_name;

  const cancel = h('button', { class: 'btn btn-ghost', type: 'button', onclick: () => modal.close() }, 'Cancel');
  const save = h('button', { class: 'btn btn-primary', type: 'button' }, policy ? 'Save policy' : 'Create policy');
  const modal = openModal({ title: policy ? `Edit policy` : proposal ? 'Review AI-drafted policy' : 'New policy', content, size: 'wide', footer: [cancel, save] });

  save.addEventListener('click', async () => {
    const name = content.querySelector('#pol-name').value.trim();
    if (name.length < 2) { toast('Policy name must be at least 2 characters', 'warning'); return; }
    const priority = Number(content.querySelector('#pol-priority').value);
    if (!Number.isInteger(priority) || priority < 1 || priority > 10000) { toast('Priority must be an integer between 1 and 10000', 'warning'); return; }
    const op = opSelect.value;
    const body = {
      name,
      description: content.querySelector('#pol-desc').value.trim(),
      agent_id: content.querySelector('#pol-agent').value,
      tool: toolSelect.value,
      effect: content.querySelector('#pol-effect').value,
      priority,
      enabled: content.querySelector('#pol-enabled').checked,
      condition_field: op === 'always' ? 'always' : fieldSelect.value,
      condition_operator: op,
      condition_value: null,
      condition_value_text: null,
    };
    if (op !== 'always') {
      const raw = valueInput.value.trim();
      if (!raw) { toast('Enter a condition value', 'warning'); return; }
      if (NUMERIC_OPS.includes(op)) {
        const num = Number(raw);
        if (!Number.isFinite(num)) { toast('Condition value must be a number', 'warning'); return; }
        body.condition_value = num;
      } else {
        const num = Number(raw);
        if ((op === 'eq' || op === 'neq') && raw !== '' && Number.isFinite(num)) body.condition_value = num;
        else body.condition_value_text = raw;
      }
    }
    save.disabled = true;
    try {
      if (policy) await api(`/policies/${encodeURIComponent(policy.id)}`, { method: 'PATCH', body });
      else await api('/policies', { method: 'POST', body });
      modal.close();
      toast(policy ? 'Policy updated' : 'Policy created', 'success');
      await onDone();
    } catch (err) { toast(err.message, 'error'); save.disabled = false; }
  });
}

/* ---------------------------------------------------------------- simulator */
function sampleArgs(tool) {
  const args = {};
  for (const [name, spec] of Object.entries(tool.arguments || {})) {
    if (!spec.required) continue;
    if (spec.default !== null && spec.default !== undefined) args[name] = spec.default;
    else if (spec.enum && spec.enum.length) args[name] = spec.enum[0];
    else if (spec.type === 'number' || spec.type === 'integer') args[name] = spec.min ?? 1;
    else if (name === 'customer_id') args[name] = 'cust-4821';
    else if (name === 'version') args[name] = 'v2.0.0';
    else args[name] = '';
  }
  return args;
}

function openSimulator(agents, tools) {
  if (!agents.length || !tools.length) { toast('Agents or tools are not loaded yet', 'warning'); return; }
  const content = h('div', { class: 'stack' });
  content.innerHTML = `
    <div class="callout">The simulator runs the exact policy, threat and risk pipeline but <strong>never executes the tool</strong> and writes no records.</div>
    <div class="form-grid">
      <div class="field"><label class="label" for="sim-agent">Agent</label><select class="select" id="sim-agent">${agents.map((a) => `<option value="${escapeHtml(a.name)}">${escapeHtml(a.name)}</option>`).join('')}</select></div>
      <div class="field"><label class="label" for="sim-tool">Tool</label><select class="select" id="sim-tool">${tools.map((t) => `<option value="${escapeHtml(t.name)}">${escapeHtml(t.name)}</option>`).join('')}</select></div>
      <div class="field span-2"><label class="label" for="sim-args">Arguments (JSON)</label><textarea class="textarea mono" id="sim-args" rows="5" spellcheck="false"></textarea><span class="hint" id="sim-tool-desc"></span></div>
    </div>
    <div id="sim-result"></div>`;
  const toolSelect = content.querySelector('#sim-tool');
  const argsInput = content.querySelector('#sim-args');
  const toolDesc = content.querySelector('#sim-tool-desc');
  const resultEl = content.querySelector('#sim-result');

  function syncTool() {
    const tool = tools.find((t) => t.name === toolSelect.value);
    if (!tool) return;
    argsInput.value = pretty(sampleArgs(tool));
    toolDesc.textContent = `${tool.classification} / ${tool.resource_action} / base risk ${tool.risk_base}${tool.destructive ? ' / destructive' : ''}${tool.mutating ? ' / mutating' : ''}`;
  }

  const run = h('button', { class: 'btn btn-primary', type: 'button' }, `${icon('play', 15)} Run simulation`);
  run.innerHTML = `${icon('play', 15)} Run simulation`;
  const close = h('button', { class: 'btn btn-ghost', type: 'button', onclick: () => modal.close() }, 'Close');
  const modal = openModal({ title: 'Policy simulator', content, size: 'wide', footer: [close, run] });

  toolSelect.addEventListener('change', syncTool);
  syncTool();

  run.addEventListener('click', async () => {
    let args;
    try { args = JSON.parse(argsInput.value || '{}'); } catch (err) { toast('Arguments must be valid JSON', 'warning'); return; }
    if (args === null || typeof args !== 'object' || Array.isArray(args)) { toast('Arguments must be a JSON object', 'warning'); return; }
    run.disabled = true;
    resultEl.innerHTML = '<div class="loading-block"><span class="spinner"></span><span>Evaluating...</span></div>';
    try {
      const sim = await api('/policies/simulate', { method: 'POST', body: { agent_id: content.querySelector('#sim-agent').value, tool: toolSelect.value, arguments: args } });
      resultEl.innerHTML = `<hr class="divider"><div class="sim-result">
        <div class="sim-decision">
          <div class="grow">
            <div class="row-wrap">${decisionBadge(sim.decision)} ${riskBadge(sim.risk?.level)} ${sim.threat?.hard_block ? badge('THREAT HARD BLOCK', 'red') : ''}</div>
            <div class="mt-1">${escapeHtml(sim.reason)}</div>
            <div class="small muted mt-1">Policy stage verdict: ${escapeHtml(sim.policy_decision)} &middot; permission <span class="mono">${escapeHtml(sim.permission_check?.permission || '--')}</span> ${sim.permission_check?.granted ? 'granted' : 'not granted'}</div>
          </div>
        </div>
        ${(sim.overlays || []).map((o) => `<div class="callout ${o.type.includes('block') ? 'red' : 'amber'}"><strong>${escapeHtml(o.type)}</strong> - ${escapeHtml(o.detail || '')}</div>`).join('')}
        <div><h4 class="mb-2">Policy evaluation</h4>${policyHtml({ decision: sim.policy_decision, evaluations: sim.policy_evaluations || [], permission: sim.permission_check?.permission })}</div>
        <div><h4 class="mb-2">Risk assessment</h4>${riskHtml(sim.risk)}</div>
        <div><h4 class="mb-2">Threat analysis</h4>${threatHtml(sim.threat)}</div>
        <div class="callout green">${escapeHtml(sim.note || '')}</div>
      </div>`;
    } catch (err) {
      resultEl.innerHTML = `<div class="callout red mt-2">${escapeHtml(err.message)}</div>`;
    } finally { run.disabled = false; }
  });
}

/* ------------------------------------------------------------ AI policy assist */
function openAssist(agents, tools, onDone) {
  const content = h('div', { class: 'stack' });
  content.innerHTML = `
    <div class="callout">Describe a rule in plain English. The assistant produces <strong>proposals only</strong> - nothing is saved or activated until you review the form and confirm.</div>
    <div class="field"><label class="label" for="assist-text">Instruction</label><textarea class="textarea" id="assist-text" placeholder="e.g. Finance agents may pay invoices up to 25,000 without approval, anything above needs a human."></textarea></div>
    <div class="field"><label class="label" for="assist-agent">Agent (optional)</label><select class="select" id="assist-agent"><option value="">Not specified</option>${agents.map((a) => `<option value="${escapeHtml(a.name)}">${escapeHtml(a.name)}</option>`).join('')}</select></div>
    <div id="assist-result"></div>`;
  const resultEl = content.querySelector('#assist-result');
  const close = h('button', { class: 'btn btn-ghost', type: 'button', onclick: () => modal.close() }, 'Close');
  const run = h('button', { class: 'btn btn-primary', type: 'button' }, 'Generate proposals');
  const modal = openModal({ title: 'Draft policy with AI', content, size: 'wide', footer: [close, run] });

  run.addEventListener('click', async () => {
    const instruction = content.querySelector('#assist-text').value.trim();
    if (instruction.length < 4) { toast('Describe the rule you want', 'warning'); return; }
    run.disabled = true;
    resultEl.innerHTML = '<div class="loading-block"><span class="spinner"></span><span>Drafting proposals...</span></div>';
    try {
      const data = await api('/policies/assist', { method: 'POST', body: { instruction, agent_name: content.querySelector('#assist-agent').value || null } });
      resultEl.innerHTML = `<hr class="divider"><div class="row-wrap mb-2"><span class="small muted">Generated by</span><span class="chip">${escapeHtml(data.generated_by || 'unknown')}</span><span class="chip neutral">${escapeHtml(data.model || '')}</span></div><div class="stack" id="assist-proposals"></div><div class="callout amber mt-2">${escapeHtml(data.note || '')}</div>`;
      const holder = resultEl.querySelector('#assist-proposals');
      (data.proposed_policies || []).forEach((proposal, index) => {
        const card = h('div', { class: 'policy-proposal' });
        card.innerHTML = `<div class="row-wrap"><span class="effect-${escapeHtml(proposal.effect)} strong">${escapeHtml(proposal.effect)}</span><span class="strong">${escapeHtml(proposal.name)}</span><span class="chip">${escapeHtml(proposal.tool)}</span><span class="condition-pill">${escapeHtml(proposal.condition_operator === 'always' ? 'always' : `${proposal.condition_field} ${proposal.condition_operator} ${proposal.condition_value ?? proposal.condition_value_text ?? ''}`)}</span></div>`;
        const useBtn = h('button', { class: 'btn btn-sm btn-primary', type: 'button' }, 'Review in policy form');
        useBtn.addEventListener('click', () => {
          modal.close();
          openPolicyModal({ agents, tools, proposal: { ...proposal, name: proposal.name || `Proposal ${index + 1}` }, onDone });
        });
        card.append(h('div', { class: 'row' }, useBtn));
        holder.append(card);
      });
    } catch (err) {
      resultEl.innerHTML = `<div class="callout red mt-2">${escapeHtml(err.message)}</div>`;
    } finally { run.disabled = false; }
  });
}
