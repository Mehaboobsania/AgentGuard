/** Shared rendering helpers for explainability, action details and JSON blocks. */
import {
  badge, decisionBadge, escapeHtml, humanizeKey, icon, pretty, riskBadge, statusBadge, timeAgo, fmtTime,
} from '../ui.js';
import { scoreRing } from '../charts.js';

const STAGE_LABELS = {
  validation: 'Input validation',
  threat_detection: 'Threat detection',
  policy: 'Policy engine',
  risk: 'Risk assessment',
  final: 'Final verdict',
};

function stageTone(outcome) {
  const value = String(outcome || '').toUpperCase();
  if (value === 'ALLOW' || value === 'EXECUTED' || value === 'PASSED' || value === 'CLEAN' || value === 'NONE') return 'allow';
  if (value === 'DENY' || value === 'BLOCKED' || value === 'FAILED') return 'deny';
  if (value.includes('APPROVAL') || value === 'HIGH' || value === 'MEDIUM' || value === 'ELEVATED') return 'approval';
  return '';
}

export function stagesHtml(explain) {
  const stages = explain?.stages || [];
  if (!stages.length) return '<p class="muted small">No pipeline stages recorded.</p>';
  return `<div class="stage-list">${stages.map((stage, index) => `
    <div class="stage ${stageTone(stage.outcome)}">
      <div class="stage-dot">${index + 1}</div>
      <div>
        <div class="stage-title">${escapeHtml(STAGE_LABELS[stage.stage] || humanizeKey(stage.stage || 'stage'))} ${badge(String(stage.outcome ?? '').replaceAll('_', ' '), stageTone(stage.outcome) === 'allow' ? 'green' : stageTone(stage.outcome) === 'deny' ? 'red' : stageTone(stage.outcome) === 'approval' ? 'amber' : '')}</div>
        <div class="stage-detail">${escapeHtml(stage.detail || '')}</div>
      </div>
    </div>`).join('')}</div>`;
}

export function policyHtml(policy) {
  if (!policy) return '';
  const evals = policy.evaluations || [];
  const rows = evals.map((ev) => {
    if (ev.stage === 'policy_match') {
      return `<tr><td><span class="chip neutral">${escapeHtml(ev.scope)}</span></td><td>${escapeHtml(ev.policy_name)}</td><td><span class="effect-${escapeHtml(ev.effect)} strong">${escapeHtml(ev.effect)}</span></td><td><span class="condition-pill">${escapeHtml(ev.condition)}</span></td></tr>`;
    }
    let detail = '';
    if (ev.stage === 'permission_check') detail = `${ev.permission} - ${ev.granted ? 'granted' : 'NOT granted'}`;
    else if (ev.stage === 'kill_switch') detail = 'Global kill switch active';
    else if (ev.stage === 'agent_kill_switch') detail = 'Per-agent kill switch active';
    else if (ev.stage === 'agent_status') detail = `Agent status: ${ev.status}`;
    else if (ev.stage === 'tool_registry') detail = 'Tool is not registered (fail closed)';
    else detail = pretty(ev);
    return `<tr><td><span class="chip ${ev.granted === false ? 'red' : ev.stage === 'permission_check' ? 'green' : 'neutral'}">${escapeHtml(ev.stage)}</span></td><td colspan="3">${escapeHtml(detail)}</td></tr>`;
  }).join('');
  return `
    <div class="row-wrap mb-2">
      <span class="small muted">Policy verdict</span> ${decisionBadge(policy.decision)}
      ${policy.permission ? `<span class="chip neutral">permission: ${escapeHtml(policy.permission)}</span>` : ''}
      ${policy.denied_by ? `<span class="chip red">denied by: ${escapeHtml(humanizeKey(policy.denied_by))}</span>` : ''}
    </div>
    ${rows ? `<div class="table-wrap"><table class="table compact"><thead><tr><th>Stage</th><th>Policy</th><th>Effect</th><th>Condition</th></tr></thead><tbody>${rows}</tbody></table></div>` : '<p class="muted small">No policy evaluations recorded.</p>'}`;
}

export function riskHtml(risk) {
  if (!risk) return '';
  const factors = risk.factors || [];
  return `
    <div class="row-wrap mb-2">${scoreRing(risk.score, risk.level)}<div class="grow small text-2">Deterministic, additive scoring. Every point is traceable to a factor below; no model is involved.</div></div>
    <div>${factors.map((f) => `<div class="factor-row"><div><span class="strong">${escapeHtml(f.factor)}</span> <span class="muted small">- ${escapeHtml(f.explanation)}</span></div><span class="factor-pts ${f.points >= 0 ? 'pos' : ''}">${f.points > 0 ? '+' : ''}${escapeHtml(String(f.points))}</span></div>`).join('') || '<p class="muted small">No risk factors.</p>'}</div>`;
}

export function threatHtml(threat) {
  if (!threat) return '';
  const findings = threat.findings || [];
  return `
    <div class="row-wrap mb-2">
      <span class="small muted">Threat score</span> <span class="strong">${escapeHtml(String(threat.score ?? 0))}/100</span>
      ${riskBadge(threat.level || 'NONE')}
      ${threat.hard_block ? badge('HARD BLOCK', 'red') : ''}
      ${(threat.categories || []).map((cat) => `<span class="chip neutral">${escapeHtml(humanizeKey(cat))}</span>`).join('')}
    </div>
    ${findings.length ? findings.map((f) => `
      <div class="callout ${f.hard_block ? 'red' : 'amber'} mb-2">
        <div class="row-wrap"><span class="chip ${f.hard_block ? 'red' : 'amber'}">${escapeHtml(f.code)}</span><span class="strong small">${escapeHtml(f.message)}</span><span class="small muted">${escapeHtml(String(f.score))} pts - ${escapeHtml(f.severity)}${f.source ? ` - ${escapeHtml(f.source)}` : ''}</span></div>
        ${f.matched ? `<div class="xsmall muted mt-1 break">matched: ${escapeHtml(f.matched)}</div>` : ''}
      </div>`).join('') : '<p class="muted small">No deterministic threat indicators were found in the instruction or arguments.</p>'}`;
}

export function fullExplainHtml(explain) {
  if (!explain) return '<p class="muted small">No explainability data stored.</p>';
  const overlays = explain.overlays || [];
  return `
    ${overlays.length ? `<div class="stack mb-2">${overlays.map((o) => `<div class="callout ${o.type === 'threat_block' || o.type === 'validation_block' ? 'red' : 'amber'}"><span class="strong">${escapeHtml(humanizeKey(o.type))}</span> - ${escapeHtml(o.detail || '')}</div>`).join('')}</div>` : ''}
    <h4 class="mb-2">Pipeline trace</h4>
    ${stagesHtml(explain)}
    <hr class="divider">
    <h4 class="mb-2">Policy evaluation</h4>
    ${policyHtml(explain.policy)}
    <hr class="divider">
    <h4 class="mb-2">Risk breakdown</h4>
    ${riskHtml(explain.risk)}
    <hr class="divider">
    <h4 class="mb-2">Threat analysis</h4>
    ${threatHtml(explain.threat)}
    <hr class="divider">
    <h4 class="mb-2">Validated arguments</h4>
    <pre class="code-block">${escapeHtml(pretty(explain.validation?.arguments ?? {}))}</pre>`;
}

export function actionDetailHtml(action) {
  if (!action) return '';
  const approval = action.approval;
  return `
    <div class="row-wrap mb-2">
      ${decisionBadge(action.decision)} ${statusBadge(action.status)} ${riskBadge(action.risk_level)}
      <span class="chip neutral">risk ${escapeHtml(String(action.risk_score ?? 0))}/100</span>
      <span class="chip neutral">threat ${escapeHtml(String(action.threat_score ?? 0))}/100</span>
      ${action.source ? `<span class="chip neutral">${escapeHtml(action.source)}</span>` : ''}
    </div>
    <div class="callout ${action.decision === 'DENY' ? 'red' : action.decision === 'REQUIRE_APPROVAL' ? 'amber' : 'green'} mb-2">${escapeHtml(action.reason || '')}</div>
    <dl class="kv mb-2">
      <dt>Request ID</dt><dd class="mono break">${escapeHtml(action.request_id || action.id)}</dd>
      <dt>Agent</dt><dd>${escapeHtml(action.agent_name || '--')}</dd>
      <dt>Tool</dt><dd><span class="chip">${escapeHtml(action.tool || '--')}</span></dd>
      <dt>Arguments</dt><dd><pre class="code-block">${escapeHtml(pretty(action.arguments || {}))}</pre></dd>
      <dt>Submitted by</dt><dd>${escapeHtml(action.user_id || '--')}</dd>
      <dt>Timestamp</dt><dd>${escapeHtml(fmtTime(action.created_at))} <span class="muted small">(${escapeHtml(timeAgo(action.created_at))})</span></dd>
      <dt>Duration</dt><dd>${escapeHtml(String(action.duration_ms ?? 0))} ms</dd>
      ${action.executed_at ? `<dt>Executed at</dt><dd>${escapeHtml(fmtTime(action.executed_at))}</dd>` : ''}
      ${action.error ? `<dt>Error</dt><dd class="effect-DENY">${escapeHtml(action.error)}</dd>` : ''}
      ${approval ? `<dt>Approval</dt><dd>${statusBadge(approval.status)} ${approval.approved_by ? `by ${escapeHtml(approval.approved_by)}` : ''} ${approval.decision_note ? `<span class="muted small">- ${escapeHtml(approval.decision_note)}</span>` : ''}${approval.rejection_reason ? `<span class="muted small">- ${escapeHtml(approval.rejection_reason)}</span>` : ''}</dd>` : ''}
    </dl>
    ${action.result && Object.keys(action.result || {}).length ? `<h4 class="mb-2">Tool result</h4><pre class="code-block mb-2">${escapeHtml(pretty(action.result))}</pre>` : ''}
    <h4 class="mb-2">Explainability</h4>
    ${fullExplainHtml(action.explainability || {})}`;
}

export function explainSummaryRow(explain) {
  const policy = explain?.policy;
  const risk = explain?.risk;
  const threat = explain?.threat;
  return `<span class="row-wrap">${policy ? decisionBadge(policy.decision) : ''}${risk ? riskBadge(risk.level) : ''}${threat?.hard_block ? badge('THREAT BLOCK', 'red') : ''}</span>`;
}

export function sectionTitle(iconName, title) {
  return `<span class="panel-title">${icon(iconName, 16)} ${escapeHtml(title)}</span>`;
}

export function jsonBlock(value) {
  return `<pre class="code-block">${escapeHtml(pretty(value))}</pre>`;
}

export function loadingHtml(label) {
  return `<div class="loading-block"><span class="spinner lg"></span><span>${escapeHtml(label || 'Loading...')}</span></div>`;
}

export function errorBanner(message) {
  return `<div class="banner red"><div class="grow"><div class="banner-title">Something went wrong</div><div class="banner-text">${escapeHtml(message || 'Request failed')}</div></div></div>`;
}
