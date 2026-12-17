import yaml from 'js-yaml';

const FULL_SHA_RX = /@[a-f0-9]{40}$/i;
const UNTRUSTED_EXPR_RX = /\$\{\{\s*github\.event\.(?:issue|pull_request|comment|head_ref|discussion|review|commits)[^}]*\}\}/gi;
const GH_TOKEN_RX = /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b/;

const RUNNER_RATE_PER_MIN = {
  ubuntu: 0.008,
  linux: 0.008,
  windows: 0.016,
  macos: 0.08,
};

function resolveRunnerRate(runsOn) {
  const raw = Array.isArray(runsOn) ? runsOn.join(' ') : String(runsOn || 'ubuntu-latest');
  const lower = raw.toLowerCase();
  if (lower.includes('macos')) return { runnerClass: 'macos (10x)', rateUsdPerMin: RUNNER_RATE_PER_MIN.macos };
  if (lower.includes('windows')) return { runnerClass: 'windows (2x)', rateUsdPerMin: RUNNER_RATE_PER_MIN.windows };
  if (lower.includes('self-hosted')) return { runnerClass: 'self-hosted', rateUsdPerMin: 0 };
  return { runnerClass: 'ubuntu (1x)', rateUsdPerMin: RUNNER_RATE_PER_MIN.ubuntu };
}

function parseWorkflowYamlSafe(workflowYaml) {
  const text = String(workflowYaml || '');
  if (!text.trim()) {
    throw new Error('Empty workflowYaml input.');
  }
  if (GH_TOKEN_RX.test(text)) {
    throw new Error('REJECTED_PII_SECRET: Detected live GitHub PAT token in YAML. Strip real secrets before cloud audit.');
  }
  const doc = yaml.load(text, { schema: yaml.JSON_SCHEMA });
  if (!doc || typeof doc !== 'object') {
    throw new Error('Invalid GitHub Actions YAML structure.');
  }
  return doc;
}

export function auditSupplyChainPinning(doc, { strictShaPinning = true } = {}) {
  const findings = [];
  let unpinnedActionsCount = 0;
  let totalUsesCount = 0;
  const jobs = doc.jobs && typeof doc.jobs === 'object' ? doc.jobs : {};

  for (const [jobId, job] of Object.entries(jobs)) {
    const steps = Array.isArray(job?.steps) ? job.steps : [];
    steps.forEach((step, idx) => {
      const uses = typeof step?.uses === 'string' ? step.uses.trim() : '';
      if (!uses || uses.startsWith('./') || uses.startsWith('docker://')) return;
      totalUsesCount += 1;
      if (!FULL_SHA_RX.test(uses)) {
        unpinnedActionsCount += 1;
        findings.push({
          severity: strictShaPinning ? 'HIGH' : 'WARN',
          code: 'UNPINNED_ACTION_TAG',
          job: jobId,
          detail: `Step #${idx + 1} uses mutable reference "${uses}" instead of an immutable 40-char commit SHA.`,
          fix: `Pin "${uses.split('@')[0]}@<40-char-full-commit-sha> # ${uses.split('@')[1] || 'v4'}"`,
        });
      }
    });
  }

  return { totalUsesCount, unpinnedActionsCount, findings };
}

export function auditSecurityAndInjection(doc) {
  const findings = [];
  const onBlock = doc.on ?? doc['true'];
  const triggers = typeof onBlock === 'string'
    ? [onBlock]
    : Array.isArray(onBlock)
      ? onBlock.map(String)
      : onBlock && typeof onBlock === 'object'
        ? Object.keys(onBlock)
        : [];
  const hasPrTarget = triggers.includes('pull_request_target');

  if (doc.permissions === 'write-all') {
    findings.push({
      severity: 'CRITICAL',
      code: 'OVERBROAD_WRITE_ALL_PERMISSIONS',
      job: 'workflow',
      detail: 'Top-level "permissions: write-all" grants full write scope to GITHUB_TOKEN across every job.',
      fix: 'Set top-level "permissions: { contents: read }" and elevate individual jobs explicitly.',
    });
  } else if (!doc.permissions) {
    findings.push({
      severity: 'WARN',
      code: 'MISSING_EXPLICIT_PERMISSIONS',
      job: 'workflow',
      detail: 'Missing top-level "permissions:" block; defaults depend on repository organization settings.',
      fix: 'Add explicit "permissions: read-all" or granular per-scope permissions.',
    });
  }

  const jobs = doc.jobs && typeof doc.jobs === 'object' ? doc.jobs : {};
  for (const [jobId, job] of Object.entries(jobs)) {
    if (job?.permissions === 'write-all') {
      findings.push({
        severity: 'CRITICAL',
        code: 'JOB_WRITE_ALL_PERMISSIONS',
        job: jobId,
        detail: `Job "${jobId}" sets "permissions: write-all".`,
        fix: 'Scope permissions strictly to least-privilege scopes (e.g. contents: read, pull-requests: write).',
      });
    }

    const steps = Array.isArray(job?.steps) ? job.steps : [];
    steps.forEach((step, idx) => {
      const uses = String(step?.uses || '');
      const refVal = String(step?.with?.ref || '');
      if (hasPrTarget && uses.startsWith('actions/checkout') && /github\.event\.pull_request\.head/i.test(refVal)) {
        findings.push({
          severity: 'CRITICAL',
          code: 'PULL_REQUEST_TARGET_CHECKOUT_PWN',
          job: jobId,
          detail: `Step #${idx + 1} checks out untrusted fork PR head inside a privileged pull_request_target trigger.`,
          fix: 'Never execute untrusted PR code in pull_request_target; switch to pull_request or isolate artifact downloads.',
        });
      }

      const runScript = typeof step?.run === 'string' ? step.run : '';
      if (runScript) {
        const matches = runScript.match(UNTRUSTED_EXPR_RX) || [];
        if (matches.length > 0) {
          findings.push({
            severity: 'CRITICAL',
            code: 'WORKFLOW_SCRIPT_INJECTION',
            job: jobId,
            detail: `Step #${idx + 1} interpolates untrusted event context (${matches[0]}) directly inside shell run script.`,
            fix: 'Pass untrusted strings through step "env:" variables and quote "$VAR" inside bash.',
          });
        }
      }
    });
  }

  return { findings };
}

export function projectRunnerCost(doc, { monthlyRuns = 200, avgMinutesPerJob = 6 } = {}) {
  const runs = Math.max(1, Number(monthlyRuns) || 200);
  const mins = Math.max(1, Number(avgMinutesPerJob) || 6);
  const jobs = doc.jobs && typeof doc.jobs === 'object' ? doc.jobs : {};

  let estimatedMonthlyUsd = 0;
  let hasMacos = false;
  const breakdown = [];
  const savingsTips = [];

  for (const [jobId, job] of Object.entries(jobs)) {
    const { runnerClass, rateUsdPerMin } = resolveRunnerRate(job?.['runs-on']);
    if (runnerClass.startsWith('macos')) hasMacos = true;
    const matrixCount = Array.isArray(job?.strategy?.matrix?.os) ? job.strategy.matrix.os.length : 1;
    const jobMonthlyUsd = Math.round(runs * mins * rateUsdPerMin * matrixCount * 100) / 100;
    estimatedMonthlyUsd = Math.round((estimatedMonthlyUsd + jobMonthlyUsd) * 100) / 100;
    breakdown.push({ job: jobId, runnerClass, rateUsdPerMin, matrixCount, estimatedMonthlyUsd: jobMonthlyUsd });
  }

  if (hasMacos) {
    savingsTips.push('macOS runners bill at $0.08/min (10x Ubuntu $0.008/min). Move lint/unit-test jobs to ubuntu-latest.');
  }
  if (!doc.concurrency) {
    savingsTips.push('Missing "concurrency: { group: ..., cancel-in-progress: true }" wastes duplicate runner minutes on rapid pushes.');
  }

  return { estimatedMonthlyUsd, breakdown, savingsTips };
}

export async function executeWorkflowAudit(payload = {}, { mode = 'batch_all', ppeBilling = null } = {}) {
  const findings = [];
  let doc;
  try {
    doc = parseWorkflowYamlSafe(payload.workflowYaml);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    const isSecret = msg.startsWith('REJECTED_PII_SECRET');
    return {
      mode,
      verdict: 'BLOCK',
      unpinnedActionsCount: 0,
      criticalFindingsCount: 1,
      estimatedMonthlyUsd: 0,
      savingsTips: [],
      findings: [{ severity: 'CRITICAL', code: isSecret ? 'REJECTED_LIVE_SECRET' : 'INVALID_YAML', job: 'workflow', detail: msg, fix: 'Remove live tokens or fix YAML syntax.' }],
      upgradeNote: 'Upgrade team prompt-cache & CI guardrails via $49 Claude Guardrail Kit / $99 Enterprise Kit at https://tryouraitools.com/kit/',
    };
  }

  let unpinnedActionsCount = 0;
  let estimatedMonthlyUsd = 0;
  let savingsTips = [];

  if (mode === 'batch_all' || mode === 'supply-chain-pinning' || mode === 'supply-chain-pinning-audit') {
    if (ppeBilling) {
      const ch = await ppeBilling.charge('supply-chain-pinning-audit', 1);
      if (ch.eventChargeLimitReached) {
        return { mode, verdict: 'HALTED_BY_CHARGE_LIMIT', unpinnedActionsCount: 0, criticalFindingsCount: 0, estimatedMonthlyUsd: 0, savingsTips: [], findings: [] };
      }
    }
    const pin = auditSupplyChainPinning(doc, { strictShaPinning: payload.strictShaPinning !== false });
    unpinnedActionsCount = pin.unpinnedActionsCount;
    findings.push(...pin.findings);
  }

  if (mode === 'batch_all' || mode === 'injection-permissions' || mode === 'security-injection-scan') {
    let runSec = true;
    if (ppeBilling) {
      const ch = await ppeBilling.charge('security-injection-scan', 1);
      if (ch.eventChargeLimitReached) runSec = false;
    }
    if (runSec) {
      const sec = auditSecurityAndInjection(doc);
      findings.push(...sec.findings);
    }
  }

  if (mode === 'batch_all' || mode === 'runner-cost' || mode === 'runner-cost-projection') {
    let runCost = true;
    if (ppeBilling) {
      const ch = await ppeBilling.charge('runner-cost-projection', 1);
      if (ch.eventChargeLimitReached) runCost = false;
    }
    if (runCost) {
      const cost = projectRunnerCost(doc, {
        monthlyRuns: payload.monthlyRuns,
        avgMinutesPerJob: payload.avgMinutesPerJob,
      });
      estimatedMonthlyUsd = cost.estimatedMonthlyUsd;
      savingsTips = cost.savingsTips;
    }
  }

  const criticalFindingsCount = findings.filter((f) => f.severity === 'CRITICAL').length;
  const highFindingsCount = findings.filter((f) => f.severity === 'HIGH').length;
  const verdict = criticalFindingsCount > 0 || highFindingsCount > 0 ? 'BLOCK' : findings.length > 0 ? 'WARN' : 'PASS';

  return {
    mode,
    verdict,
    unpinnedActionsCount,
    criticalFindingsCount,
    estimatedMonthlyUsd,
    savingsTips,
    findings,
    upgradeNote: 'Upgrade team prompt-cache & CI guardrails via $49 Claude Guardrail Kit / $99 Enterprise Kit at https://tryouraitools.com/kit/',
  };
}
