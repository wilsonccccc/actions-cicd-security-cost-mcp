import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { runActionsAuditorActor } from '../src/main.mjs';
import { handleMcpJsonRpc } from '../src/mcpServer.mjs';
import { createPpeBilling } from '../src/ppeBilling.mjs';

const UNSAFE_WORKFLOW = `
name: Risky PR Target
on: pull_request_target
permissions: write-all
jobs:
  build:
    runs-on: macos-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: \${{ github.event.pull_request.head.sha }}
      - run: |
          echo "PR Title: \${{ github.event.pull_request.title }}"
`;

const SAFE_WORKFLOW = `
name: Hardened CI
on: [push, pull_request]
permissions: read-all
concurrency:
  group: ci-\${{ github.ref }}
  cancel-in-progress: true
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
      - run: npm test
`;

test('flags unpinned @v4 tags, pull_request_target injection, write-all & calculates macOS 10x spend', async () => {
  const tmpStorage = fs.mkdtempSync(path.resolve('.tmp-test-gha-'));
  try {
    const out = await runActionsAuditorActor({
      storageDir: tmpStorage,
      input: {
        mode: 'batch_all',
        workflowYaml: UNSAFE_WORKFLOW,
        monthlyRuns: 200,
        avgMinutesPerJob: 6,
        strictShaPinning: true,
      },
    });
    const r = out.results[0];
    assert.equal(r.verdict, 'BLOCK');
    assert.equal(r.unpinnedActionsCount, 1);
    assert.ok(r.criticalFindingsCount >= 3);
    assert.equal(r.estimatedMonthlyUsd, 96);
    const codes = r.findings.map((f) => f.code);
    assert.ok(codes.includes('UNPINNED_ACTION_TAG'));
    assert.ok(codes.includes('OVERBROAD_WRITE_ALL_PERMISSIONS'));
    assert.ok(codes.includes('PULL_REQUEST_TARGET_CHECKOUT_PWN'));
    assert.ok(codes.includes('WORKFLOW_SCRIPT_INJECTION'));
    assert.ok(r.savingsTips.some((t) => t.includes('10x')));

    const safeOut = await runActionsAuditorActor({
      storageDir: tmpStorage,
      input: { mode: 'batch_all', workflowYaml: SAFE_WORKFLOW, monthlyRuns: 200, avgMinutesPerJob: 6 },
    });
    assert.equal(safeOut.results[0].verdict, 'PASS');
    assert.equal(safeOut.results[0].unpinnedActionsCount, 0);
    assert.equal(safeOut.results[0].estimatedMonthlyUsd, 9.6);
  } finally {
    fs.rmSync(tmpStorage, { recursive: true, force: true });
  }
});

test('PPE Actor.charge() & eventChargeLimitReached stops mid-batch & rejects live ghp_ token', async () => {
  const calls = [];
  const mockSdk = {
    async init() {},
    async pushData() {},
    async setValue() {},
    async exit() {},
    async charge({ eventName, count }) {
      calls.push(eventName);
      if (eventName === 'security-injection-scan') {
        return { eventChargeLimitReached: true, chargedCount: 1 };
      }
      return { eventChargeLimitReached: false, chargedCount: count };
    },
  };

  const tmpStorage = fs.mkdtempSync(path.resolve('.tmp-test-gha-ppe-'));
  try {
    const out = await runActionsAuditorActor({
      storageDir: tmpStorage,
      actorSdk: mockSdk,
      input: { mode: 'batch_all', workflowYaml: SAFE_WORKFLOW },
    });
    assert.deepEqual(calls, ['actor-start', 'supply-chain-pinning-audit', 'security-injection-scan']);
    assert.equal(out.ppeSummary.haltedByChargeLimit, true);
    assert.equal(out.ppeSummary.totalEstimatedUsd, 0.0095);

    const fakePat = 'ghp_' + '1234567890abcdef1234567890abcdef1234';
    const secReject = await runActionsAuditorActor({
      storageDir: tmpStorage,
      input: { mode: 'batch_all', workflowYaml: `env:\n  TOK: ${fakePat}` },
    });
    assert.equal(secReject.results[0].verdict, 'BLOCK');
    assert.equal(secReject.results[0].findings[0].code, 'REJECTED_LIVE_SECRET');
  } finally {
    fs.rmSync(tmpStorage, { recursive: true, force: true });
  }
});

test('MCP JSON-RPC lists & bills Actor #6 tools accurately', async () => {
  const billed = [];
  const billing = createPpeBilling({
    actorSdk: {
      async charge({ eventName, count }) {
        billed.push(eventName);
        return { eventChargeLimitReached: false, chargedCount: count };
      },
    },
  });

  const listRes = await handleMcpJsonRpc({ jsonrpc: '2.0', id: 1, method: 'tools/list' }, { ppeBilling: billing });
  assert.deepEqual(listRes.result.tools.map((t) => t.name), [
    'supply-chain-pinning-audit',
    'security-injection-scan',
    'runner-cost-projection',
  ]);

  const callRes = await handleMcpJsonRpc({
    jsonrpc: '2.0',
    id: 2,
    method: 'tools/call',
    params: {
      name: 'runner-cost-projection',
      arguments: { workflowYaml: UNSAFE_WORKFLOW, monthlyRuns: 100, avgMinutesPerJob: 5 },
    },
  }, { ppeBilling: billing });
  const parsed = JSON.parse(callRes.result.content[0].text);
  assert.equal(parsed.estimatedMonthlyUsd, 40);
  assert.deepEqual(billed, ['runner-cost-projection']);
});
