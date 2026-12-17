import http from 'node:http';
import readline from 'node:readline';
import { executeWorkflowAudit } from './workflowAuditor.mjs';

export const MCP_TOOLS = [
  {
    name: 'supply-chain-pinning-audit',
    description: 'Check GitHub Actions YAML uses: steps for mutable @v4/@main tags vs immutable 40-char commit SHA pins.',
    inputSchema: {
      type: 'object',
      properties: {
        workflowYaml: { type: 'string' },
        strictShaPinning: { type: 'boolean' },
      },
      required: ['workflowYaml'],
    },
  },
  {
    name: 'security-injection-scan',
    description: 'Audit GitHub Actions workflows for pull_request_target fork checkouts, write-all GITHUB_TOKEN scopes, and untrusted ${{ github.event... }} shell injections.',
    inputSchema: {
      type: 'object',
      properties: {
        workflowYaml: { type: 'string' },
      },
      required: ['workflowYaml'],
    },
  },
  {
    name: 'runner-cost-projection',
    description: 'Calculate monthly Ubuntu ($0.008/min), Windows ($0.016/min), and macOS ($0.08/min 10x) runner burn and missing concurrency cancellations.',
    inputSchema: {
      type: 'object',
      properties: {
        workflowYaml: { type: 'string' },
        monthlyRuns: { type: 'integer' },
        avgMinutesPerJob: { type: 'number' },
      },
      required: ['workflowYaml'],
    },
  },
];

export async function handleMcpJsonRpc(request, { ppeBilling = null } = {}) {
  if (!request || typeof request !== 'object') {
    return { jsonrpc: '2.0', id: null, error: { code: -32600, message: 'Invalid JSON-RPC request' } };
  }
  const id = request.id ?? null;
  const method = request.method;

  if (method === 'initialize') {
    return {
      jsonrpc: '2.0',
      id,
      result: {
        protocolVersion: '2024-11-05',
        serverInfo: { name: 'actions-cicd-security-cost-mcp', version: '1.0.0' },
        capabilities: { tools: {} },
      },
    };
  }

  if (method === 'notifications/initialized') return null;

  if (method === 'tools/list') {
    return { jsonrpc: '2.0', id, result: { tools: MCP_TOOLS } };
  }

  if (method === 'tools/call') {
    const toolName = request.params?.name;
    const args = request.params?.arguments || {};
    if (!['supply-chain-pinning-audit', 'security-injection-scan', 'runner-cost-projection'].includes(toolName)) {
      return { jsonrpc: '2.0', id, error: { code: -32601, message: `Unknown MCP tool: ${toolName}` } };
    }
    const res = await executeWorkflowAudit(args, { mode: toolName, ppeBilling });
    return {
      jsonrpc: '2.0',
      id,
      result: {
        content: [{ type: 'text', text: JSON.stringify(res, null, 2) }],
        isError: res.verdict === 'HALTED_BY_CHARGE_LIMIT',
      },
    };
  }

  return { jsonrpc: '2.0', id, error: { code: -32601, message: `Method not found: ${method}` } };
}

export function startMcpStdioServer({ ppeBilling = null } = {}) {
  const rl = readline.createInterface({ input: process.stdin, terminal: false });
  rl.on('line', async (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    try {
      const req = JSON.parse(trimmed);
      const res = await handleMcpJsonRpc(req, { ppeBilling });
      if (res) process.stdout.write(JSON.stringify(res) + '\n');
    } catch (err) {
      process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32700, message: err.message } }) + '\n');
    }
  });
  return rl;
}

export function createMcpHttpServer({ ppeBilling = null } = {}) {
  return http.createServer(async (req, res) => {
    if (req.method === 'GET' && (req.url === '/' || req.url === '/health')) {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true, actor: 'actions-cicd-security-cost-mcp', mcpReady: true, tools: MCP_TOOLS.map((t) => t.name) }));
      return;
    }
    if (req.method === 'POST' && req.url?.startsWith('/mcp')) {
      const chunks = [];
      for await (const ch of req) chunks.push(ch);
      try {
        const body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        const rpcRes = await handleMcpJsonRpc(body, { ppeBilling });
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(rpcRes ? JSON.stringify(rpcRes) : '');
      } catch (err) {
        res.writeHead(400, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32700, message: err.message } }));
      }
      return;
    }
    res.writeHead(404, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: 'Not found' }));
  });
}
