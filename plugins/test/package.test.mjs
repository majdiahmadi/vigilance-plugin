import assert from 'node:assert/strict';
import { test } from 'node:test';
import { resolve } from 'node:path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';

async function connect(host) {
  const transport = new StdioClientTransport({
    command: process.execPath,
    args: [resolve('../dist/plugins', host, 'adapter.mjs'), ...(host === 'antigravity' ? ['--app'] : [])],
    stderr:'ignore',
  });
  const client = new Client({name:'vigilance-test',version:'1.0.0'});
  await client.connect(transport);
  return client;
}

test('Claude stdio adapter exposes only scoped MCP tools', async () => {
  const client = await connect('claude-code');
  try {
    const {tools} = await client.listTools();
    assert.deepEqual(tools.map(item => item.name).sort(), [
      'get_case','get_case_evidence','get_playbook','get_workspace_status','list_case_revisions',
      'list_cases','list_monitored_endpoints','refresh_case_evidence','save_investigation_draft',
    ]);
    const invalid = await client.callTool({name:'get_case',arguments:{case_id:'../admin'}});
    assert.equal(invalid.isError,true);
  } finally { await client.close(); }
});

test('Antigravity stdio server negotiates side pane and serves bundled resource', async () => {
  const client = await connect('antigravity');
  try {
    const {tools} = await client.listTools();
    const open = tools.find(tool => tool.name === 'open_vigilance');
    assert.equal(open._meta['com.google.antigravity/ui'].entrypoints[0].type,'aux_pane');
    const {contents:[page]} = await client.readResource({uri:open._meta.ui.resourceUri});
    assert.equal(page.mimeType,'text/html;profile=mcp-app');
    assert.match(page.text,/prefers-reduced-motion/);
    assert.doesNotMatch(page.text,/BUNDLED_APP/);
    assert.deepEqual(page._meta.ui.csp.connectDomains,[]);
  } finally { await client.close(); }
});

test('packages include distinct original PNG fish frames', async () => {
  const {highFrames,criticalFrames} = await import('../../dist/plugins/claude-code/hooks/fish.js');
  for (const frame of [...highFrames,...criticalFrames]) {
    assert.equal(Buffer.from(frame,'base64').subarray(0,8).toString('hex'),'89504e470d0a1a0a');
  }
  assert.notEqual(highFrames[0],criticalFrames[0]);
});
