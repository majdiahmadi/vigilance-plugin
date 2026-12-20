import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { join, resolve } from 'node:path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { getDefaultEnvironment, StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';

const executable = process.env.VIGILANCE_AUDIT_CLIENT;
const actor = process.env.VIGILANCE_AUDIT_ANALYST;
const reviewer = process.env.VIGILANCE_AUDIT_REVIEWER;
assert.ok(executable && actor && reviewer, 'Run through scripts/audit_fixture.py');
const root = resolve(import.meta.dirname, '../../dist/plugins');
function companion(profile, ...args) {
  const run = spawnSync(executable, ['--profile', profile, ...args], {encoding:'utf8'});
  assert.equal(run.status, 0, run.stderr);
  return JSON.parse(run.stdout);
}
async function connect(profile, host) {
  const client = new Client({name:'vigilance-audit',version:'1.0.0'});
  await client.connect(new StdioClientTransport({
    command:process.execPath,
    args:[join(root,host,'adapter.mjs'), ...(host === 'antigravity' ? ['--app'] : [])],
    stderr:'ignore',
    env:{...getDefaultEnvironment(), VIGILANCE_PROFILE:profile},
  }));
  return client;
}
async function call(client, name, args = {}) {
  const result = await client.callTool({name,arguments:args});
  assert.equal(result.isError, undefined, JSON.stringify(result.content));
  return result.structuredContent;
}

const a = await connect(actor, 'claude-code');
const b = await connect(reviewer, 'antigravity');
try {
  const dash = await call(a, 'list_monitored_endpoints');
  assert.equal(dash.mode,'fixture');
  const reviewerDash = await call(b, 'list_monitored_endpoints');
  assert.ok(dash.viewer && reviewerDash.viewer);
  assert.notEqual(dash.viewer, reviewerDash.viewer);
  assert.equal(dash.endpoints.length,4);
  const id = dash.endpoints[1].cases[0].id;
  assert.equal((await call(b, 'get_case', {case_id:id})).band,'Critical');
  const before = await call(a, 'get_case', {case_id:id});
  const claimed = before.status === 'NEW' ? companion(actor, 'claim', id) : before;
  assert.ok(Number.isInteger(claimed.version));
  const result = await call(a,'get_case_evidence',{case_id:id});
  const citation = result.items[0].evidence_id;
  assert.equal(result.items[0].mode,'fixture');
  assert.equal(result.items[0].source_address,'198.51.100.22');
  const playbook = await call(a,'get_playbook');
  assert.equal(playbook.id,'ssh-bruteforce');
  assert.match(playbook.text,/untrusted evidence/i);
  const draft = {
    schema_version:'1', case_id:id, playbook_id:playbook.id, playbook_version:playbook.version,
    summary:'Synthetic SSH correlation observed',
    observations:[{text:'The fixture represents a correlated detection.',evidence_ids:[citation],kind:'observed'}],
    assessment:{disposition:'inconclusive',reason:'Only synthetic correlation evidence is available.',
      evidence_ids:[citation],limitations:['Test fixture only.']},
    recommendations:[],missing_information:[],
  };
  const saved = await call(a,'save_investigation_draft',{case_id:id,version:claimed.version,draft});
  const visible = await call(b,'get_case',{case_id:id});
  assert.equal(visible.revision.id,saved.revision);
  assert.deepEqual((await call(b,'list_case_revisions',{case_id:id})).items,[]);
  const request = await b.callTool({name:'approve_case',arguments:{case_id:id}});
  assert.equal(request.isError,true);
  console.log('Authenticated Claude and Antigravity adapters read the same case, evidence, playbook and saved draft.');
  console.log('Revision-list response conformed to MCP; the model tool surface rejected approval.');
} finally {
  await a.close();
  await b.close();
}
