import { App } from '@modelcontextprotocol/ext-apps';

const bridge = new App({name: 'Vigilance', version: '0.1.0'}, {});
const status = document.querySelector('#status');
const tanks = document.querySelector('#tanks');
const list = document.querySelector('#list');
const detail = document.querySelector('#detail');
let last = null;
let selected = null;
let detailEpoch = 0;
let listEpoch = 0;
let listContext;
let timer;
let pending = false;
let stopped = false;

const sprites = {
  High: ['......ooo.....','.....ogyyo....','o...oyyyyyoo..','oo.oyybbyyyo..','ooyyyyybyyyyoo',
         'oo.oyyyyoyyo..','o...oyoyyoo...','.....oooo.....'],
  Critical: ['.....rrrr.....','....rcccrr....','...rccccccr...','r..rcbbcbbcr..','rrrrccbcbbcrc.',
             'r.rcccccccrccr','..rcccrrrcrrr.','...rcccccrr...','....rrrrr.....'],
};
const colors = {o:'#b76c33',y:'#ffc16c',g:'#ffe3aa',b:'#241d29',r:'#a94d54',c:'#ff8a7c'};

function node(tag, text, cls) {
  const el = document.createElement(tag);
  if (text !== undefined) el.textContent = text;
  if (cls) el.className = cls;
  return el;
}
function action(text, run) {
  const button = node('button', text);
  button.type = 'button';
  button.onclick = async () => {
    try { await run(); } catch (error) { showStatus(error.message, true); }
  };
  return button;
}
function showStatus(text, warning) {
  if (status.textContent !== text) status.textContent = text;
  status.dataset.warning = String(warning);
}
async function call(name, args = {}) {
  const response = await bridge.callServerTool({name, arguments: args});
  const data = response.structuredContent ?? JSON.parse(response.content[0].text);
  if (response.isError || data.error) throw new Error(data.error ?? 'request_failed');
  return data;
}
function clearCases() {
  last = null;
  selected = null;
  listContext = undefined;
  listEpoch++;
  detailEpoch++;
  tanks.replaceChildren();
  for (const pane of [list, detail]) {
    pane.replaceChildren();
    pane.hidden = true;
  }
}
function fish(item, index) {
  const button = action('', () => renderCase(item.id));
  button.className = 'fish';
  button.dataset.band = item.band;
  button.setAttribute('aria-label', `${item.band} case ${item.id}`);
  const canvas = node('canvas');
  canvas.width = 14;
  canvas.height = 9;
  canvas.style.setProperty('--delay', `${-index * .31}s`);
  const context = canvas.getContext('2d');
  sprites[item.band].forEach((row, y) => [...row].forEach((color, x) => {
    if (color !== '.') {
      context.fillStyle = colors[color];
      context.fillRect(x, y, 1, 1);
    }
  }));
  button.append(canvas);
  return button;
}
function renderTanks(data) {
  const elements = data.endpoints.map(endpoint => {
    const tank = node('article', undefined, 'tank');
    const header = node('header');
    header.append(node('h2', endpoint.label), node('small', `${endpoint.high} High · ${endpoint.critical} Critical`));
    const water = node('div', undefined, 'water');
    const clear = ['connected', 'fixture'].includes(data.coverage.state) && !data.coverage.warning;
    water.append(...(endpoint.cases.length ? endpoint.cases.map(fish) : [
      node('p', clear ? 'No active qualifying cases' : 'Coverage unavailable or incomplete', 'empty'),
    ]));
    const foot = node('footer');
    foot.append(action(endpoint.overflow ? `Case list · ${endpoint.overflow} more` : 'Case list',
      () => renderList(endpoint.id, endpoint.label, 0, true)));
    tank.append(header, water, foot);
    return tank;
  });
  if (!elements.length) {
    elements.push(node('p', data.role === 'admin'
      ? 'No endpoints selected. Use vigilance agents and vigilance endpoint select in your terminal.'
      : 'No endpoints selected. Ask a workspace administrator to select enrolled agents.', 'empty'));
  }
  elements.push(action('Case history', () => renderList(undefined, 'Case history', 0, false)));
  tanks.replaceChildren(...elements);
}
async function renderList(endpoint, label, offset, active) {
  const epoch = ++listEpoch;
  const response = await call('list_cases', {endpoint, offset, active});
  if (epoch !== listEpoch) return;
  listContext = {endpoint, label, offset, active};
  const rows = node('ul', undefined, 'items');
  for (const item of response.items) {
    const li = node('li');
    li.append(action(`${item.band} · ${item.status.replaceAll('_',' ')} · ${item.last}`,
      () => renderCase(item.id)));
    rows.append(li);
  }
  list.replaceChildren(node('h2', label), rows.children.length ? rows : node('p','No matching cases.'));
  if (offset) list.append(action('Previous', () => renderList(endpoint, label, Math.max(0, offset - 25), active)));
  if (response.next_offset !== null) {
    list.append(action('More cases', () => renderList(endpoint, label, response.next_offset, active)));
  }
  list.hidden = false;
}
function block(label, value) {
  const wrapper = node('div');
  wrapper.append(node('dt', label), node('dd', value ?? 'Not available'));
  return wrapper;
}
function expandable(title, value) {
  const section = node('details');
  section.append(node('summary', title), node('pre', JSON.stringify(value, null, 2)));
  return section;
}
async function evidencePage(caseId, offset, region) {
  const data = await call('get_case_evidence', {case_id: caseId, offset});
  const entries = data.items.map(item => expandable(
    `${item.kind} · rule ${item.rule_id} · ${item.at}`, item));
  if (offset) entries.push(action('Previous evidence', () => evidencePage(caseId, Math.max(0, offset - 20), region)));
  if (data.next_offset !== null) {
    entries.push(action('More evidence', () => evidencePage(caseId, data.next_offset, region)));
  }
  region.replaceChildren(...entries);
}
async function renderCase(id, keepFocus = false) {
  const epoch = ++detailEpoch;
  const item = await call('get_case', {case_id: id});
  if (epoch !== detailEpoch) return;
  selected = id;
  const hit = item.latest_detection ?? {};
  const values = node('dl');
  for (const [label, value] of [
    ['Endpoint', `${item.endpoint_label} · ${item.endpoint_name} (${item.endpoint})`],
    ['Endpoint address', hit.endpoint_address], ['Source address', hit.source_address], ['Target account', hit.account],
    ['Case priority', `${item.band} · ${item.mapping_reason}`],
    ['Latest detection', hit.rule_id ? `${hit.rule_id} · Wazuh level ${hit.level} · ${hit.description ?? 'Description unavailable'}` : null],
    ['First observed (UTC)', item.first], ['Last observed (UTC)', item.last],
    ['Deduplicated detection records', item.match_count], ['Observed authentication outcome', item.observed_outcomes.join(', ') || 'Inconclusive'],
    ['Status', item.status.replaceAll('_', ' ')], ['Owner', item.owner_name ?? 'Unassigned'],
  ]) values.append(block(label, value));
  const evidence = node('div');
  const evidencePanel = node('details');
  evidencePanel.append(node('summary', 'Cited evidence and source references'), evidence);
  evidencePanel.ontoggle = () => {
    if (evidencePanel.open && !evidence.children.length) {
      evidencePage(id, 0, evidence).catch(error => evidence.replaceChildren(node('p', error.message)));
    }
  };
  const disclosure = node('p','Using the host agent may send authorized case evidence to its model provider.', 'muted small');
  const start = action('Ask host agent to investigate', async () => {
    await bridge.sendMessage({role: 'user', content: [{type:'text', text:
      `For Vigilance case ${id}, use the Vigilance SSH brute-force playbook and scoped evidence. Explain findings with citations and coverage limits. Prepare a draft for human review.`}]});
  });
  start.setAttribute('aria-describedby', 'agent-disclosure');
  disclosure.id = 'agent-disclosure';
  const controls = node('div', undefined, 'row');
  controls.append(start);
  if (!['APPROVED','RESOLVED'].includes(item.status)) {
    controls.append(action('Refresh case evidence', async () => {
      const result = await call('refresh_case_evidence', {case_id: id});
      await renderCase(id);
      detail.prepend(node('p', `Evidence refresh: ${result.state}. ${result.added} records added.`, 'muted'));
    }));
  }
  const heading = node('h2', hit.mode === 'fixture' ? 'Synthetic case' : 'SSH brute-force case');
  heading.tabIndex = -1;
  detail.replaceChildren(heading, node('p', id, 'muted small'), values, disclosure, controls,
    node('p', item.coverage.limits, 'muted small'), evidencePanel,
    expandable('Current investigation revision', item.revision || 'No draft'),
    expandable('Discussion and review', {comments: item.comments, reviews: item.reviews, timeline: item.timeline}),
    node('p', `Human controls are in the terminal. Run vigilance case ${id} to inspect the current revision.`, 'muted small'));
  detail.hidden = false;
  if (!keepFocus) heading.focus();
}
async function refresh() {
  if (pending || document.hidden || stopped) return;
  pending = true;
  try {
    const data = await call('list_monitored_endpoints');
    if (last && (data.viewer !== last.viewer || data.workspace !== last.workspace || data.mode !== last.mode)) {
      clearCases();
    }
    const checked = data.coverage.last_success ?? 'No successful refresh';
    const stale = !['connected','fixture'].includes(data.coverage.state) || !!data.coverage.warning;
    showStatus(`${data.workspace} · ${data.mode === 'fixture' ? 'Synthetic fixtures' : 'Live Wazuh'} · ${data.coverage.state.replaceAll('_',' ')} · ${checked}${data.coverage.warning ? ' · ' + data.coverage.warning.replaceAll('_',' ') : ''}`, stale);
    if (!last || data.revision !== last.revision || data.coverage.state !== last.coverage.state
      || data.coverage.warning !== last.coverage.warning) {
      const changed = last && data.revision !== last.revision;
      renderTanks(data);
      last = data;
      if (changed && selected && !detail.contains(document.activeElement) && !detail.querySelector('details[open]')) {
        try {
          await renderCase(selected, true);
        } catch (error) {
          if (error.message !== 'case_not_found') throw error;
          selected = null;
          detail.replaceChildren();
          detail.hidden = true;
        }
      }
      if (changed && listContext && !list.contains(document.activeElement)) {
        const {endpoint,label,offset,active} = listContext;
        await renderList(endpoint,label,offset,active);
      }
    }
  } catch (error) {
    if (['join_workspace_required','session_expired_or_revoked','session_required',
      'supported_os_credential_store_required','vigilance_client_unavailable'].includes(error.message)) {
      clearCases();
      showStatus('Join Workspace from your terminal with vigilance join <Core HTTPS URL> --name <name>. Return here and refresh.', true);
    } else {
      showStatus(`${last ? 'Stale snapshot' : 'Core unavailable'} · ${error.message.replaceAll('_',' ')}`, true);
    }
  } finally {
    pending = false;
  }
}
const motion = document.querySelector('#motion');
motion.onclick = () => {
  const next = document.body.dataset.still !== 'true';
  document.body.dataset.still = String(next);
  motion.textContent = next ? 'Resume motion' : 'Pause motion';
  motion.setAttribute('aria-pressed', String(next));
};
document.querySelector('#refresh').onclick = async () => {
  await refresh();
  if (selected) await renderCase(selected, true);
};
function teardown() {
  stopped = true;
  clearInterval(timer);
  clearCases();
}
bridge.ontoolresult = refresh;
bridge.onteardown = async () => { teardown(); return {}; };
window.addEventListener('pagehide', teardown);
document.addEventListener('visibilitychange', refresh);
void bridge.connect().then(() => {
  timer = setInterval(refresh, 5000);
  return refresh();
}).catch(() => showStatus('This view needs the Antigravity MCP App bridge.', true));
