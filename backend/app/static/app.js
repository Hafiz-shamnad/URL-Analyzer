'use strict';
const $ = selector => document.querySelector(selector);
const GROUPS = { address: 'Address', reputation: 'Reputation', connection: 'Connection', redirects: 'Redirects', page: 'Page', headers: 'Protection' };
const ICONS = {
  address: 'M10 14a4.5 4.5 0 0 0 6.5.3l3-3a4.5 4.5 0 0 0-6.4-6.4l-1.3 1.3M14 10a4.5 4.5 0 0 0-6.5-.3l-3 3a4.5 4.5 0 0 0 6.4 6.4l1.3-1.3',
  reputation: 'M12 3l7 3v5.5c0 4.3-2.9 7.7-7 9.5-4.1-1.8-7-5.2-7-9.5V6z',
  connection: 'M6 11h12v9H6zM8.5 11V8a3.5 3.5 0 0 1 7 0v3',
  redirects: 'M4 8h13l-4-4M20 16H7l4 4',
  page: 'M4 5h16v14H4zM4 9.5h16M7.5 13h6M7.5 16h9',
  headers: 'M4 5h16v6H4zM4 13h16v6H4zM7.5 8h.01M7.5 16h.01',
};
const MARKS = { pass: 'M4 9l3 3 6-7', warn: 'M8 3v6M8 13v.01', fail: 'M4 4l8 8M12 4l-8 8', unknown: 'M5 5.5a3 3 0 1 1 3.5 3V10M8.5 13v.01' };
const levelOf = check => ({ pass: ['Good'], warn: check.risk <= 3 ? ['Minor', 1] : ['Careful', 2], fail: ['Danger', 3], unknown: ['Unknown'] })[check.state];
const VERDICTS = { safe: 'Looks safe', careful: 'Be careful', danger: 'Dangerous' };
let data = null, show = 'problems', area = null;

// Text only: nothing from a checked site is ever treated as HTML
function make(tag, attributes = {}, ...children) {
  const svg = ['svg', 'path', 'g', 'rect', 'circle', 'defs', 'clipPath', 'radialGradient', 'linearGradient', 'stop', 'filter', 'feGaussianBlur', 'text'].includes(tag);
  const element = svg ? document.createElementNS('http://www.w3.org/2000/svg', tag) : document.createElement(tag);
  for (const [name, value] of Object.entries(attributes)) element.setAttribute(name, value);
  element.append(...children.filter(child => child !== null));
  return element;
}
const icon = (path, size = 24, name = '') => make('svg', { viewBox: `0 0 ${size} ${size}`, class: name, 'aria-hidden': 'true' }, make('path', { d: path }));
const pill = (label, level) => make('span', { class: 'pill' }, !level ? null : make('svg', { viewBox: '0 0 15 14', 'aria-hidden': 'true' },
  ...[5, 9, 14].map((h, i) => make('rect', { x: i * 5.5, y: 14 - h, width: 4, height: h, rx: 1.2, class: i < level ? '' : 'off' }))), label);

function drawBar(score) {
  const width = score * 10, stops = [[0, '#ff8f88'], [.3, '#ffab7d'], [.55, '#fbd07a'], [.8, '#a5e58f'], [1, '#86e58d']];
  $('#bar').replaceChildren(
    make('defs', {}, make('linearGradient', { id: 'heat', gradientUnits: 'userSpaceOnUse', x1: 0, x2: 1000, y1: 0, y2: 0 }, ...stops.map(([offset, color]) => make('stop', { offset, 'stop-color': color }))),
      make('filter', { id: 'soft', x: '-10%', y: '-50%', width: '120%', height: '220%' }, make('feGaussianBlur', { stdDeviation: 9 }))),
    make('rect', { width: 1000, height: 58, rx: 6, fill: '#e9edf3' }),
    make('rect', { id: 'glow', x: 4, y: 20, width: Math.max(0, width - 8), height: 46, fill: 'url(#heat)', filter: 'url(#soft)', opacity: .55 }),
    make('rect', { id: 'fill', width, height: 58, rx: 6, fill: 'url(#heat)' }),
    make('rect', { x: Math.min(996, width + 2), y: -2, width: 4, height: 62, rx: 1, fill: '#12161a' }));
  $('#bar').setAttribute('aria-label', `Safety score ${score} out of 100`);
}

// Before the first check, the flower shows what will be looked at
function drawFlower(flower = $('#flower'), groups = data.groups, mark = { safe: 'pass', careful: 'warn', danger: 'fail' }[data?.verdict]) {
  const petal = 'M0 0 L-56 -97 C-70 -121 -62 -131 -44 -140 C-22 -150 22 -150 44 -140 C62 -131 70 -121 56 -97 Z';
  flower.replaceChildren(make('defs', {},
    make('radialGradient', { id: `${flower.id}-bloom`, gradientUnits: 'userSpaceOnUse', cx: 0, cy: 0, r: 150 }, ...[[0, '#ff8a80'], [.28, '#ffa873'], [.5, '#fbcf78'], [.72, '#a9ec95'], [1, '#8eeb95']].map(([offset, color]) => make('stop', { offset, 'stop-color': color }))),
    make('filter', { id: `${flower.id}-mist`, x: '-20%', y: '-20%', width: '140%', height: '140%' }, make('feGaussianBlur', { stdDeviation: 5 })),
    make('clipPath', { id: `${flower.id}-petal` }, make('path', { d: petal }))));
  groups.forEach((group, i) => {
    const angle = i * 60, radians = angle * Math.PI / 180, x = Math.sin(radians) * 104, y = -Math.cos(radians) * 104;
    const label = group.count ? `${group.count} checks` : group.score === null ? 'Not checked' : `${group.score}%`;
    const item = make('g', { class: 'petal', role: 'button', tabindex: 0, 'aria-pressed': area === group.key, 'aria-label': `${group.label}: ${label}` },
      make('g', { transform: `rotate(${angle}) translate(0 -2)` }, make('path', { d: petal, class: 'base' }),
        make('g', { 'clip-path': `url(#${flower.id}-petal)` }, make('circle', { r: group.score === null ? 0 : 22 + group.score * 1.22, fill: `url(#${flower.id}-bloom)`, filter: `url(#${flower.id}-mist)` })),
        make('path', { d: petal, class: 'edge' })),
      make('text', { x, y: y - 1 }, group.score === null ? '–' : label), make('text', { x, y: y + 16 }, group.label));
    if (group.count) item.removeAttribute('aria-pressed');
    const choose = () => { if (!data) { location.hash = 'checks'; return; } area = area === group.key ? null : group.key; show = area ? 'all' : 'problems'; draw(); flower.querySelectorAll('.petal')[i].focus({ preventScroll: true }); };
    item.addEventListener('click', choose);
    item.addEventListener('keydown', event => { if (event.key === 'Enter' || event.key === ' ') { event.preventDefault(); choose(); } });
    flower.append(item);
  });
  flower.append(make('circle', { r: 24, fill: '#fff' }), make('path', { d: MARKS[mark], transform: 'translate(-12 -12) scale(1.5)', stroke: '#12161a', 'stroke-width': 2.2, fill: 'none' }));
}

function drawStats() {
  const find = name => data.checks.find(check => check.name === name) || { state: 'unknown', detail: 'Not checked' };
  const lists = data.checks.filter(check => check.name.endsWith('blocklist')), listed = lists.filter(check => check.state === 'fail').length, answered = lists.filter(check => check.state !== 'unknown').length;
  const age = find('Website age'), certificate = find('Certificate');
  const ageNote = { pass: 'Scam sites are rarely this old', warn: 'Fairly new, so take care', fail: 'Most scam sites are this new' };
  const stats = [
    ['Website age', age.state, data.age || 'Unknown', ageNote[age.state] || age.detail],
    ['Dangerous site lists', !answered ? 'unknown' : listed ? 'fail' : 'pass', answered ? `${listed} of ${answered}` : 'Unknown', !answered ? 'No list answered' : listed ? 'Security services warn about it' : 'No security service warns about it'],
    ['Certificate', certificate.state, { pass: 'Valid', fail: 'Not valid' }[certificate.state] || 'Unknown', data.certificate_days !== null ? `For ${data.certificate_days} more days` : certificate.detail],
  ];
  const tone = { pass: 'safe', warn: 'careful', fail: 'danger' };
  $('#stats').replaceChildren(...stats.map(([name, state, value, note]) => make('div', {}, make('dt', {}, name), make('dd', {}, icon(MARKS[state], 16, `mark ${state}`), value), make('dd', { class: tone[state] || '' }, note))));
}

function drawList() {
  const problems = data.checks.filter(check => check.state === 'warn' || check.state === 'fail');
  let list = show === 'all' ? data.checks : problems;
  if (area) list = list.filter(check => check.group === area);
  $('#count').textContent = area ? GROUPS[area] : problems.length ? `${problems.length} of ${data.total} checks need a look` : `All ${data.total} checks passed`;
  $('#clear').hidden = !area;
  document.querySelectorAll('[data-show]').forEach(button => button.setAttribute('aria-pressed', button.dataset.show === show));
  $('#list').replaceChildren(...list.map(check => make('li', { class: check.state },
    make('span', { class: 'tile' }, icon(ICONS[check.group])),
    make('div', {}, make('strong', {}, check.name), make('small', {}, check.detail)),
    pill(...levelOf(check)), make('span', { class: 'group' }, GROUPS[check.group]),
    make('span', { class: 'points' }, check.risk ? `−${check.risk}` : ''))));
  if (!list.length) $('#list').append(make('li', { class: 'none' }, area && show === 'all' ? 'These checks couldn’t run, because the page didn’t open.' : 'Nothing to worry about here.'));
}

function draw() {
  const listed = data.checks.filter(check => check.name.endsWith('blocklist') && check.state === 'fail').length;
  const first = data.checks.find(check => check.risk >= 10);
  const reason = listed ? `${listed} security service${listed > 1 ? 's list' : ' lists'} it as dangerous.` : first ? `${first.detail}.` : data.verdict === 'safe' ? 'No serious warning signs found.' : '';
  $('#start').hidden = true;
  $('#result').hidden = $('#bottom').hidden = false;
  $('#score').textContent = data.score;
  $('#host').textContent = data.host;
  $('#verdict').textContent = VERDICTS[data.verdict];
  $('#verdict').className = data.verdict;
  $('#reason').textContent = [data.problem && `${data.problem}, so its page wasn’t checked.`, reason].filter(Boolean).join(' ');
  drawStats(); drawList(); drawFlower();
}

const history = { read: () => { try { return JSON.parse(localStorage.getItem('checks')) || []; } catch { return []; } }, write: list => { try { localStorage.setItem('checks', JSON.stringify(list)); } catch { /* storage is off or full */ } } };

function drawHistory() {
  const list = history.read();
  $('#forget').hidden = !list.length;
  $('#history').replaceChildren(...list.map(entry => {
    const button = make('button', { type: 'button' }, make('span', { class: `tile ${entry.verdict}` }, icon(ICONS.address)),
      make('span', {}, make('strong', {}, entry.host), make('small', {}, entry.asked)), pill(VERDICTS[entry.verdict], { safe: 0, careful: 2, danger: 3 }[entry.verdict]),
      make('time', { datetime: entry.at }, new Date(entry.at).toLocaleString([], { day: 'numeric', month: 'short', hour: 'numeric', minute: '2-digit' })), make('span', { class: 'points' }, String(entry.score)));
    button.addEventListener('click', () => { $('#form').url.value = entry.asked; location.hash = 'check'; run(); });
    return make('li', {}, button);
  }));
  if (!list.length) $('#history').append(make('li', {}, make('p', {}, 'Links you check will show up here.')));
}

async function run() {
  const form = $('#form'), button = form.querySelector('button'), url = form.url.value.trim();
  if (button.disabled) return;
  const fail = message => { $('#error').textContent = message; $('#error').hidden = false; form.url.focus(); };
  $('#error').hidden = true;
  if (!url) return fail('Paste a link first.');
  button.disabled = true;
  button.textContent = 'Checking…';
  $('#result').classList.add('busy');
  try {
    const response = await fetch('/api/check-security?url=' + encodeURIComponent(url));
    const answer = await response.json();
    if (!response.ok) return fail(`${answer.error}.`);
    [data, show, area] = [answer, answer.checks.some(check => check.risk) ? 'problems' : 'all', null];
    drawBar(data.score);
    draw();
    history.write([{ asked: data.asked, host: data.host, score: data.score, verdict: data.verdict, at: new Date().toISOString() }, ...history.read().filter(entry => entry.asked !== data.asked)].slice(0, 30));
  } catch {
    fail('Couldn’t finish the check. Make sure URL Analyzer is still running, then try again.');
  } finally {
    button.disabled = false;
    button.textContent = 'Check link';
    $('#result').classList.remove('busy');
  }
}

function route() {
  const view = ['check', 'history', 'checks'].find(name => location.hash === `#${name}`) || 'check';
  for (const name of ['check', 'history', 'checks']) $(`#view-${name}`).hidden = name !== view;
  document.querySelectorAll('nav a:not(.logo)').forEach(link => link.getAttribute('href') === `#${view}` ? link.setAttribute('aria-current', 'page') : link.removeAttribute('aria-current'));
  if (view === 'history') drawHistory();
  scrollTo(0, 0);
}

$('#form').addEventListener('submit', event => { event.preventDefault(); if (location.hash && location.hash !== '#check') location.hash = 'check'; run(); });
$('#clear').addEventListener('click', () => { area = null; show = 'problems'; draw(); });
$('#forget').addEventListener('click', () => { history.write([]); drawHistory(); });
document.querySelectorAll('[data-show]').forEach(button => button.addEventListener('click', () => { show = button.dataset.show; drawList(); }));
addEventListener('hashchange', route);
drawFlower($('#preview'), [...document.querySelectorAll('[data-group]')].map(group => ({ key: group.dataset.group, label: GROUPS[group.dataset.group], score: 100, count: group.querySelectorAll('dt').length })), 'unknown');
route();
