'use strict';
(function () {
const doc = document;
const $ = (s, r = doc) => r.querySelector(s);
const $$ = (s, r = doc) => Array.from(r.querySelectorAll(s));
const enc = encodeURIComponent;
const ESC = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };
const esc = v => String(v ?? '').replace(/[&<>"']/g, c => ESC[c]);
class Raw { constructor(s) { this.s = s; } toString() { return this.s; } }
const raw = s => new Raw(String(s));
const val = v => v instanceof Raw ? v.s : Array.isArray(v) ? v.map(val).join('') : (v == null || v === false) ? '' : esc(v);
function H(str, ...vs) { let o = str[0]; for (let i = 0; i < vs.length; i++) o += val(vs[i]) + str[i + 1]; return new Raw(o); }


const SECRET_KEY = /(token|secret|password|passwd|credential|private|api[_-]?key|bearer|cookie|csrf|signing|authorization)/i;
const SAFE_KEY = /(_file|_path|_prefix|_count|_at|_set|_mcp|_enabled|_hint)$|^(api_tokens|oauth_clients|active_oauth_grants|scopes?)$/i;
const isSecretKey = k => SECRET_KEY.test(k) && !SAFE_KEY.test(k);
const SECRET_VAL = /\b(lbk_[A-Za-z0-9_-]{8,}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+|-----BEGIN [A-Z ]*PRIVATE KEY-----)/;
const scrub = v => typeof v === 'string' && SECRET_VAL.test(v) ? '[redacted]' : v;


const now = () => Date.now() / 1000;
function rel(ts) {
if (!ts) return '—';
const d = now() - Number(ts), a = Math.abs(d);
const f = a < 45 ? 'just now' : a < 3600 ? Math.round(a / 60) + 'm' : a < 86400 ? Math.round(a / 3600) + 'h' : Math.round(a / 86400) + 'd';
return f === 'just now' ? f : d >= 0 ? f + ' ago' : 'in ' + f;
}
const abs = ts => ts ? new Date(Number(ts) * 1000).toLocaleString() : '—';
const time = ts => H`<time title="${abs(ts)}">${rel(ts)}</time>`;
function bytes(n) {
n = Number(n); if (!isFinite(n) || n <= 0) return n === 0 ? '0 B' : '—';
const u = ['B', 'KB', 'MB', 'GB', 'TB']; let i = 0; while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
return (n >= 10 || i === 0 ? Math.round(n) : n.toFixed(1)) + ' ' + u[i];
}
function dur(s) {
s = Math.floor(Number(s) || 0); const d = Math.floor(s / 86400), h = Math.floor(s % 86400 / 3600), m = Math.floor(s % 3600 / 60);
return d ? `${d}d ${h}h` : h ? `${h}h ${m}m` : `${m}m`;
}
const pct = (a, b) => b ? Math.max(0, Math.min(100, a / b * 100)) : 0;
const meter = p => raw(`<svg class="meter ${p > 90 ? 'bad' : p > 75 ? 'warn' : ''}" viewBox="0 0 100 6" preserveAspectRatio="none" role="progressbar" aria-valuenow="${Math.round(p)}" aria-valuemin="0" aria-valuemax="100"><rect width="${p.toFixed(1)}" height="6"/></svg>`);
const arr = (x, ...keys) => Array.isArray(x) ? x : x && typeof x === 'object' ? (keys.map(k => x[k]).find(Array.isArray) || []) : [];
const yes = b => b ? 'yes' : 'no';
const yn = b => b === undefined ? undefined : yes(b);
const lines = s => String(s || '').split('\n').map(x => x.trim()).filter(Boolean);
const KINDS = ['local-computer', 'remote-physical', 'remote-vm', 'container', 'gateway', 'unknown'];
const STATUS = ['healthy', 'degraded', 'unreachable', 'auth_failed', 'disconnected', 'untested', 'stale'];
const STATUS_LABEL = { healthy: 'Healthy', degraded: 'Degraded', unreachable: 'Unreachable', auth_failed: 'Auth failed', disconnected: 'Disconnected', untested: 'Untested', stale: 'Stale', error: 'Error' };


const DM = {
local: ['#####', '#...#', '#####', '..#..', '.###.'], fleet: ['#####', '#...#', '#####', '#...#', '#####'],
shell: ['#....', '.#...', '..#..', '.#...', '#.###'], auth: ['.###.', '#...#', '#####', '#.#.#', '#####'],
cloudflare: ['..#..', '.###.', '#####', '#####', '.....'], tailscale: ['#.#.#', '.....', '#.#.#', '.....', '#.#.#'],
ssh: ['##...', '#.#..', '.###.', '..#.#', '...##'], jobs: ['#####', '.#.#.', '..#..', '.#.#.', '#####'],
backup: ['..#..', '.###.', '#.#.#', '..#..', '#####'], updates: ['..#..', '.###.', '#.#.#', '..#..', '..#..'],
welcome: ['..#..', '..#..', '#####', '..#..', '..#..'], search: ['.##..', '#..#.', '.##..', '...#.', '....#'],
machine: ['#####', '#...#', '#####', '..#..', '.###.'], traffic: ['..#..', '.####', '..#..', '####.', '..#..'],
memory: ['.###.', '#####', '#.#.#', '#####', '.###.'], theme: ['.###.', '##..#', '##..#', '##..#', '.###.'],
menu: ['#####', '.....', '#####', '.....', '#####'], close: ['#...#', '.#.#.', '..#..', '.#.#.', '#...#'],
};
function dm(name, cls = '') {
const asset = globalThis.LOOPBACK_DOTRIX?.[name];
if (asset) return `<svg class="dmx ${esc(cls)}" viewBox="${esc(asset.viewBox)}" aria-hidden="true" focusable="false">${asset.dots.map(([x, y]) => `<circle cx="${esc(x)}" cy="${esc(y)}" r=".5"/>`).join('')}</svg>`;
const rows = DM[name] || ["##.##","##.##",".....","##.##","##.##"], dots = [];
rows.forEach((row, y) => [...row].forEach((ch, x) => { if (ch === '#') dots.push(`<circle cx="${2 + x * 4}" cy="${2 + y * 4}" r="1.55"/>`); }));
return `<svg class="dmx ${esc(cls)}" viewBox="0 0 20 20" aria-hidden="true" focusable="false">${dots.join('')}</svg>`;
}
const ICON = new Proxy({}, { get: (_, k) => dm(String(k)) });


const al = (k, t, m, x = '') => H`<div class="alert ${k}"><span><b>${t}</b>${m}</span>${x}</div>`;
const lnk = (h, t, c = 'sm ghost') => H`<a class="btn ${c}" href="${h}">${t}</a>`;
const badge = (t, k = '') => H`<span class="badge ${k}">${t}</span>`;
const dot = s => H`<span class="dot ${s || 'untested'}" aria-hidden="true"></span>`;
const st = s => H`<span class="st">${dot(s)}${STATUS_LABEL[s] || s || 'Untested'}</span>`;
const okb = (b, t = 'yes', f = 'no') => b ? badge(t, 'ok') : badge(f, 'off');
const ob = (b, t, f) => b === undefined ? undefined : okb(b, t, f);
function table(heads, rows, empty = 'Nothing here yet.') {
if (!rows.length) return H`<div class="empty">${empty}</div>`;
return H`<div class="tw"><table><thead><tr>${heads.map(h => Array.isArray(h) ? H`<th class="${h[1]}">${h[0]}</th>` : H`<th>${h}</th>`)}</tr></thead><tbody>${rows}</tbody></table></div>`;
}
function kv(pairs) {
const list = Array.isArray(pairs) ? pairs : Object.entries(pairs || {});
return H`<dl class="kv">${list.filter(p => p && p[1] !== undefined).map(([k, v]) => H`<dt>${k}</dt><dd>${v === null || v === '' ? raw('<span class="faint">—</span>') : v}</dd>`)}</dl>`;
}

/* Render an arbitrary backend object without secrets. */
function safeKv(obj, depth = 0) {
if (!obj || typeof obj !== 'object') return H`<span>${scrub(obj)}</span>`;
return kv(Object.entries(obj).filter(([k]) => k !== 'history').map(([k, v]) => {
if (isSecretKey(k) && v && typeof v !== 'boolean' && typeof v !== 'number') return [k, badge('redacted', 'off')];
if (Array.isArray(v)) return [k, v.length && typeof v[0] === 'object' ? (depth < 2 ? H`${v.slice(0, 10).map(x => safeKv(x, depth + 1))}` : v.length + ' items') : v.map(scrub).join(', ')];
if (v && typeof v === 'object') return [k, depth < 2 ? safeKv(v, depth + 1) : '…'];
if (typeof v === 'boolean') return [k, yes(v)];
if (/_at$/.test(k) && typeof v === 'number') return [k, time(v)];
return [k, scrub(v)];
}));
}
const card = (title, body, o = {}) => cardO(title, body, typeof o === 'string' ? { cls: o } : o);
const cardO = (title, body, { cls = 'c6', actions = '', id = '' }) =>
H`<section class="card ${cls}"${id ? raw(` id="${esc(id)}"`) : ''}><div class="card-head"><h2>${title}</h2>${actions ? H`<div class="actions row">${actions}</div>` : ''}</div>${body}</section>`;
const head = (title, desc = '', actions = '') =>
H`<div class="page-head"><div><h1>${title}</h1>${desc ? H`<p>${desc}</p>` : ''}</div>${actions ? H`<div class="actions row">${actions}</div>` : ''}</div>`;
const opt = (v, cur, label) => H`<option value="${v}"${String(v) === String(cur ?? '') ? raw(' selected') : ''}>${label ?? v}</option>`;
const chk = b => b ? raw(' checked') : '';
const fld = (label, id, control, hint = '') => H`<div class="field"><label for="${id}">${label}</label>${control}${hint ? H`<span class="hint">${hint}</span>` : ''}</div>`;
const inp = (name, value, { type = 'text', id = 'f_' + name, ph = '', req = false, extra = '' } = {}) =>
H`<input id="${id}" name="${name}" type="${type}" value="${value ?? ''}" placeholder="${ph}"${req ? raw(' required') : ''}${raw(extra ? ' ' + extra : '')}>`;
const errBox = raw('<div class="form-errors" aria-live="assertive"></div>');
function errorsHtml(err) {
const list = (err && err.errors) || [];
return H`<div class="errors" role="alert"><b>${err ? err.message : 'Error'}</b>${list.length ? H`<ul>${list.map(e => H`<li>${typeof e === 'string' ? e : [e.field || e.loc, e.message || e.msg || JSON.stringify(e)].filter(Boolean).join(': ')}</li>`)}</ul>` : ''}</div>`;
}
function showErrors(container, err) {
if (!container) return;
let box = container.querySelector('.form-errors');
if (!box && container.tagName === 'FORM') {

if (!err) return;
box = doc.createElement('div'); box.className = 'form-errors'; container.appendChild(box);
}
box = box || container;
box.innerHTML = err ? String(errorsHtml(err)) : '';
}


function toast(msg, kind = 'info', ms = 4500) {
const el = doc.createElement('div'); el.className = 'toast ' + kind; el.textContent = msg;
$('#toasts').appendChild(el); setTimeout(() => el.remove(), ms);
const all = $$('#toasts .toast'); if (all.length > 4) all[0].remove();
}


class ApiError extends Error { constructor(m, status, errors = [], body = null) { super(m); this.status = status; this.errors = errors; this.body = body; } }
function showEndpoint(e) {
if (!e) return;
document.body.dataset.host = $('.brand-url').textContent = $('.endpoint span').textContent = e.host;
$('.endpoint b').textContent = e.provider;
$('.endpoint').title = e.provider + ' · ' + e.host;
}
let csrfP = null, leaving = false;
function toLogin() { if (!leaving) { leaving = true; secEv = []; secRB = null; location.assign('/admin/login?next=/admin'); } }
function session() {
return csrfP || (csrfP = fetch('/api/admin/session', { credentials: 'same-origin', cache: 'no-store', headers: { Accept: 'application/json' } })
.then(async r => { if (r.status === 401) { toLogin(); throw new ApiError('Session expired', 401); } const j = await r.json(); state.session = j; showEndpoint(j.endpoint); return j; })
.catch(e => { csrfP = null; throw e; }));
}
async function api(path, opts = {}) {
const method = opts.method || 'GET', headers = { Accept: 'application/json' };
let body;
if (method !== 'GET') {
headers['X-Loopback-CSRF'] = (await session()).csrf || '';
headers['Content-Type'] = 'application/json';
body = JSON.stringify(opts.body === undefined ? {} : opts.body);
}
let r;
try { r = await fetch(path, { method, headers, body, credentials: 'same-origin', cache: 'no-store' }); }
catch (e) { const er = new ApiError('Network error — is Loopback running?', 0); if (!opts.quiet) toast(er.message, 'error'); throw er; }
if (r.status === 401) { toLogin(); throw new ApiError('Session expired', 401); }
const text = await r.text(); let data = null;
if (text) { try { data = JSON.parse(text); } catch { data = text; } }
if (r.status === 403 && data?.detail === 'CSRF validation failed' && method !== 'GET' && !opts.retried) {
csrfP = null; return api(path, { ...opts, retried: true });
}
if (!r.ok) {
const d = data && typeof data === 'object' ? data : {};
const msg = d.detail || d.error_description || d.error || (typeof data === 'string' && data.slice(0, 200)) || 'HTTP ' + r.status;
const er = new ApiError(typeof msg === 'string' ? msg : JSON.stringify(msg), r.status, Array.isArray(d.errors) ? d.errors : Array.isArray(d.diagnostics) ? d.diagnostics.filter(x => !x.ok).map(x => `${x.name}: ${x.detail || 'failed'}`) : [], d);
if (!opts.quiet) toast(er.message, 'error', 7000);
throw er;
}
return data;
}
const get = (p, quiet) => api(p, { quiet });
const put = (p, b) => api(p, { method: 'PUT', body: b });
const post = (p, b) => api(p, { method: 'POST', body: b });
const del = p => api(p, { method: 'DELETE' });
const soft = p => api(p, { quiet: true }).catch(() => null);
const done = (m = 'Saved') => { toast(m, 'ok'); refresh(); };
const ingressDone = m => { csrfP = null; session().catch(() => {}); done(m); };


const dlg = () => $('#dlg');

function modal({ title, body = '', ok = 'Confirm', danger = false, typed = null, cancel = 'Cancel', okOnly = false }) {
return new Promise(resolve => {
const d = dlg(); d.returnValue = '';
d.innerHTML = String(H`<form class="dlg-in" novalidate><h2 id="dlgTitle">${title}</h2><div class="dlg-body">${body}</div>
${typed ? H`<div class="field"><label for="dlgTyped">Type <code>${typed}</code> to confirm</label><input id="dlgTyped" autocomplete="off" spellcheck="false"></div>` : ''}
${errBox}<div class="row end">${okOnly ? '' : H`<button type="button" data-close>${cancel}</button>`}<button type="submit" class="${danger ? 'danger solid' : 'primary'}">${ok}</button></div></form>`);
const f = d.querySelector('form'); let result = null;
f.addEventListener('submit', e => {
e.preventDefault();
if (typed && $('#dlgTyped', f).value.trim() !== typed) { $('#dlgTyped', f).classList.add('invalid'); showErrors(f, new ApiError('Confirmation text does not match.')); return; }
if (!f.checkValidity()) { f.reportValidity(); return; }
result = vals(f); d.close('ok');
});
f.querySelector('[data-close]')?.addEventListener('click', () => d.close('cancel'));
d.addEventListener('close', () => { const r = d.returnValue === 'ok' ? (Object.keys(result || {}).length ? result : true) : null; d.innerHTML = ''; resolve(r); }, { once: true });
d.showModal();
(f.querySelector('input:not([type=hidden]),select,textarea') || f.querySelector('[type=submit]')).focus();
});
}
const confirmDo = (title, body, ok = 'Confirm', danger = true) => modal({ title, body, ok, danger });


function vals(form) {
const o = {};
for (const el of form.elements) {
if (!el.name || el.disabled) continue;
if (el.type === 'checkbox') o[el.name] = el.checked;
else if (el.type === 'radio') { if (el.checked) o[el.name] = el.value; }
else if (el.type === 'number') o[el.name] = el.value === '' ? null : Number(el.value);
else o[el.name] = el.value.trim();
}
return o;
}


const panel = {
el: () => $('#panel'),
open(title, body) {
const p = this.el(); $('#panelTitle').textContent = title; $('#panelBody').innerHTML = String(body);
if (!p.classList.contains('open')) { state.panelReturn = doc.activeElement; p.classList.add('open'); p.setAttribute('aria-hidden', 'false'); p.focus(); }
},
set(body) { $('#panelBody').innerHTML = String(body); },
close() {
const p = this.el(); if (!p.classList.contains('open')) return;
p.classList.remove('open'); p.setAttribute('aria-hidden', 'true');
if (state.panelReturn && state.panelReturn.focus) state.panelReturn.focus();
state.onPanelClose && state.onPanelClose(); state.onPanelClose = null;
},
isOpen() { return this.el().classList.contains('open'); },
};


const A = {}, F = {}, C = {}, I = {};
async function run(btn, fn) {
if (btn) btn.disabled = true;
try { await fn(); } catch (e) { if (!(e instanceof ApiError)) { console.error(e); toast(String(e.message || e), 'error'); } }
finally { if (btn && btn.isConnected) btn.disabled = false; }
}
doc.addEventListener('click', e => {
const t = e.target.closest('[data-act]'); if (!t || t.disabled) return;
const fn = A[t.dataset.act]; if (!fn) return; e.preventDefault(); run(t, () => fn(t, e));
});
doc.addEventListener('submit', e => {
const f = e.target.closest('form[data-form]'); if (!f) return; e.preventDefault();
const fn = F[f.dataset.form]; if (!fn) return; showErrors(f, null);
run(f.querySelector('button[type=submit],button:not([type])'), async () => {
try { await fn(f, vals(f)); } catch (er) { if (er instanceof ApiError) showErrors(f, er); throw er; }
});
});
doc.addEventListener('change', e => { const t = e.target.closest('[data-change]'); if (t && C[t.dataset.change]) run(null, () => C[t.dataset.change](t, e)); });
doc.addEventListener('input', e => { const t = e.target.closest('[data-input]'); if (t && I[t.dataset.input]) I[t.dataset.input](t, e); });
doc.addEventListener('keydown', e => {
if (e.key !== 'Escape' || dlg().open) return;
if (panel.isOpen()) { panel.close(); e.preventDefault(); } else if (doc.body.classList.contains('nav-open')) setNav(false);
});
A['panel-close'] = () => panel.close();
A.refresh = () => refresh();
I['nav-search'] = t => { $$('#nav a[data-route]').forEach(a => { a.hidden = !a.textContent.toLowerCase().includes(t.value.toLowerCase()); }); };
A.go = t => { location.hash = t.dataset.href; };



const mqLight = matchMedia('(prefers-color-scheme: light)');
function applyTheme() {
const t = localStorage.getItem('lb-theme');
doc.documentElement.dataset.theme = t === 'light' || t === 'dark' ? t : mqLight.matches ? 'light' : 'dark';
}
mqLight.addEventListener('change', applyTheme);
const currentTheme = () => doc.documentElement.dataset.theme;
function setNav(open) {
doc.body.classList.toggle('nav-open', open); $('#scrim').hidden = !open;
$('#navToggle').setAttribute('aria-expanded', String(open));
}


const state = { session: null, identity: null, panelReturn: null, onPanelClose: null };
const views = {};
let seq = 0, cur = null, pollT = null, pollFn = null, pollMs = 0;
function schedule() {
clearTimeout(pollT);
if (!pollFn || doc.visibilityState !== 'visible') return;
const f = pollFn;
pollT = setTimeout(async () => { try { await f(true); } catch {  } if (f === pollFn) schedule(); }, pollMs);
}
doc.addEventListener('visibilitychange', () => {
if (doc.visibilityState !== 'visible' || !pollFn) { clearTimeout(pollT); return; }
const f = pollFn; f(true).catch(() => {}).finally(() => { if (f === pollFn) schedule(); });
});
function parseHash() {
const h = location.hash.replace(/^#\/?/, ''); const i = h.indexOf('?');
return { name: (i < 0 ? h : h.slice(0, i)).split('/')[0], params: new URLSearchParams(i < 0 ? '' : h.slice(i + 1)) };
}
function stamp() { $('#lastUpdated').textContent = 'updated ' + new Date().toLocaleTimeString(); }
async function route() {
const { name, params } = parseHash();
clearTimeout(pollT); pollFn = null; state.onPanelClose = null; panel.close(); setNav(false);
const my = ++seq, main = $('#main');
cur = {
name, params, main, alive: () => my === seq,
render(h) { if (my === seq) { main.innerHTML = String(h); } },
poll(ms, fn) { if (my !== seq) return; pollFn = fn; pollMs = ms; schedule(); },
};
$$('#nav a[data-route]').forEach(a => { const on = a.dataset.route === name; a.classList.toggle('active', on); on ? a.setAttribute('aria-current', 'page') : a.removeAttribute('aria-current'); });
const navA = $(`#nav a[data-route="${CSS.escape(name)}"]`);
doc.title = (navA ? navA.textContent + ' · ' : '') + 'Loopback';
$('#routeTitle').textContent = navA ? navA.textContent : 'Overview';
main.innerHTML = '<div class="card skeleton" aria-busy="true"><span class="spin"></span> Loading…</div>';
try { await (views[name] || notFound)(cur); if (my === seq) stamp(); }
catch (e) {
if (my !== seq) return;
main.innerHTML = String(H`${head('Something went wrong')}<div class="card">${errorsHtml(e)}<p class="muted">The endpoint may be unavailable in this runtime version.</p><button class="primary" data-act="refresh">Retry</button></div>`);
}
}
const refresh = () => route();
function notFound(v) { v.render(H`${head('Not found')}<div class="card"><p>No such page. <a href="#/">Back to overview</a>.</p></div>`); }


function exposureBadges(ing) {
const out = [];
if (!ing) return out;
if (ing.local && ing.local.enabled !== false) out.push(badge('local', 'ok'));
const ts = ing.tailscale || {}, cf = ing.cloudflare || {};
if (ts.enabled) out.push(ts.mode === 'funnel' ? badge('public (funnel)', 'bad') : badge('tailnet', 'info'));
if ((ing.ngrok || {}).enabled) out.push(badge('public (ngrok)', 'bad'));
if (cf.enabled) {
out.push(badge('public (cloudflare)', 'bad'));
if (cf.access_policy === 'cloudflare-access' || cf.access_policy === 'both') out.push(badge('access-protected', 'ok'));
}
return out;
}
function enforcement(p, sb) {
const e = (p && p.enforcement) || '';
if (e === 'os-sandbox' || (sb && sb.active && (!p || p.target === 'local'))) return badge(`OS sandbox: ${(sb && sb.backend) || 'active'} active`, 'ok');
if (e === 'none' || e === 'unenforced') return badge('Unenforced', 'bad');
return badge('Path checks only', 'warn');
}
function permsHtml(p, sb) {
if (!p) return H`<div class="empty">Permissions unavailable.</div>`;
const sh = p.shell || {};
return H`<p><b>${p.profile_title || p.profile}</b> <span class="muted">(${p.profile})</span></p><p class="muted small">${p.profile_summary || ''}</p>
${kv([
['Enforcement', enforcement(p, sb)],
['Allowed', H`<div class="chips">${arr(p.allowed_roots).map(r => H`<span class="chip"><code>${r.path}</code> ${badge(r.mode, r.mode === 'rw' ? 'warn' : 'info')}${r.exists === false ? badge('missing', 'off') : ''}</span>`)}</div>`],
['Denied', H`${arr(p.denied_roots).length} paths`],
['Other locations', badge('Denied', 'ok')],
['Shell', H`${okb(sh.enabled, 'enabled', 'disabled')} ${sh.reason ? H`<span class="muted small">${sh.reason}</span>` : ''} ${sh.approvals ? badge('approvals: ' + sh.approvals) : ''}`],
['Process control', okb(p.process_control, 'allowed', 'off')],
['Fleet', okb(p.fleet, 'allowed', 'off')],
['Sandbox required', yes(p.sandbox_required)],
])}`;
}
function sandboxHtml(sb) {
if (!sb) return H`<div class="empty">Sandbox status unavailable.</div>`;
return H`${sb.active ? al('ok', 'OS sandbox active', 'Shell commands run confined to the permitted locations.')
: H`<div class="alert ${sb.restricted_shell_permitted ? 'warning' : 'critical'}"><span><b>${sb.restricted_shell_permitted ? 'Path checks only — no OS confinement' : 'Unenforced — restricted shell is blocked'}</b>${sb.reason || 'No OS sandbox backend is active.'}</span></div>`}
${kv([['Backend', H`<code>${sb.backend}</code>`], ['Requested', sb.requested], ['Available', yes(sb.available)], ['Active', okb(sb.active, 'active', 'inactive')], ['ABI', sb.abi], ['Denied sub-paths enforced', yn(sb.enforces_denied_subpaths)], ['Require enforcement', yn(sb.require_enforcement)], ['Unenforced acknowledged', yn(sb.acknowledge_unenforced)]])}
${arr(sb.caveats).length ? H`<p class="small muted">Caveats:</p><ul class="small">${sb.caveats.map(c => H`<li>${c}</li>`)}</ul>` : ''}`;
}

function approvalsTable(list) { return H`<div id="appr-queue">${approvalsQueueHtml(list, apprState.open)}</div>`; }
const targetBadge = t => !t || t === 'local' ? badge('local', 'accent') : badge(t, 'info');
function auditTable(rows) {
return table(['When', 'Principal', 'Tool', 'Status', ['ms', 'num'], 'Target'], rows.map(x => {
const d = x.detail || {};
const who = x.principal_display || x.principal || d.principal_display || d.principal || d.client || '';
return H`<tr><td>${time(x.ts)}</td><td>${typeof who === 'object' ? who.display || who.kind : who}</td><td><code>${x.tool}</code></td><td>${badge(x.status, x.status === 'ok' ? 'ok' : x.status === 'denied' || x.status === 'error' ? 'bad' : 'warn')}</td><td class="num">${x.duration_ms ?? ''}</td><td>${targetBadge(x.target)}${d.receipt_id ? H`<div class="small">Receipt <code>${d.receipt_id}</code>${d.returncode != null ? H` · exit ${d.returncode}` : ''}</div>` : ''}</td></tr>`;
}), 'No MCP calls recorded yet.');
}
function alertsHtml(alerts) {
return alerts.map(a => {
let href = a.action || '';
if (href.includes('#')) href = '#' + href.split('#')[1]; else if (href && !href.startsWith('#')) href = '';
return H`<div class="alert ${a.level || 'info'}" role="${a.level === 'critical' || a.level === 'error' ? 'alert' : 'status'}"><span><b>${a.title || a.code || a.level}</b>${a.message}</span>${href ? H`<a class="btn sm" href="${href}">${a.code === 'legacy_token' ? 'Migrate' : 'Open'}</a>` : ''}</div>`;
});
}





/* -- Overview */
/* Percentages: null stays "—" (unknown), tiny positive values keep one decimal so 0.4% is not shown as 0%. */
const per = (x, d = 1) => x == null ? '—' : Number(x).toFixed(Number(x) > 0 && Number(x) < 10 ? Math.max(d, 1) : d) + '%';
const gaugeText = x => x == null ? '—' : Number(x) === 0 ? '0%' : Number(x) < 1 ? Number(x).toFixed(1) + '%' : Number(x) < 10 ? Number(x).toFixed(1).replace(/\.0$/, '') + '%' : Math.round(Number(x)) + '%';
const tone = x => x == null ? 'unknown' : x >= 90 ? 'bad' : x >= 70 ? 'warn' : 'ok';

function ring(value, label, detail = '', { size = 'lg', cls = '' } = {}) {
const n = value == null ? 0 : Math.max(0, Math.min(100, value));
const r = size === 'lg' ? 26 : 20, c = r * 2 + 8, mid = c / 2;
return H`<div class="ring-stat ${size} ${tone(value)} ${cls}" data-testid="ring-${label.toLowerCase().replace(/[^a-z0-9]+/g, '-')}"><svg viewBox="0 0 ${c} ${c}" role="img" aria-label="${label}: ${per(value)}"><circle class="ring-track" cx="${mid}" cy="${mid}" r="${r}"/><circle class="ring-fill" cx="${mid}" cy="${mid}" r="${r}" pathLength="100" stroke-dasharray="${value == null ? 0 : Math.max(n, n > 0 ? 1.5 : 0)} 100" transform="rotate(-90 ${mid} ${mid})"/><text x="${mid}" y="${mid + (size === 'lg' ? 5 : 4)}" text-anchor="middle">${gaugeText(value)}</text></svg><span><b>${label}</b><small>${detail}</small></span></div>`;
}

const kbs = n => n == null ? '—' : n < 1024 * 100 ? (n / 1024).toFixed(n < 10240 ? 1 : 0) + ' KB/s' : (n / 1048576).toFixed(1) + ' MB/s';
function rateBar(label, value, max, state) {
const p = value == null || !max ? 0 : Math.max(value > 0 ? 2 : 0, Math.min(100, value / max * 100));
const text = state === 'first' ? 'first sample' : state === 'unavailable' ? 'unavailable' : value === 0 ? '0 KB/s (idle)' : kbs(value);
return H`<div class="rate-bar ${state}"><span class="rate-label">${label}</span><svg class="rate-track" viewBox="0 0 100 6" preserveAspectRatio="none" aria-hidden="true"><rect class="rate-fill" x="0" y="0" width="${p.toFixed(1)}" height="6"/></svg><span class="rate-value">${text}</span></div>`;
}
function sampleState(w) {
const rs = (w.rates || {}).state;
if (w.status === 'stale') return { key: 'stale', label: 'stale sample' };
if (w.status !== 'healthy' || !w.host) return { key: 'unavailable', label: 'telemetry unavailable' };
if (rs === 'unavailable') return { key: 'unavailable', label: 'host counters unavailable' };
if (rs !== 'measured') return { key: 'first', label: 'first sample — rates after the next one' };
return { key: 'measured', label: `measured over ${(w.rates || {}).interval_seconds || '?'}s` };
}
function workerCards(workers) {
const live = workers.filter(w => w.status === 'healthy' && w.host);
const maxHost = Math.max(1, ...live.flatMap(w => [w.host.rx_per_second || 0, w.host.tx_per_second || 0]));
const maxMcp = Math.max(1, ...live.flatMap(w => [w.worker.rx_per_second || 0, w.worker.tx_per_second || 0]));
return H`<div class="worker-cards">${workers.map(w => {
const m = w.worker || {}, h = w.host || {}, ss = sampleState(w), rs = ss.key === 'measured' ? 'measured' : ss.key;
const ifaces = arr(h.net_interfaces), excluded = arr(h.net_excluded);
return H`<article class="worker-card ${ss.key}" data-testid="worker-card" data-sample-state="${ss.key}"><div class="row"><span class="machine-icon" aria-hidden="true">${raw(ICON.machine)}</span><div class="grow"><b>${w.target === 'local' ? 'This machine' : w.target}</b><div class="small muted">${w.target === 'local' ? 'Controller + local services' : 'Remote worker'}${h.cpu_count ? ` · ${h.cpu_count} cores` : ''}${h.load1 != null ? ` · load ${h.load1}` : ''}</div></div>${st(w.status)}</div>
${w.host ? H`<div class="worker-rings">
${ring(ss.key === 'first' || ss.key === 'unavailable' ? null : h.cpu_percent, 'Host CPU', ss.key === 'measured' ? `${h.cpu_count || '?'} cores · whole host` : ss.label)}
${ring(h.memory_percent, 'Host memory', h.memory_total ? `${bytes(h.memory_used)} of ${bytes(h.memory_total)} used` : 'unavailable')}
</div>
<div class="loopback-use" data-testid="loopback-use"><b>Loopback on this host</b><span>CPU ${ss.key === 'measured' ? per(m.cpu_percent) : '—'}</span><span>RSS ${bytes(m.rss_bytes)}${h.memory_total ? ` (${per(m.memory_percent, 2)})` : ''}</span><span>${m.process_count || 0} process${m.process_count === 1 ? '' : 'es'}</span></div>
<div class="rate-group"><div class="rate-head"><b>Host network</b><small>${ifaces.length ? ifaces.join(', ') : 'no physical adapters'}${excluded.length ? ` · ${excluded.length} virtual excluded` : ''}</small></div>
${rateBar('↓ in', ss.key === 'measured' ? h.rx_per_second : null, maxHost, rs)}${rateBar('↑ out', ss.key === 'measured' ? h.tx_per_second : null, maxHost, rs)}</div>
<div class="rate-group"><div class="rate-head"><b>MCP payload</b><small>authenticated bytes through Loopback services</small></div>
${rateBar('↓ in', ss.key === 'measured' ? m.rx_per_second : null, maxMcp, rs)}${rateBar('↑ out', ss.key === 'measured' ? m.tx_per_second : null, maxMcp, rs)}</div>
<div class="small muted sample-state" data-testid="sample-state">${ss.label}</div>` : H`<p class="muted">${w.error || 'Waiting for telemetry'}</p>`}
<div class="worker-foot"><span class="small muted">Heartbeat ${rel(w.heartbeat_at)}</span><a href="#/services?target=${enc(w.target)}">Manage ↗</a></div></article>`;
})}</div>`;
}
views[''] = async v => {
const load = async quiet => {
const [o, audit, fleet] = await Promise.all([api('/api/admin/overview', { quiet }), soft('/api/admin/audit?limit=8'), get('/api/admin/workers')]);
if (!v.alive()) return;
v.render(overview(o, arr(audit, 'rows', 'events', 'items'), fleet)); stamp();
};
await load(false); v.poll(5000, load);
};
function overview(o, audit, fleet) {
const W = fleet.workers || [], B = fleet.bindings || [], local = W.find(w => w.target === 'local') || {};
const live = W.filter(w => w.status === 'healthy');
const running = W.flatMap(w => w.bindings || []).filter(b => b.running);
const mem = live.reduce((sum, w) => sum + (w.worker.rss_bytes || 0), 0);
const measured = live.filter(w => (w.rates || {}).state === 'measured');
const sumRate = key => measured.some(w => w.worker[key] != null) ? measured.reduce((sum, w) => sum + (w.worker[key] || 0), 0) : null;
const rx = sumRate('rx_per_second'), tx = sumRate('tx_per_second');
const rateText = v => v == null ? (live.length ? 'first sample' : '—') : v === 0 ? '0 KB/s' : kbs(v);
const metric = (title, number, detail, tone, glyph) => H`<section class="card c3 summary-stat"><div class="row"><span class="metric-icon ${tone}" aria-hidden="true">${raw(glyph)}</span><b>${title}</b></div><div class="summary-value">${number}<small>${detail}</small></div></section>`;
return H`${head('Overview', 'Your services, wherever they run.', H`<span class="live-label">${dot('healthy')} Refreshes every 5s</span><a class="btn primary" href="#/services?new=1">+ New service</a>`)}
<div class="grid overview-grid" data-testid="fleet-overview">
${metric('Connected workers', live.length, 'of ' + W.length + ' registered', 'green', ICON.machine)}
${metric('Running services', running.length, B.length + ' configured', 'blue', ICON.services)}
${metric('MCP payload', rateText(rx), '↑ ' + rateText(tx) + ' out · ' + (measured.length ? measured.length + ' measured' : 'no measured interval yet'), 'purple', ICON.traffic)}
${metric('Loopback memory', bytes(mem), 'RSS across connected workers', 'rose', ICON.memory)}
${card('Workers', H`<p class="section-desc">Whole-host CPU and memory first; Loopback’s own processes and their children are attributed separately underneath. Network bars are KB/s over the last interval, scaled to the busiest worker shown.</p>${workerCards(W)}`, {cls: 'c12', actions: lnk('#/fleet', 'Manage workers')})}
${card('Service routes', table(['Service', 'Worker', 'Transport', 'Exposure', 'State'], B.map(b => {
const owner = W.find(w => w.target === b.target), status = owner?.bindings?.find(x => x.name === b.name);
return H`<tr><td><a href="#/services?edit=${enc(b.name)}"><b>${b.name}</b></a></td><td>${b.target}</td><td>${b.transport.toUpperCase()}</td><td>${badge(b.exposure, b.exposure.includes('funnel') || b.exposure === 'cloudflare' ? 'warn' : 'info')}</td><td>${owner?.status !== 'healthy' ? st('unreachable') : st(status?.running ? 'healthy' : 'disconnected')}</td></tr>`;
}), 'No services yet. Add an HTTP endpoint or a stdio MCP command, then choose its worker.'), {cls: 'c7', actions: lnk('#/services', 'View all')})}
${card('Controller', H`<p class="section-desc">${o.identity?.hostname || ''} · Loopback ${o.version || ''}</p>${kv([['Local shell', lnk('#/shell', 'Review access')], ['Host CPU', per(local.host?.cpu_percent)], ['Host memory', bytes(local.host?.memory_used) + ' / ' + bytes(local.host?.memory_total)], ['Loopback CPU', per(local.worker?.cpu_percent)], ['Loopback RSS', bytes(local.worker?.rss_bytes)], ['Endpoint protection', o.shield ? (o.shield.enabled ? badge((o.shield.blocked_now || []).length ? (o.shield.blocked_now || []).length + ' blocked' : 'active', (o.shield.blocked_now || []).length ? 'bad' : 'ok') : badge('off', 'off')) : null], ['OAuth clients', o.auth?.oauth_clients ?? 0], ['Policy', o.policy?.profile || '—']])}<hr class="sep"><p class="small muted">Remote services keep running when local shell access is disabled. SSH is used for worker control; MCP traffic goes to each worker directly.</p>`, {cls: 'c5', actions: lnk('#/topology', 'Topology ↗')})}
${card('Recent activity', auditTable(audit), {cls:'c12', actions:lnk('#/logs', 'View all')})}
</div>`;
}


views.topology = async v => {
if (!window.LBTopology) throw new ApiError('topology.js failed to load', 0);
await window.LBTopology.mount(v, LB);
};


views.local = async v => {
const [id, perm, cfg] = await Promise.all([get('/api/admin/identity'), get('/api/admin/permissions?target=local'), get('/api/admin/config')]);
state.identity = id;
const flat = Object.entries(id || {}).filter(([k, x]) => x === null || typeof x !== 'object');
v.render(H`${head('Local machine', 'The gateway machine, as the service user sees it.')}
<div class="grid">
${card('Identity', safeKv(Object.fromEntries(flat)))}
${card('Host facts', id && id.host_facts ? safeKv(id.host_facts) : H`<div class="empty">No host facts reported.</div>`)}
${card('Effective permissions', permsHtml(perm, perm.sandbox), { cls: 'c6', actions: H`${lnk('#/filesystem', 'Filesystem')}${lnk('#/shell', 'Shell')}` })}
${card('Sandbox', H`${sandboxHtml(perm.sandbox)}<div class="row"><button class="primary sm" data-act="selftest">Run self-test</button></div><div id="selftest"></div>`)}
${card('Shell & initial directory', H`<form data-form="shellcwd">${errBox}
${fld('Shell', 'f_shell', inp('shell', cfg.shell, { ph: id.effective_shell || id.shell || 'auto-detect' }), 'Shell for commands, jobs and terminals. Empty = auto-detect.')}
${fld('Initial working directory', 'f_initial_cwd', inp('initial_cwd', cfg.initial_cwd, { ph: id.initial_cwd || id.home || '~' }), 'Leave empty to start in the service user\'s home directory.')}
<div class="row end"><button type="submit" class="primary">Save</button></div></form>`)}
</div>`);
};
A.selftest = async () => {
const box = $('#selftest'); box.innerHTML = '<p><span class="spin"></span> Running sandbox self-test…</p>';
try {
const r = await post('/api/admin/sandbox/self-test');
box.innerHTML = String(H`<hr class="sep"><div class="alert ${r.ok ? 'ok' : 'critical'}"><span><b>${r.ok ? 'Sandbox self-test passed' : 'Sandbox self-test failed'}</b>${r.reason || `backend ${r.backend}`}</span></div>
${table(['Check', 'Result', 'Detail'], arr(r.checks).map(c => H`<tr><td><code>${c.name}</code></td><td>${okb(c.passed, 'passed', 'failed')}</td><td class="small muted">${c.error || c.stderr || (c.returncode !== undefined ? 'exit ' + c.returncode : '')}</td></tr>`), 'No checks ran (sandbox not enforced).')}`);
} catch (e) { box.innerHTML = String(errorsHtml(e)); }
};
F.shellcwd = async (f, o) => { await put('/api/admin/config', { shell: o.shell || null, initial_cwd: o.initial_cwd || null }); state.identity = null; done(); };


const kindSel = (name, curv, id) => H`<select id="${id || 'f_' + name}" name="${name}">${KINDS.map(k => opt(k, curv || 'unknown'))}</select>`;
views.fleet = async v => {
const [nodes, ssh, workers] = await Promise.all([get('/api/admin/nodes'), soft('/api/admin/ssh'), get('/api/admin/workers')]);
const N = arr(nodes, 'nodes'), S = arr(ssh, 'targets', 'ssh');
const edit = v.params.get('edit'), e = N.find(n => n.name === edit) || {};
v.render(H`${head('Fleet', 'Machines this gateway routes to. Credentials are write-only.', H`<a class="btn sm" href="#/topology">Topology</a>`)}
<div class="grid">
${card('Worker health', H`<p class="section-desc">Install a small worker over SSH to run services on that machine. No public control port is opened.</p><div id="fleet-health">${workerCards(workers.workers || [])}</div><div class="row">${S.map(t => H`<button class="sm" data-act="install-worker" data-target="${t.name}">Install / update ${t.name}</button>`)}</div>`, 'c12')}
${card('Nodes', table(['', 'Name', 'Display name', 'URL', 'Kind', 'Group', 'State', 'Last probe', ['', 'act']], N.map(n => {
const p = n.last_probe || {};
return H`<tr><td>${dot(p.status || 'untested')}</td><td><b>${n.name}</b></td><td>${n.display_name || ''}</td><td><code>${n.url}</code></td><td>${n.kind || ''}</td><td>${n.group || ''}</td><td>${okb(n.enabled !== false, 'enabled', 'disabled')}</td>
<td>${p.status ? H`${st(p.status)} <span class="muted small">${p.latency_ms != null ? p.latency_ms + ' ms · ' : ''}${rel(p.checked_at)}</span>` : st('untested')}</td>
<td class="act"><button class="sm" data-act="probe" data-kind="nodes" data-name="${n.name}">Probe</button> <a class="btn sm" href="#/fleet?edit=${enc(n.name)}">Edit</a> <button class="sm danger" data-act="remove-machine" data-kind="nodes" data-name="${n.name}">Remove</button></td></tr>`;
}), 'No Loopback nodes registered.'), 'c12')}
${card(edit ? 'Edit node ' + edit : 'Add Loopback node', H`<form data-form="node">${errBox}<div class="fields">
${fld('Name', 'f_name', inp('name', e.name, { req: true, ph: 'build-box', extra: edit ? 'readonly' : 'pattern="[A-Za-z0-9._-]+"' }))}
${fld('MCP URL', 'f_url', inp('url', e.url, { type: 'url', req: true, ph: 'https://host.example/mcp' }))}
${fld('Bearer token', 'f_token', inp('token', '', { type: 'password', ph: edit ? 'unchanged' : 'optional', extra: 'autocomplete="new-password"' }), 'Write-only. Stored mode 0600 and never displayed.')}
${fld('Display name', 'f_display_name', inp('display_name', e.display_name))}
${fld('Kind', 'f_kind', kindSel('kind', e.kind))}
${fld('Group', 'f_group', inp('group', e.group, { ph: 'e.g. oracle' }))}
${fld('Description', 'f_description', inp('description', e.description))}</div>
<label class="check"><input type="checkbox" name="enabled"${chk(e.enabled !== false)}> Enabled</label>
<div class="row end">${edit ? H`<a class="btn" href="#/fleet">Cancel</a>` : ''}<button type="submit" class="primary">${edit ? 'Save node' : 'Add node'}</button></div></form>`)}
${card('SSH targets', table(['', 'Name', 'Address', 'Kind', 'Group', ['', 'act']], S.map(s => H`<tr><td>${dot((s.last_probe || {}).status || 'untested')}</td><td><b>${s.name}</b>${s.display_name ? H`<div class="small muted">${s.display_name}</div>` : ''}</td><td><code>${s.user ? s.user + '@' : ''}${s.host}${s.port && s.port !== 22 ? ':' + s.port : ''}</code></td><td>${s.kind || ''}</td><td>${s.group || ''}</td>
<td class="act"><button class="sm" data-act="probe" data-kind="ssh" data-name="${s.name}">Probe</button> <a class="btn sm" href="#/ssh?edit=${enc(s.name)}">Edit</a> <a class="btn sm" href="#/filesystem?target=${enc(s.name)}">Permissions</a></td></tr>`), 'No SSH targets. Add one under SSH config.'), { cls: 'c6', actions: H`<a class="btn sm primary" href="#/ssh">Add SSH target</a>` })}
</div>`);
v.poll(5000, async () => { const data = await get('/api/admin/workers'); if (v.alive()) $('#fleet-health').innerHTML = String(workerCards(data.workers || [])); stamp(); });
};
A['install-worker'] = async t => {
if (!await confirmDo('Install worker on ' + t.dataset.target + '?', H`<p>Copy the Loopback worker and install its Python dependencies under the SSH account’s home. Existing services and tunnels stay in place.</p>`, 'Install worker', false)) return;
const result = await post('/api/admin/workers/' + enc(t.dataset.target) + '/install');
toast(result.setup === 'ready' ? 'Worker ready' : 'Worker installing. Check its status in a moment.', 'ok'); refresh();
};
F.node = async (f, o) => {
const body = { name: o.name, url: o.url, enabled: o.enabled, description: o.description, display_name: o.display_name || null, kind: o.kind, group: o.group || null };
if (o.token) body.token = o.token;
await post('/api/admin/nodes', body); f.reset(); toast('Node saved', 'ok');
if (parseHash().params.get('edit')) location.hash = '#/fleet'; else refresh();
};

A.probe = async t => {
const kind = t.dataset.kind, name = t.dataset.name;
const old = t.textContent; t.innerHTML = '<span class="spin"></span>';
try {
const r = await post(`/api/admin/${kind}/${enc(name)}/probe`);
toast(`${name}: ${STATUS_LABEL[r.status] || r.status}`, r.status === 'healthy' ? 'ok' : 'error');
if (!t.closest('#panel')) { panel.open('Probe · ' + name, probeHtml(r)); state.onPanelClose = refresh; }
return r;
} finally { if (t.isConnected) t.textContent = old; }
};
const probeHtml = r => H`<section><h3>Result</h3>${kv([['Status', st(r.status)], ['Latency', r.latency_ms != null ? r.latency_ms + ' ms' : null], ['Checked', time(r.checked_at || now())], ['Error', r.error || null]])}</section>
${r.remote ? H`<section><h3>Remote</h3>${safeKv(r.remote)}</section>` : ''}`;
A['remove-machine'] = async t => {
const kind = t.dataset.kind, name = t.dataset.name;
if (!await confirmDo(`Remove ${name}?`, H`<p>This removes the ${kind === 'ssh' ? 'SSH target' : 'Loopback node'} <b>${name}</b> and its stored credential.</p>`, 'Remove')) return;
await del(`/api/admin/${kind}/${enc(name)}`); toast('Removed', 'ok'); panel.close(); refresh();
};



const OWN = { managed: 'ok', external: 'warn', unknown: 'off' };
const ownerBadge = r => H`${badge(r.owner || 'unknown', OWN[r.owner] || 'off')}${r.owned_by ? H` <span class="small muted">${r.owned_by}</span>` : ''}`;
function discoveryHtml(d) {
if (!d || !d.hosts) return H`<p class="muted">Discovery is unavailable in this runtime.</p>`;
const S = d.summary || {};
const hostRows = d.hosts.map(h => {
const routes = arr(h.routes), candidates = arr(h.listeners).filter(l => l.mcp_candidate || l.owner === 'managed');
const stateCell = h.status === 'ok' ? (h.partial ? H`${st('degraded')} <span class="small muted">partial</span>` : st('healthy')) : h.status === 'excluded' ? badge('excluded', 'off') : H`${st('unreachable')}${h.last_known ? H` <span class="small muted">showing last known</span>` : ''}`;
const head = H`<tr class="group-row" data-discovery-host="${h.target}"><td colspan="6"><span class="grow">${h.target === 'local' ? 'This machine' : h.target}${h.hostname && h.hostname !== h.target ? H` <span class="muted">· ${h.hostname}</span>` : ''}</span> ${stateCell}${h.error ? H` <span class="small muted">· ${h.error}</span>` : ''}${h.tailscale && h.tailscale.status !== 'ok' && h.status === 'ok' ? H` <span class="small muted">· tailscale ${h.tailscale.status}</span>` : ''}</td></tr>`;
const body = routes.length || candidates.length ? H`${routes.map(r => H`<tr data-route="${r.id}" data-owner="${r.owner}"><td>${badge(r.provider === 'tailscale' ? 'Tailscale ' + r.mode : r.provider === 'cloudflare' ? 'Cloudflare tunnel' : r.provider, r.exposure === 'public' ? 'warn' : 'info')}</td>
<td><code>${r.hostname || '—'}${r.port && r.port !== 443 ? ':' + r.port : ''}${r.path || ''}</code>${arr(r.hostnames).length > 1 ? H`<div class="small muted">+${r.hostnames.length - 1} more hostname(s)</div>` : ''}</td>
<td><code class="small">${r.target || (r.provider === 'cloudflare' ? 'configured in Cloudflare' : '—')}</code></td><td>${badge(r.exposure || 'unknown', r.exposure === 'public' ? 'bad' : r.exposure === 'tailnet' ? 'info' : 'ok')}</td><td>${ownerBadge(r)}</td><td>${r.kind === 'mcp-gateway' ? badge('MCP gateway', 'info') : ''}${r.note ? H`<div class="small muted">${r.note}</div>` : ''}</td></tr>`)}
${candidates.map(l => H`<tr data-listener="${l.port}" data-owner="${l.owner}"><td>${badge('listener', 'off')}</td><td><code>${l.address}:${l.port}</code></td><td><code class="small">${l.process ? l.process + (l.pid ? ' (' + l.pid + ')' : '') : 'owner unknown'}</code></td><td>${badge(/^(127\.|::1)/.test(l.address) ? 'local' : 'bound', /^(127\.|::1)/.test(l.address) ? 'ok' : 'warn')}</td><td>${ownerBadge(l)}</td><td>${l.mcp_candidate ? badge('candidate', 'off') : ''}</td></tr>`)}` : H`<tr><td colspan="6" class="muted small">${h.status === 'ok' ? 'No tunnels, Serve/Funnel handlers or MCP candidates observed.' : 'No inventory available.'}</td></tr>`;
const endpoints = arr(h.mcp_endpoints).map(e => {
const verification = (h.mcp_verifications || {})[e.url] || {};
return H`<tr><td>${badge('MCP declaration', 'info')}</td><td><code>${e.name}</code></td><td><code>${e.url || 'stdio · explicit execution required'}</code></td><td>${e.transport}</td><td>${badge(verification.state || e.state || 'declared', verification.state === 'mcp_verified' ? 'ok' : 'off')}</td><td>${e.url ? H`<button class="sm" data-act="discovery-verify" data-target="${h.target}" data-url="${e.url}">Verify endpoint</button>` : ''}</td></tr>`;
});
return H`${head}${body}${endpoints}`;
});
return H`<p class="section-desc">${S.hosts || 0} host(s) · ${S.reachable || 0} reachable · ${S.routes || 0} route(s): ${S.managed || 0} managed, ${S.external || 0} external · ${S.gateways || 0} MCP gateway(s). ${d.generated_at ? 'Scanned ' + rel(d.generated_at) + '.' : ''} ${arr(d.excluded_targets).length ? 'Never contacted: ' + d.excluded_targets.join(', ') + '.' : ''}</p>
${table(['Provider', 'Public address', 'Handler target', 'Exposure', 'Owner', ''], hostRows, 'No hosts registered.')}
<p class="small muted">${d.note || ''}</p>`;
}
A['discovery-verify'] = async t => {
t.disabled = true;
try {
const result = await post('/api/admin/discovery/verify', {target: t.dataset.target, url: t.dataset.url});
toast(result.state || 'unverified', result.state === 'mcp_verified' ? 'ok' : 'info');
const d = await post('/api/admin/discovery/refresh');
const el = $('#discovery-list'); if (el) el.innerHTML = String(discoveryHtml(d));
} finally { if (t.isConnected) t.disabled = false; }
};
A['discovery-refresh'] = async t => {
const old = t.textContent; t.innerHTML = '<span class="spin"></span> Scanning';
try { const d = await post('/api/admin/discovery/refresh'); const el = $('#discovery-list'); if (el) el.innerHTML = String(discoveryHtml(d)); toast(`Scanned ${(d.summary || {}).hosts || 0} host(s)`, 'ok'); }
finally { if (t.isConnected) t.textContent = old; }
};
views.services = async v => {
const [fleet, ssh, discovery] = await Promise.all([get('/api/admin/workers'), get('/api/admin/ssh'), soft('/api/admin/discovery')]);
const B = fleet.bindings || [], W = fleet.workers || [], S = arr(ssh, 'targets', 'ssh');
const edit = v.params.get('edit'), b = B.find(x => x.name === edit) || {};
const selectedTarget = b.target || v.params.get('target') || 'local';
const drawRows = data => table(['Service', 'Runs on', 'Connection', 'Exposure', 'Status', ['', 'act']], (data.bindings || []).map(x => {
const worker = data.workers.find(w => w.target === x.target), live = worker?.bindings?.find(r => r.name === x.name);
const canRecover = x.desired === 'running' && worker?.status === 'healthy' && !live?.running;
return H`<tr><td><b>${x.name}</b><div class="small muted">${live?.url || x.url || 'Not started'}</div></td><td>${x.target}</td><td>${x.transport.toUpperCase()}<div class="small muted">Port ${x.port}</div></td><td>${badge(x.exposure, x.exposure === 'cloudflare' || x.exposure.includes('funnel') ? 'warn' : 'info')}</td><td>${worker?.status !== 'healthy' ? st('unreachable') : st(live?.running ? 'healthy' : 'disconnected')}</td><td class="act">${canRecover ? H`<button class="sm" data-act="binding-action" data-name="${x.name}" data-action="start">Start</button> ` : ''}<button class="sm" data-act="binding-action" data-name="${x.name}" data-action="${x.desired === 'running' ? 'stop' : 'start'}">${x.desired === 'running' ? 'Stop' : 'Start'}</button> <button class="sm" data-act="binding-action" data-name="${x.name}" data-action="credential">Connect</button> <a class="btn sm" href="#/services?edit=${enc(x.name)}">Edit</a> <button class="sm danger" data-act="binding-action" data-name="${x.name}" data-action="delete">Delete</button></td></tr>`;
}), 'No service bindings. Add your first service below.');
v.render(H`${head('Services & tunnels', 'Choose what runs, where it runs, and how clients reach it.', H`<a class="btn" href="#/fleet">Manage workers</a>`)}
<div class="grid" data-testid="services-view">
${card('Services', H`<div id="service-list">${drawRows(fleet)}</div>`, 'c12')}
${card('Discovered routes & gateways', H`<div id="discovery-list">${discoveryHtml(discovery)}</div>`, { cls: 'c12', actions: H`<button class="sm" data-act="discovery-refresh">Rescan hosts</button>` })}
<div class="c12" id="discovery-extra"></div>
${card(edit ? 'Edit ' + edit : 'New service', H`<form data-form="binding" data-testid="binding-form">${errBox}<div class="fields">
${fld('Service name', 'f_name', inp('name', b.name, {req:true, ph:'research-tools', extra:edit ? 'readonly' : 'pattern="[A-Za-z0-9][A-Za-z0-9_.-]{0,39}"'}))}
${fld('Run on', 'f_target', H`<select id="f_target" name="target">${['local', ...S.map(s => s.name)].map(t => opt(t, selectedTarget, t === 'local' ? 'This machine' : t))}</select>`, 'Install the worker from Fleet before starting a remote service.')}
${fld('Transport', 'f_transport', H`<select name="transport" id="f_transport" data-change="binding-transport">${opt('http', b.transport || 'http', 'HTTP / Streamable HTTP')}${opt('stdio', b.transport, 'stdio MCP command')}</select>`)}
${fld('Worker port', 'f_port', inp('port', b.port || 3031, {type:'number', req:true, extra:'min="1024" max="65535"'}), 'A unique loopback listener on the selected machine.')}
</div><div id="http-fields"${b.transport === 'stdio' ? raw(' hidden') : ''}>
${fld('Upstream MCP URL', 'f_upstream', inp('upstream', b.upstream, {ph:'http://127.0.0.1:8080/mcp'}), 'Resolved on the worker. The controller does not carry this traffic.')}
${fld('Upstream bearer token file', 'f_upstream_token_file', inp('upstream_token_file', b.upstream_token_file, {ph:'optional path on worker'}), 'Client credentials are never forwarded to the upstream.')}
</div><div id="stdio-fields"${b.transport !== 'stdio' ? raw(' hidden') : ''}>
${fld('Command arguments (JSON)', 'f_command', H`<textarea id="f_command" name="command" placeholder='["npx", "-y", "your-mcp-server"]'>${JSON.stringify(b.command || [], null, 2)}</textarea>`, 'Runs as the worker’s OS user. Use a dedicated account for shell-capable MCP servers.')}
${fld('Working directory', 'f_cwd', inp('cwd', b.cwd, {ph:'optional path on worker'}))}
</div><div class="fields">
${fld('Expose through', 'f_exposure', H`<select name="exposure" id="f_exposure" data-change="binding-exposure">${['private','tailscale-serve','tailscale-funnel','cloudflare'].map(t => opt(t, b.exposure || 'private', {'private':'Loopback only','tailscale-serve':'Tailscale Serve · private tailnet','tailscale-funnel':'Tailscale Funnel · public','cloudflare':'Cloudflare Tunnel · public'}[t]))}</select>`)}
${fld('Tailscale HTTPS port', 'f_https_port', inp('https_port', b.https_port || 8443, {type:'number', extra:'min="1" max="65535"'}), 'Funnel allows 443, 8443 or 10000 per machine. Occupied listeners are protected.')}
</div><div id="cloudflare-fields"${b.exposure !== 'cloudflare' ? raw(' hidden') : ''}>
${fld('Cloudflare hostname', 'f_hostname', inp('hostname', b.hostname, {ph:'tools.example.com'}))}
${fld('Tunnel token file', 'f_token_file', inp('token_file', b.token_file, {ph:'~/.config/cloudflared/service.token'}), 'Token stays on the worker. In Cloudflare, point this hostname to http://127.0.0.1:<worker port>.')}
</div><label class="check"><input type="checkbox" name="confirm_public"${chk(b.confirm_public)}> I understand that Cloudflare and Funnel expose this service publicly, protected by its own Loopback OAuth.</label>
<p class="small muted">Each service has independent OAuth credentials. Tunnels start only when you press Start. Existing Tailscale listeners are never replaced.</p>
<div class="row end">${edit ? lnk('#/services', 'Cancel') : ''}<button type="submit" class="primary">Save service</button></div></form>`, 'c8')}
${card('Designed to run elsewhere', H`<div class="note-icon">↗</div><h3>One dashboard. Your whole fleet.</h3><p class="muted">Host a stdio MCP on an Oracle VM, publish another through Cloudflare, and keep a private Tailscale service on your laptop.</p><hr class="sep"><h3>Local access is your choice</h3><p class="muted">Disabling the controller’s shell leaves remote services available. A worker exposes only the MCP you configure.</p><hr class="sep"><h3>Existing routes stay yours</h3><p class="muted">Choose a free HTTPS port. Loopback refuses to replace existing listeners, including your orchestration endpoint.</p><a class="btn sm" href="#/topology">Explore topology ↗</a>`, 'c4')}
</div>`);
if (v.params.has('new')) {
$('[data-form="binding"] [name="name"]')?.focus();
} else if (edit && b.name) {
$('[data-form="binding"]')?.scrollIntoView?.({block: 'start'});
$('#f_port')?.focus?.();
}
v.poll(5000, async () => { const data = await get('/api/admin/workers'); if (v.alive()) $('#service-list').innerHTML = String(drawRows(data)); stamp(); });
};
C['binding-transport'] = t => { $('#http-fields').hidden = t.value !== 'http'; $('#stdio-fields').hidden = t.value !== 'stdio'; };
C['binding-exposure'] = t => { $('#cloudflare-fields').hidden = t.value !== 'cloudflare'; };

/* ==== APPROVALS-DISCOVERY BEGIN
 * Approvals queue/history, staged host discovery and the Mesh card. Render functions are pure
 * (data in, HTML out) so tests/dashboard_approvals_discovery.test.cjs can run them in a vm. */
const has = (c, x) => !!c && (typeof c.has === 'function' ? c.has(x) : Array.isArray(c) && c.includes(x));
const setHtml = (id, h) => { const el = doc.getElementById(id); if (el) el.innerHTML = String(h); return el; };
const copyBtn = (label = 'Copy', copy) => H`<button type="button" class="sm" data-act="copy-text"${copy == null ? '' : raw(` data-copy="${esc(copy)}"`)}>${label}</button>`;
const leftText = s => {
if (s == null) return 'no expiry';
s = Math.floor(Number(s)); if (!(s > 0)) return 'expired';
const m = Math.floor(s / 60);
return m >= 60 ? `${Math.floor(m / 60)}h ${m % 60}m` : m ? `${m}m ${s % 60}s` : `${s}s`;
};
const expiryText = a => a.expires_in_seconds != null && !(a.expires_in_seconds > 0) ? 'Expired' : 'Expires in ' + leftText(a.expires_in_seconds);
const APPR_KIND = { pending: 'warn', approved: 'ok', consumed: 'info', denied: 'bad', expired: 'off' };
function approvalRiskHtml(a) {
const d = a.detail || {}, root = d.privilege === 'sudo';
return H`${badge(root ? 'sudo (root)' : d.privilege === 'caller' ? 'runs as caller' : (d.privilege || 'unknown privilege'), root ? 'bad' : 'info')}${d.matched_rule ? H` <span class="small muted">rule: <code>${d.matched_rule}</code></span>` : ''}`;
}

function approvalDetailHtml(a) {
const d = a.detail || {}, id = a.id, hidden = Number(d.redacted_values) || 0, g = a.grant;
return H`<div class="appr-detail" data-id="${id}">
<div data-copy-root><div class="row between"><h3>Full command</h3>${copyBtn('Copy command')}</div>
<pre class="cmd" tabindex="0" aria-label="Full command">${d.command != null ? d.command : a.summary}</pre></div>
${hidden > 0 ? H`<p class="alert warning small" role="note"><span><b>${hidden} value(s) hidden</b>Secrets are shown as [REDACTED]. The decision still binds the exact original command (fingerprint <code>${a.fingerprint_short}</code>).</span></p>` : ''}
${kv([['Working directory', d.cwd ? H`<code>${d.cwd}</code>` : null], ['Target', H`<code>${d.target || a.target || 'local'}</code>`], ['Requested by', a.principal || 'unknown caller'],
['Matched rule', d.matched_rule ? H`<code>${d.matched_rule}</code>` : 'none'], ['Privilege', d.privilege === 'sudo' ? 'sudo (root)' : d.privilege === 'caller' ? 'runs as the calling user' : d.privilege],
['Expiry', H`${expiryText(a)} <span class="small muted">${a.expires_at ? abs(a.expires_at) : ''}</span>`], ['Fingerprint', H`<code>${a.fingerprint_short}</code>`],
['Size', d.length != null ? `${d.length} chars, ${d.lines ?? '?'} line(s)` : undefined], ['Uses left', a.uses_left],
...(a.status && a.status !== 'pending' ? [['Decision', H`${badge(a.status, APPR_KIND[a.status])} by ${a.decided_by || 'unknown'} ${a.decided_at ? rel(a.decided_at) : ''}`], ['Reason', a.reason || null], ['Grant', g ? `${g.uses} use(s), scope ${g.scope || 'exact action'}${g.expires_at ? ', until ' + abs(g.expires_at) : ''}` : undefined]] : [])])}
${a.status === 'pending' || !a.status ? H`<p class="small muted">Approving binds this exact command, working directory, target and caller. A change to any of them needs a new decision.</p>
<div class="appr-msg small" role="alert" aria-live="assertive"></div>
<div class="row appr-actions">
<button type="button" class="primary" data-act="appr-approve" data-id="${id}" data-fp="${a.fingerprint_short}" data-uses="1">Approve once</button>
<button type="button" data-act="appr-approve" data-id="${id}" data-fp="${a.fingerprint_short}" data-uses="20" data-ttl="3600">Approve for 1 hour (20 uses)</button>
<button type="button" class="danger" data-act="appr-deny-open" data-id="${id}">Deny…</button>
<button type="button" class="ghost" data-act="appr-toggle" data-id="${id}">Close details</button></div>
<div class="deny-box" hidden><div class="field"><label for="appr-reason-${id}">Reason (optional)</label><input id="appr-reason-${id}" name="reason" maxlength="300" autocomplete="off" placeholder="Why is this denied?"></div>
<div class="row"><button type="button" class="danger solid" data-act="appr-deny" data-id="${id}" data-fp="${a.fingerprint_short}">Confirm deny</button><button type="button" data-act="appr-deny-cancel" data-id="${id}">Cancel</button></div></div>` : H`<div class="row"><button type="button" class="ghost" data-act="appr-toggle" data-id="${id}">Close details</button></div>`}
</div>`;
}
function approvalsQueueHtml(list, open) {
list = arr(list);
if (!list.length) return H`<div class="empty">No pending approvals.</div>`;
return H`<div class="tw"><table class="stack"><thead><tr><th>Action</th><th>Target</th><th>Requested by</th><th>Risk</th><th>Requested</th><th>Status</th><th><span class="sr">Details</span></th></tr></thead><tbody>${list.map(a => {
const o = has(open, a.id);
return H`<tr data-id="${a.id}"><td data-label="Action">${badge(a.action || 'command')} <span class="wrap">${a.summary}</span></td><td data-label="Target">${targetBadge(a.target)}</td><td data-label="Requested by">${a.principal || 'unknown caller'}</td>
<td data-label="Risk">${approvalRiskHtml(a)}</td><td data-label="Requested">${rel(a.created_at)}<div class="small muted">${expiryText(a)}</div></td><td data-label="Status">${badge(a.status || 'pending', APPR_KIND[a.status || 'pending'])}</td>
<td class="act"><button type="button" class="sm" data-act="appr-toggle" data-id="${a.id}" aria-expanded="${o ? 'true' : 'false'}" aria-controls="appr-d-${a.id}">${o ? 'Close details' : 'Review & decide'}</button></td></tr>
<tr class="detail-row" id="appr-d-${a.id}" data-detail-for="${a.id}"${o ? '' : raw(' hidden')}><td colspan="7">${o ? approvalDetailHtml(a) : ''}</td></tr>`;
})}</tbody></table></div>`;
}
const APPR_FILTERS = ['all', 'approved', 'denied', 'expired', 'consumed'];
function approvalsHistoryTable(rows) {
rows = arr(rows);
if (!rows.length) return H`<div class="empty">No approvals match this filter.</div>`;
return H`<div class="tw"><table class="stack"><thead><tr><th>Status</th><th>Action</th><th>Target</th><th>Requested by</th><th>Decided by</th><th>Reason</th><th>Decided</th></tr></thead><tbody>${rows.map(a => H`<tr data-id="${a.id}">
<td data-label="Status">${badge(a.status, APPR_KIND[a.status])}${a.grant ? H`<div class="small muted">${a.grant.uses} use(s)</div>` : ''}</td>
<td data-label="Action"><span class="wrap">${a.summary}</span><details class="hist-cmd"><summary>Full command</summary><pre class="cmd">${(a.detail || {}).command != null ? a.detail.command : a.summary}</pre>${Number((a.detail || {}).redacted_values) > 0 ? H`<p class="small muted">${a.detail.redacted_values} value(s) hidden</p>` : ''}<p class="small muted">cwd <code>${(a.detail || {}).cwd || '—'}</code> · fingerprint <code>${a.fingerprint_short}</code></p></details></td>
<td data-label="Target">${targetBadge(a.target)}</td><td data-label="Requested by">${a.principal || 'unknown caller'}</td><td data-label="Decided by">${a.decided_by || '—'}</td>
<td data-label="Reason"><span class="wrap">${a.reason || '—'}</span></td><td data-label="Decided">${a.decided_at ? rel(a.decided_at) : '—'}</td></tr>`)}</tbody></table></div>`;
}
function approvalsHistoryHtml(rows, filter) {
return H`<div class="row toolbar"><div class="field inline"><label for="appr-filter">Status</label><select id="appr-filter" data-change="appr-filter">${APPR_FILTERS.map(f => opt(f, filter || 'all', f === 'all' ? 'All decided' : f[0].toUpperCase() + f.slice(1)))}</select></div></div><div id="appr-history-table">${approvalsHistoryTable(rows)}</div>`;
}
const apprState = { open: new Set(), filter: 'all' };
async function loadApprHistory(onlyTable) {
const q = apprState.filter === 'all' ? '' : '&status=' + enc(apprState.filter);
const rows = await soft('/api/admin/approvals/history?limit=100' + q);
if (!doc.getElementById('appr-history')) return;
if (rows == null) { setHtml('appr-history', H`<div class="empty">Approval history is unavailable.</div>`); return; }
const list = arr(rows, 'approvals', 'history').filter(a => apprState.filter !== 'all' || a.status !== 'pending');
if (onlyTable && doc.getElementById('appr-history-table')) setHtml('appr-history-table', approvalsHistoryTable(list));
else setHtml('appr-history', approvalsHistoryHtml(list, apprState.filter));
}
async function reloadApprovals() {
const list = await soft('/api/admin/approvals');
if (list == null) return;
const l = arr(list, 'approvals'); apprState.open = new Set([...apprState.open].filter(id => l.some(a => a.id === id)));
setHtml('appr-queue', approvalsQueueHtml(l, apprState.open));
loadApprHistory(true);
}
A['appr-reload'] = () => reloadApprovals();
C['appr-filter'] = t => { apprState.filter = t.value; return loadApprHistory(true); };
A['appr-toggle'] = async t => {
const id = t.dataset.id, row = $(`tr[data-id="${CSS.escape(id)}"]`, doc), det = doc.getElementById('appr-d-' + id); if (!det) return;
const trig = $('[data-act="appr-toggle"][aria-expanded]', row), open = det.hidden;
if (open) {
const list = await soft('/api/admin/approvals'); const a = arr(list, 'approvals').find(x => x.id === id);
if (!a) { toast('That approval is no longer pending.', 'error'); return reloadApprovals(); }
apprState.open.add(id); det.firstElementChild.innerHTML = String(approvalDetailHtml(a)); det.hidden = false;
} else { apprState.open.delete(id); det.hidden = true; det.firstElementChild.innerHTML = ''; }
trig.setAttribute('aria-expanded', String(open)); trig.textContent = open ? 'Close details' : 'Review & decide'; setTimeout(() => trig.focus(), 0); 
};
const lockAppr = (root, on) => $$('button,input', root).forEach(b => { b.disabled = on; });
async function apprDecide(t, verb, body, okMsg) {
const root = t.closest('.appr-detail'), msg = $('.appr-msg', root); msg.textContent = ''; lockAppr(root, true);
try { await post(`/api/admin/approvals/${enc(t.dataset.id)}/${verb}`, body); apprState.open.delete(t.dataset.id); toast(okMsg, 'ok'); await reloadApprovals(); }
catch (e) {
if (!(e instanceof ApiError)) throw e;
msg.textContent = e.message + (e.status === 409 || e.status === 404 ? ' The list was refreshed.' : '');
if (e.status === 409 || e.status === 404) await reloadApprovals();
} finally { if (root.isConnected) lockAppr(root, false); }
}
A['appr-approve'] = t => apprDecide(t, 'approve', { uses: Number(t.dataset.uses || 1), ttl_seconds: t.dataset.ttl ? Number(t.dataset.ttl) : null, fingerprint: t.dataset.fp }, 'Approved');
A['appr-deny-open'] = t => { const b = $('.deny-box', t.closest('.appr-detail')); b.hidden = false; $('input', b).focus(); };
A['appr-deny-cancel'] = t => { const root = t.closest('.appr-detail'); $('.deny-box', root).hidden = true; $('[data-act="appr-deny-open"]', root).focus(); };
A['appr-deny'] = t => apprDecide(t, 'deny', { reason: $('input[name=reason]', t.closest('.appr-detail')).value.trim(), fingerprint: t.dataset.fp }, 'Denied');
A['copy-text'] = async t => {
const root = t.closest('[data-copy-root]'), src = root && $('pre,code', root), text = t.dataset.copy != null ? t.dataset.copy : src ? src.textContent : '';
try { await navigator.clipboard.writeText(text); }
catch { if (src) { const r = doc.createRange(); r.selectNodeContents(src); const s = getSelection(); s.removeAllRanges(); s.addRange(r); try { doc.execCommand('copy'); } catch {  } } }
const old = t.textContent; t.textContent = 'Copied'; setTimeout(() => { if (t.isConnected) t.textContent = old; }, 1500);
};


const HOST_STATE = { local: ['This machine', 'accent'], new: ['New', 'info'], existing: ['Existing', 'ok'], excluded: ['Excluded', 'off'], offline: ['Offline', 'off'], stale: ['Stale', 'warn'], auth_required: ['Authentication required', 'warn'], host_key_review: ['Host key review', 'warn'], human_check: ['Needs human check', 'warn'], enrollment_required: ['Enrollment required', 'info'], no_ssh_route: ['No SSH route', 'warn'], failed: ['Failed', 'bad'] };
const hostStateText = s => (HOST_STATE[s] || [s || 'Unknown'])[0];
const hostStateBadge = s => badge(hostStateText(s), (HOST_STATE[s] || [])[1] || 'off');
const PROV = { tailscale: 'Tailscale', mesh: 'Cloudflare Mesh', ssh_config: 'SSH config', ssh_target: 'SSH targets', worker: 'Workers', mcp_node: 'MCP nodes' };
const AXES = ['dns', 'ssh', 'bootstrap', 'process'];
const lastSeen = h => Math.max(0, ...arr(h.sources).map(s => Number(s.observed_at) || 0), ...AXES.map(k => Number(((h.axes || {})[k] || {}).observed_at) || 0));
const sshText = h => h.ssh ? `${h.ssh.user ? h.ssh.user + '@' : ''}${h.ssh.endpoint || h.ssh.alias || ''}${h.ssh.port && h.ssh.port !== 22 ? ':' + h.ssh.port : h.ssh.endpoint ? ':22' : ''}` : '';
const hostName = h => h.display_name || h.id;
function scanVisible(snap, f = {}) {
const q = String(f.q || '').trim().toLowerCase(), key = f.sort || 'name', dir = f.dir === -1 ? -1 : 1;
const hay = h => [h.id, h.display_name, ...arr(h.aliases), ...arr(h.addresses), ...arr(h.dns_names), sshText(h), hostStateText(h.state), h.next_action, ...arr(h.sources).map(s => s.provider)].join(' ').toLowerCase();
const val = h => key === 'state' ? hostStateText(h.state) : key === 'seen' ? lastSeen(h) : key === 'source' ? arr(h.sources).map(s => s.provider).sort().join() : hostName(h).toLowerCase();
return arr(snap && snap.hosts).filter(h => (!q || hay(h).includes(q)) && (!f.state || h.state === f.state))
.sort((a, b) => { const x = val(a), y = val(b); return (x < y ? -1 : x > y ? 1 : 0) * dir; });
}
const EMPTY = {
not_scanned: ['Not scanned yet', 'No inventory has been read yet. Choose List hosts to read local and provider inventory. This step makes no remote contact.'],
no_provider: ['No discovery provider installed', 'None of Tailscale, Cloudflare Mesh, SSH config or a worker is available on this machine, so there is nothing to list. Install one, or add hosts manually.'],
provider_unavailable: ['Discovery provider unavailable', 'A provider is installed but cannot answer right now. See the provider status above for the exact remedy, then list hosts again.'],
no_peers: ['No peers visible', 'The providers answered but report no other machines visible from this host.'],
};
function scanEmptyHtml(reason) {
const [t, m] = EMPTY[reason] || ['No hosts found', 'Discovery returned no hosts.'];
return H`<div class="empty scan-empty" data-reason="${reason || 'none'}"><b>${t}</b><p>${m}</p><button type="button" class="sm" data-act="scan-focus-manual">Add a host manually</button></div>`;
}
function scanProvidersHtml(snap) {
const P = Object.entries((snap && snap.providers) || {});
if (!P.length) return '';
return H`<ul class="prov-row" aria-label="Discovery providers">${P.map(([k, p]) => H`<li><b>${PROV[k] || k}</b> ${badge(p.state || 'unknown', /^(ok|ready|available|connected|active)$/.test(p.state) ? 'ok' : /unavailable|missing|error|failed/.test(p.state) ? 'bad' : 'warn')}
<span class="small muted">${p.candidates != null ? p.candidates + ' candidate(s)' : ''}${p.account ? ' · ' + p.account : ''}${p.observed_at ? ' · ' + rel(p.observed_at) : ''}</span>${p.remedy ? H`<div class="small">${p.remedy}</div>` : ''}${p.error ? H`<div class="small">Error: ${p.error}</div>` : ''}</li>`)}</ul>`;
}
function scanAxesHtml(h) {
return H`<span class="axes">${AXES.map(k => { const a = (h.axes || {})[k]; return H`<span class="axis">${k}: ${a ? a.result : 'not checked'}${a && a.freshness === 'stale' ? ' (stale)' : a && a.freshness ? ' (fresh)' : ''}</span>`; })}</span>`;
}
function scanHostDetailHtml(h, hk) {
const ax = h.axes || {}, inv = h.inventory;
return H`<div class="host-detail" data-host="${h.id}">
${h.excluded ? H`<p class="alert warning small"><span><b>Excluded — never contacted</b>(matched: ${h.exclusion_match || 'exclusion list'})</span></p>` : ''}
<p class="small"><b>Next action:</b> ${h.next_action || 'none'}</p>
${h.link_id ? H`<button type="button" class="sm" data-act="scan-unlink" data-id="${h.link_id}">Separate linked records</button>` : ''}
<div class="detail-grid">
<section><h4>Connectivity</h4>${kv([['Addresses', arr(h.addresses).length ? H`<code>${arr(h.addresses).join(', ')}</code>` : null], ['DNS names', arr(h.dns_names).length ? H`<code>${arr(h.dns_names).join(', ')}</code>` : null], ['Aliases', arr(h.aliases).join(', ') || null], ['Online', h.online == null ? 'unknown' : yes(h.online)], ['OS / kind', [h.os, h.kind].filter(Boolean).join(' / ') || null], ['Managed', yes(!!h.managed)]])}
${arr(h.sources).length ? H`<ul class="small">${h.sources.map(s => H`<li><b>${PROV[s.provider] || s.provider}</b> ${s.record_id ? H`<code>${s.record_id}</code>` : ''} online: ${s.online == null ? 'unknown' : yes(s.online)}, confidence ${s.confidence ?? 'n/a'}, ${s.observed_at ? 'seen ' + rel(s.observed_at) : 'never seen'}${s.evidence ? H`<div class="muted">${typeof s.evidence === 'string' ? s.evidence : JSON.stringify(s.evidence)}</div>` : ''}</li>`)}</ul>` : H`<p class="small muted">No source has reported this host.</p>`}</section>
<section><h4>SSH</h4>${h.ssh ? kv([['Alias', h.ssh.alias ? H`<code>${h.ssh.alias}</code>` : null], ['Endpoint', H`<code>${sshText(h)}</code> ${copyBtn('Copy', sshText(h))}`], ['Port', h.ssh.port], ['User', h.ssh.user], ['Jump host', h.ssh.jump], ['Effective config', h.ssh.needs_effective_config ? 'not resolved yet' : 'resolved']]) : H`<p class="small muted">No SSH route is known for this host.</p>`}</section>
<section><h4>Axes</h4><ul class="small">${AXES.map(k => { const a = ax[k]; return H`<li><b>${k}</b>: ${a ? a.result : 'not checked'}${a && a.freshness ? ', ' + a.freshness : ''}${a && a.duration_ms != null ? ', ' + a.duration_ms + ' ms' : ''}${a && a.observed_at ? ', ' + rel(a.observed_at) : ''}${a && a.error ? H`<div class="axis-error">Error: ${a.error}</div>` : ''}${a && a.detail ? H`<div class="muted">${typeof a.detail === 'string' ? a.detail : JSON.stringify(a.detail)}</div>` : ''}</li>`; })}</ul></section>
<section><h4>Inventory</h4>${inv ? kv([['Hostname', inv.hostname], ['OS', inv.os], ['Kernel', inv.kernel], ['Architecture', inv.arch], ['User', inv.user], ['Machine kind', inv.machine_kind]]) : H`<p class="small muted">No inventory yet. Probe this host to collect it.</p>`}</section>
<section><h4>Conflicts</h4>${arr(h.conflicts).length ? H`<ul class="small">${h.conflicts.map(c => H`<li>${c.kind || 'conflict'}: ${c.name || ''} — ${c.resolution || 'unresolved'}</li>`)}</ul>` : H`<p class="small muted">No conflicting records.</p>`}</section></div>
${h.state === 'host_key_review' ? H`<section class="hostkey"><h4>Host key review</h4><p class="small">Compare the fingerprint with one you trust before confirming. Nothing is trusted until you confirm.</p><button type="button" class="sm" data-act="scan-hostkey-scan" data-id="${h.id}">Review host key</button>
${hk ? H`${hk.note ? H`<p class="small muted">${hk.note}</p>` : ''}${arr(hk.fingerprints).length ? H`<ul class="fps">${hk.fingerprints.map(l => { const m = /SHA256:[A-Za-z0-9+/=]+/.exec(l); return H`<li><code>${l}</code> ${m ? H`<button type="button" class="sm" data-act="scan-hostkey-confirm" data-id="${h.id}" data-fp="${m[0]}">Confirm this fingerprint</button>` : ''}</li>`; })}</ul>` : H`<p class="small">No fingerprints returned.</p>`}` : ''}</section>` : ''}
<div class="row"><button type="button" class="sm ghost" data-act="scan-toggle" data-id="${h.id}">Close details</button></div></div>`;
}
const sortTh = (label, key, f) => H`<th aria-sort="${(f.sort || 'name') === key ? (f.dir === -1 ? 'descending' : 'ascending') : 'none'}"><button type="button" class="linklike" data-act="scan-sort" data-sort="${key}">${label}${(f.sort || 'name') === key ? (f.dir === -1 ? ' ▼' : ' ▲') : ''}</button></th>`;
function scanHostsTableHtml(snap, f = {}) {
const all = arr(snap && snap.hosts);
if (!all.length) return scanEmptyHtml(snap && snap.empty_reason);
const rows = scanVisible(snap, f);
if (!rows.length) return H`<div class="empty">No hosts match the current filter (${all.length} hidden).</div>`;
const allSel = rows.every(h => h.excluded || has(f.sel, h.id));
return H`<div class="tw"><table class="stack scan-table"><thead><tr><th><input type="checkbox" data-change="scan-select-all" aria-label="Select all visible hosts"${chk(allSel)}></th>${sortTh('Host', 'name', f)}${sortTh('Source', 'source', f)}${sortTh('State', 'state', f)}<th>SSH</th><th>Axes</th>${sortTh('Last observed', 'seen', f)}<th>Next action</th></tr></thead><tbody>${rows.map(h => {
const o = has(f.open, h.id), seen = lastSeen(h);
return H`<tr data-id="${h.id}" data-state="${h.state}"><td data-label="Select"><input type="checkbox" data-change="scan-select" data-id="${h.id}" aria-label="Select ${hostName(h)}"${chk(has(f.sel, h.id))}${h.excluded ? raw(' disabled') : ''}></td>
<td data-label="Host"><button type="button" class="linklike host-name" data-act="scan-toggle" data-id="${h.id}" aria-expanded="${o ? 'true' : 'false'}" aria-controls="scan-d-${h.id}">${hostName(h)}</button>${arr(h.aliases).length ? H`<div class="small muted wrap">${arr(h.aliases).join(', ')}</div>` : ''}</td>
<td data-label="Source">${arr(h.sources).length ? arr(h.sources).map(s => H`${badge(PROV[s.provider] || s.provider)} `) : H`<span class="muted small">none</span>`}</td>
<td data-label="State">${hostStateBadge(h.state)}${h.excluded ? H`<div class="small">Excluded — never contacted (matched: ${h.exclusion_match || 'exclusion list'})</div>` : ''}</td>
<td data-label="SSH">${h.ssh ? H`<code class="wrap">${sshText(h)}</code> ${copyBtn('Copy', sshText(h))}${h.ssh.alias ? H`<div class="small muted">alias ${h.ssh.alias}</div>` : ''}` : H`<span class="muted small">—</span>`}</td>
<td data-label="Axes">${scanAxesHtml(h)}</td><td data-label="Last observed">${seen ? rel(seen) : 'never'}</td><td data-label="Next action"><span class="wrap">${h.next_action || ''}</span></td></tr>
<tr class="detail-row" id="scan-d-${h.id}"${o ? '' : raw(' hidden')}><td colspan="8">${o ? scanHostDetailHtml(h, (f.hostkeys || {})[h.id]) : ''}</td></tr>`;
})}</tbody></table></div>`;
}
const STAGE_KIND = { running: 'info', done: 'ok', cancelled: 'off', interrupted: 'warn', failed: 'bad', skipped: 'off' };
function scanStagesHtml(run) {
if (!run) return H`<p class="small muted">No probe has run yet. Select hosts and choose Probe selected.</p>`;
const S = run.stages || {}, ids = Object.keys(S).sort((a, b) => parseInt(a.slice(1)) - parseInt(b.slice(1))), p = run.progress || {};
return H`<div class="stage-strip" role="group" aria-label="Probe stages"><div class="row"><b>Run ${run.id}</b> ${badge(run.status, STAGE_KIND[run.status])}<span class="small">${p.done ?? 0} of ${p.total ?? 0} host(s) done</span>${run.status === 'running' ? H`<progress max="${p.total || 1}" value="${p.done || 0}"></progress><button type="button" class="sm danger" data-act="scan-cancel" data-id="${run.id}">Cancel</button>` : ''}</div>
<ol class="stages">${ids.map(id => H`<li class="stage ${S[id].state}"><b>${id}</b> <span>${S[id].title}</span> <em>${S[id].state}</em></li>`)}</ol>
${Object.keys(run.hosts || {}).length ? H`<ul class="small outcomes">${Object.entries(run.hosts).map(([id, r]) => H`<li><code>${id}</code>: ${r.outcome}</li>`)}</ul>` : ''}</div>`;
}
function scanManualListHtml(manual) {
manual = arr(manual);
return manual.length ? H`<ul class="manual-list">${manual.map(m => H`<li><code>${m.user ? m.user + '@' : ''}${m.host}:${m.port || 22}</code>${m.label ? ' ' + m.label : ''}${m.jump ? H` <span class="small muted">via ${m.jump}</span>` : ''} <button type="button" class="sm danger" data-act="scan-manual-del" data-id="${m.id || m.entry_id}">Remove</button></li>`)}</ul>` : '';
}
function enrollPlanHtml(plan) {
if (!plan) return '';
const done = plan.status === 'applied' || plan.status === 'partial';
return H`<section class="plan-review" aria-label="Enrollment plan"><h3>Enrollment plan ${plan.status ? badge(plan.status, plan.status === 'applied' ? 'ok' : 'warn') : badge('review', 'info')}</h3>
${plan.note ? H`<p class="small muted">${plan.note}</p>` : ''}
${arr(plan.steps).length ? H`<div class="tw"><table class="stack"><thead><tr><th>Host</th><th>Action</th><th>Name</th><th>Change made</th><th>Privilege</th><th>Requires</th><th>Rollback</th>${done ? H`<th>Result</th>` : ''}</tr></thead><tbody>${plan.steps.map(s => H`<tr><td data-label="Host"><code>${s.host_id}</code></td><td data-label="Action">${s.action}</td><td data-label="Name">${s.name}</td><td data-label="Change made"><span class="wrap">${s.mutation}</span></td><td data-label="Privilege">${s.privilege || 'none'}</td><td data-label="Requires"><span class="wrap">${[].concat(s.requires || []).join(', ') || '—'}</span></td><td data-label="Rollback"><span class="wrap">${s.rollback || 'none'}</span></td>${done ? H`<td data-label="Result">${s.error ? 'Failed: ' + s.error : s.done ? 'Done' : 'Not run'}</td>` : ''}</tr>`)}</tbody></table></div>` : H`<div class="empty">The plan has no steps.</div>`}
${arr(plan.blocked).length ? H`<div class="alert warning"><span><b>Blocked hosts (not in this plan)</b><ul>${plan.blocked.map(b => H`<li><code>${b.host_id}</code>: ${b.reason}</li>`)}</ul></span></div>` : ''}
${done ? '' : H`<div class="row"><button type="button" class="primary" data-act="scan-apply" data-id="${plan.id}"${arr(plan.steps).length ? '' : raw(' disabled')}>Apply plan</button><span class="small muted">Applies every change listed above. Nothing runs until you press this.</span></div>`}</section>`;
}
const scanActionsHtml = n => H`<button type="button" id="scan-probe" class="sm" data-act="scan-probe"${n ? '' : raw(' disabled')}>Probe selected (${n})</button><button type="button" id="scan-plan-btn" class="sm" data-act="scan-plan"${n ? '' : raw(' disabled')}>Plan enrollment (${n})</button><button type="button" id="scan-link-btn" class="sm" data-act="scan-link"${n >= 2 ? '' : raw(' disabled')}>Link verified machine</button>`;
function scanCardHtml(snap) {
const stateOpts = Object.keys(HOST_STATE);
const counts = snap && snap.counts ? Object.entries(snap.counts).filter(([, n]) => n) : [];
return card('Hosts & staged discovery', snap ? H`<div id="scan-root">
<p class="section-desc">List reads local and provider inventory only. Probing contacts the hosts you select. Excluded hosts are never contacted.</p>
<div id="scan-providers">${scanProvidersHtml(snap)}</div>
<div id="scan-counts" class="chips">${counts.map(([k, n]) => badge(`${hostStateText(k)}: ${n}`, (HOST_STATE[k] || [])[1]))}</div>
<div id="scan-stages">${scanStagesHtml(arr(snap.runs)[0] && arr(snap.runs)[0].stages ? snap.runs[0] : null)}</div>
<div class="row toolbar"><div class="field inline"><label for="scan-q">Filter hosts</label><input id="scan-q" type="search" data-input="scan-filter" placeholder="name, address, alias, state…" autocomplete="off"></div>
<div class="field inline"><label for="scan-state">State</label><select id="scan-state" data-change="scan-state"><option value="">All states</option>${stateOpts.map(k => opt(k, '', hostStateText(k)))}</select></div>
<span id="scan-actions" class="row">${scanActionsHtml(0)}</span></div>
<div id="scan-table" aria-live="polite">${scanHostsTableHtml(snap, {})}</div>
<div id="scan-plan"></div>
<section class="manual" id="scan-manual"><h3>Add a host manually</h3><form data-form="scan-manual" novalidate>${errBox}<div class="fields">
${fld('Host', 'sm_host', inp('host', '', { id: 'sm_host', req: true, ph: 'build-box.example.com' }))}${fld('Port', 'sm_port', inp('port', '22', { id: 'sm_port', type: 'number', extra: 'min="1" max="65535"' }))}
${fld('User', 'sm_user', inp('user', '', { id: 'sm_user', ph: 'optional' }))}${fld('Label', 'sm_label', inp('label', '', { id: 'sm_label', ph: 'optional' }))}${fld('Jump host', 'sm_jump', inp('jump', '', { id: 'sm_jump', ph: 'optional alias' }))}</div>
<div class="row end"><button type="submit" class="primary">Add host</button></div></form><div id="scan-manual-list">${scanManualListHtml(snap.manual)}</div></section></div>`
: H`<p class="muted">Staged discovery is unavailable in this runtime.</p>`, { cls: 'c12', actions: snap ? H`<button type="button" class="sm" data-act="scan-list">List hosts</button>` : '' });
}
const MESH_STATE = { missing_binary: 'Not installed', service_down: 'Installed, service not running', unregistered: 'Installed, not registered with an organization', registered_disconnected: 'Registered, not connected', connected: 'Connected' };
function meshCardHtml(d) {
if (!d) return H`<p class="muted">Mesh status is unavailable in this runtime.</p>`;
const det = d.detection || {}, pre = d.preflight || {}, plat = d.platform || {}, plan = d.plan || {}, blocking = arr(pre.blocking);
const dist = Array.isArray(d.distinct_from) ? d.distinct_from.join(', ') : d.distinct_from;
const overlap = blocking.some(b => /range|overlap/i.test(String(b)));
return H`<p class="section-desc"><b>${d.product || 'Cloudflare Mesh'}</b> is private device-to-device connectivity. It is not public ingress. Distinct from: ${dist || 'Cloudflare Tunnel'}</p>
<div class="detail-grid"><section><h4>Detection</h4>${kv([['State', badge(MESH_STATE[det.state] || det.state || 'unknown', det.state === 'connected' ? 'ok' : 'warn')], ['Version', det.version], ['Organization', det.organization], ['Device', det.device_id ? H`<code>${det.device_id}</code>` : undefined], ['Remedy', det.remedy || undefined]])}</section>
<section><h4>Platform</h4>${kv([['Supported', plat.supported ? 'yes' : 'no'], ['Reason', plat.reason], ['System', [plat.distro, plat.version, plat.arch].filter(Boolean).join(' ') || undefined]])}</section></div>
<h4>Preflight ${badge(pre.ok ? 'passed' : 'needs attention', pre.ok ? 'ok' : 'warn')}</h4>
${overlap ? H`<div class="alert warning" role="alert"><span><b>Coexistence warning</b>Mesh address range ${pre.mesh_range ? H`<code>${pre.mesh_range}</code>` : ''} overlaps another network${pre.tailscale_active ? ' while Tailscale is active' : ''}. Do not apply Mesh enrollment until this is resolved or a reviewed alternative below is chosen.</span></div>` : ''}
${arr(pre.findings).length ? H`<ul class="small findings">${pre.findings.map(f => H`<li>${badge(f.severity || 'info', /crit|high|error|block/i.test(f.severity) ? 'bad' : /warn|medium/i.test(f.severity) ? 'warn' : 'info')} ${f.detail}${blocking.includes(f.id) ? ' (blocking)' : ''}</li>`)}</ul>` : H`<p class="small muted">No preflight findings.</p>`}
${arr(pre.alternatives).length ? H`<h4>Reviewed alternatives</h4><ul class="small">${pre.alternatives.map(a => H`<li><code>${a.id}</code>: ${a.detail}</li>`)}</ul>` : ''}
<h4>Plan ${badge(plan.ready ? 'ready' : 'not ready', plan.ready ? 'ok' : 'warn')}</h4>
${arr(plan.blocked).length ? H`<ul class="small">${plan.blocked.map(b => H`<li>Blocked: ${b}</li>`)}</ul>` : ''}
${arr(plan.steps).length ? H`<ol class="plan-steps">${plan.steps.map(s => H`<li><b>${s.title}</b> ${badge(s.privilege || 'none')}${s.skip ? H` ${badge('already done', 'ok')}` : ''}${s.exposure ? H` <span class="small muted">exposure: ${s.exposure}</span>` : ''}</li>`)}</ol>` : ''}
${arr(plan.manual_steps).length ? H`<h4>Manual account steps</h4><ol class="small">${plan.manual_steps.map(m => H`<li>${m}</li>`)}</ol>` : ''}
${arr(plan.verify).length ? H`<h4>Verify</h4><ul class="small">${plan.verify.map(m => H`<li>${m}</li>`)}</ul>` : ''}
${plan.after ? H`<p class="small muted">After: ${plan.after}</p>` : ''}
${d.apply_command ? H`<h4>Apply command</h4><div data-copy-root class="applycmd"><code class="cmd block">${d.apply_command}</code> ${copyBtn('Copy command')}</div><p class="small muted">Applying needs root on the host. Run it in a terminal there. The dashboard cannot apply Mesh enrollment.</p>` : ''}
${d.live_enrollment ? H`<p class="small">${d.live_enrollment}</p>` : ''}`;
}


/* ---- staged discovery: browser state and handlers */
const scan = { v: null, snap: null, run: null, sel: new Set(), open: new Set(), q: '', state: '', sort: 'name', dir: 1, plan: null, hostkeys: {}, timer: null };
function scanInit(v, snap) {
clearTimeout(scan.timer); Object.assign(scan, { v, snap, run: null, sel: new Set(), open: new Set(), q: '', state: '', sort: 'name', dir: 1, plan: null, hostkeys: {} });
const r = arr(snap && snap.runs)[0]; if (r && r.status === 'running') { scan.run = r; scanPoll(r.id); }
}
const scanF = () => ({ q: scan.q, state: scan.state, sort: scan.sort, dir: scan.dir, sel: scan.sel, open: scan.open, hostkeys: scan.hostkeys });
function keepFocus(fn) {
const a = doc.activeElement, keys = ['data-act', 'data-change', 'data-id', 'data-sort'], sel = a && a !== doc.body && a.closest && a.closest('#scan-table') ? keys.filter(k => a.hasAttribute(k)).map(k => `[${k}="${CSS.escape(a.getAttribute(k))}"]`).join('') : '';
fn(); if (sel) { const n = $('#scan-table ' + sel); if (n) n.focus(); }
}
const drawScanTable = () => keepFocus(() => setHtml('scan-table', scanHostsTableHtml(scan.snap, scanF())));
function drawScan() {
const s = scan.snap || {};
setHtml('scan-providers', scanProvidersHtml(s)); setHtml('scan-manual-list', scanManualListHtml(s.manual));
setHtml('scan-counts', H`${Object.entries(s.counts || {}).filter(([, n]) => n).map(([k, n]) => badge(`${hostStateText(k)}: ${n}`, (HOST_STATE[k] || [])[1]))}`);
drawScanTable(); drawScanActions(); setHtml('scan-plan', enrollPlanHtml(scan.plan));
}
function drawScanActions() {
const n = scan.sel.size, p = $('#scan-probe'), e = $('#scan-plan-btn'); if (!p || !e) return;
p.disabled = e.disabled = !n; p.textContent = `Probe selected (${n})`; e.textContent = `Plan enrollment (${n})`; const link = $('#scan-link-btn'); if (link) link.disabled = n < 2;
}
async function loadHosts(snap) {
scan.snap = snap || await get('/api/admin/discovery/hosts');
const ids = new Set(arr(scan.snap.hosts).map(h => h.id)); scan.sel = new Set([...scan.sel].filter(i => ids.has(i)));
if (scan.v && scan.v.alive()) drawScan();
}
function scanPoll(id) {
clearTimeout(scan.timer); let fails = 0;
const tick = async () => {
if (!scan.v || !scan.v.alive() || !$('#scan-root')) return;
let r; try { r = await get('/api/admin/discovery/runs/' + enc(id), true); } catch { if (++fails < 5) scan.timer = setTimeout(tick, 3000); return; }
scan.run = r; setHtml('scan-stages', scanStagesHtml(r));
if (r.status === 'running') scan.timer = setTimeout(tick, 1500); else { try { await loadHosts(); } catch {  } }
};
scan.timer = setTimeout(tick, 1500);
}
A['scan-list'] = async t => { const old = t.textContent; t.innerHTML = '<span class="spin"></span> Listing'; try { await loadHosts(await post('/api/admin/discovery/hosts/list')); toast('Hosts listed', 'ok'); } finally { if (t.isConnected) t.textContent = old; } };
I['scan-filter'] = t => { scan.q = t.value; drawScanTable(); };
C['scan-state'] = t => { scan.state = t.value; drawScanTable(); };
C['scan-select'] = t => { t.checked ? scan.sel.add(t.dataset.id) : scan.sel.delete(t.dataset.id); drawScanActions(); };
C['scan-select-all'] = t => { scanVisible(scan.snap, scanF()).filter(h => !h.excluded).forEach(h => t.checked ? scan.sel.add(h.id) : scan.sel.delete(h.id)); drawScanTable(); drawScanActions(); };
A['scan-sort'] = t => { const k = t.dataset.sort; scan.dir = scan.sort === k ? -scan.dir : 1; scan.sort = k; drawScanTable(); };
A['scan-toggle'] = t => { const id = t.dataset.id; scan.open.has(id) ? scan.open.delete(id) : scan.open.add(id); drawScanTable(); const n = $(`#scan-table [data-act="scan-toggle"][aria-expanded][data-id="${CSS.escape(id)}"]`); if (n) n.focus(); };
A['scan-focus-manual'] = () => { const el = $('#sm_host'); if (el) { el.scrollIntoView?.({ block: 'center' }); el.focus(); } };
A['scan-link'] = async () => {
if (!await confirmDo('Link selected records?', H`<p>Confirm you independently verified these records belong to the same machine. Shared names or addresses are insufficient. Existing probe trust will be cleared.</p>`, 'Link records', false)) return;
await post('/api/admin/discovery/identity/link', {host_ids:[...scan.sel], confirm_same_machine:true});
scan.sel.clear(); scan.plan = null; await loadHosts(); toast('Machine records linked', 'ok');
};
A['scan-unlink'] = async t => {
if (!await confirmDo('Separate machine records?', H`<p>Each source becomes a separate record and needs fresh verification.</p>`, 'Separate records', false)) return;
await post('/api/admin/discovery/identity/unlink', {mapping_id:t.dataset.id});
scan.sel.clear(); scan.plan = null; await loadHosts(); toast('Records separated', 'ok');
};
A['scan-probe'] = async () => {
const run = await post('/api/admin/discovery/probe', { host_ids: [...scan.sel] });
scan.run = run; setHtml('scan-stages', scanStagesHtml(run)); if (run.status === 'running') scanPoll(run.id); else await loadHosts();
};
A['scan-cancel'] = async t => { const r = await post(`/api/admin/discovery/runs/${enc(t.dataset.id)}/cancel`); if (r && r.status) { scan.run = r; setHtml('scan-stages', scanStagesHtml(r)); } toast('Cancel requested', 'ok'); };
A['scan-plan'] = async () => { scan.plan = await post('/api/admin/discovery/enroll/plan', { host_ids: [...scan.sel], install_worker: true }); setHtml('scan-plan', enrollPlanHtml(scan.plan)); const b = $('#scan-plan [data-act="scan-apply"]'); if (b) b.focus(); };
A['scan-apply'] = async t => { scan.plan = await post('/api/admin/discovery/enroll/apply', { plan_id: t.dataset.id }); setHtml('scan-plan', enrollPlanHtml(scan.plan)); toast('Plan ' + (scan.plan.status || 'applied'), scan.plan.status === 'applied' ? 'ok' : 'error'); await loadHosts(); };
A['scan-hostkey-scan'] = async t => { scan.hostkeys[t.dataset.id] = await post('/api/admin/discovery/hostkey/scan', { host_id: t.dataset.id }); drawScanTable(); };
A['scan-hostkey-confirm'] = async t => {
if (!await confirmDo('Trust this host key?', H`<p>Confirm that <code>${t.dataset.fp}</code> is the fingerprint of <b>${t.dataset.id}</b>. Future SSH connections will trust it.</p>`, 'Trust fingerprint', false)) return;
await post('/api/admin/discovery/hostkey/confirm', { host_id: t.dataset.id, fingerprint: t.dataset.fp }); delete scan.hostkeys[t.dataset.id]; toast('Host key confirmed', 'ok'); await loadHosts();
};
F['scan-manual'] = async (f, o) => { await post('/api/admin/discovery/manual', { host: o.host, port: o.port || 22, user: o.user, label: o.label, jump: o.jump }); f.reset(); $('#sm_port').value = '22'; toast('Host added', 'ok'); await loadHosts(); };
A['scan-manual-del'] = async t => { await del('/api/admin/discovery/manual/' + enc(t.dataset.id)); toast('Removed', 'ok'); await loadHosts(); };


{
const baseServices = views.services;
views.services = async v => {
const [snap, mesh] = await Promise.all([soft('/api/admin/discovery/hosts'), soft('/api/admin/mesh')]);
scanInit(v, snap);
const extra = H`<div class="grid">${scanCardHtml(snap)}${card('Private connectivity: Cloudflare Mesh', H`<div id="mesh-card">${meshCardHtml(mesh)}</div>`, 'c12')}</div>`;
const render = v.render.bind(v);
return baseServices({ ...v, render: h => render(String(h).replace('<div class="c12" id="discovery-extra"></div>', `<div class="c12" id="discovery-extra">${extra}</div>`)) });
};
}
F.binding = async (f, o) => {
let command = [];
if (o.transport === 'stdio') { try { command = JSON.parse(o.command); } catch { throw new ApiError('Command must be a JSON array of arguments.', 400); } }
await post('/api/admin/bindings', {...o, command}); toast('Service saved. Press Start when ready.', 'ok'); location.hash = '#/services'; refresh();
};
A['binding-action'] = async t => {
const action = t.dataset.action;
if ((action === 'delete' || action === 'stop') && !await confirmDo(action === 'delete' ? 'Delete service?' : 'Stop service?', H`<p>${t.dataset.name}</p>`, action === 'delete' ? 'Delete' : 'Stop')) return;
const result = await post('/api/admin/bindings/' + enc(t.dataset.name) + '/' + action);
if (action === 'credential') {
panel.open('Connect ' + t.dataset.name, H`<p>Open the enrollment URL and use this one-time code to set the service’s OAuth password. It expires after ten minutes.</p><p><a href="${result.url}" target="_blank" rel="noopener noreferrer">${result.url}</a></p><div class="secret-once">${result.code}</div><p class="small muted">Private services require SSH port forwarding to reach the enrollment page. Add the service’s /mcp URL in your MCP client and authorize through OAuth.</p>`);
} else { toast(action === 'start' ? 'Service started' : action === 'stop' ? 'Service stopped' : 'Service deleted', 'ok'); refresh(); }
};


const fs = { target: 'local', roots: [], denied: [], override: false, timer: null };
views.filesystem = async v => {
const target = v.params.get('target') || 'local';
const [policy, ssh, nodes, perm] = await Promise.all([get('/api/admin/policy'), soft('/api/admin/ssh'), soft('/api/admin/nodes'), get('/api/admin/permissions?target=' + enc(target))]);
const tp = target === 'local' ? policy : ((policy.targets || {})[target] || null);
fs.target = target; fs.override = target !== 'local' && !!tp;
fs.roots = (tp && tp.allowed_roots ? tp.allowed_roots : arr(perm.allowed_roots)).map(r => typeof r === 'string' ? { path: r, mode: 'rw' } : { path: r.path, mode: r.mode === 'ro' ? 'ro' : 'rw' });
fs.denied = (tp && tp.denied_roots ? tp.denied_roots : arr(perm.denied_roots)).slice();
fs.perm = perm;
const targets = ['local', ...arr(ssh, 'targets').map(s => s.name), ...arr(nodes, 'nodes').map(n => n.name)];
if (!targets.includes(target)) targets.push(target);
v.render(H`${head('Filesystem', 'Locations MCP clients may read or write. Everything else is denied.', H`<label for="fsTarget" class="muted">Target</label><select id="fsTarget" data-change="fs-target">${targets.map(t => opt(t, target, t === 'local' ? 'local (this machine)' : t))}</select>`)}
${al('info', 'Other locations: Denied', H`Only the allowed roots below are reachable on <b>${target}</b>; denied roots win over allowed roots.`, H`${enforcement(perm, perm.sandbox)}`)}
${perm.sandbox && !perm.sandbox.active && target === 'local' ? al('warning', 'Path checks only', H`File tools check paths, but shell commands are not OS-confined. ${perm.sandbox.reason || ''}`, H`<a class="btn sm" href="#/local">Sandbox</a>`) : ''}
${target !== 'local' ? H`<div class="alert ${fs.override ? 'info' : 'warning'}"><span>${fs.override ? 'This target has its own permission override.' : 'No override yet: saving creates one for this target only.'}</span>${fs.override ? H`<button class="sm danger" data-act="fs-drop">Remove override</button>` : ''}</div>` : ''}
<div class="grid">${card('Allowed roots', H`<div id="fsRoots"></div>
<hr class="sep"><form data-form="fs-add" class="row" autocomplete="off"><input id="fsPath" name="path" class="grow" placeholder="${target === 'local' ? '~/projects or /srv/data' : '/home/user/app'}" data-input="fs-validate" aria-label="Path to allow" required>
<select name="mode" aria-label="Access mode"><option value="rw">read/write</option><option value="ro">read-only</option></select><button type="submit">Add path</button></form><div id="fsVal" class="small" aria-live="polite"></div>`, 'c7')}
${card('Denied roots', H`<p class="small muted">One path per line. Credentials (SSH, cloud, Loopback config) are denied by default.</p><textarea id="fsDenied" aria-label="Denied roots" spellcheck="false">${fs.denied.join('\n')}</textarea>`, 'c5')}
<div class="c12"><div id="fsErr"></div><div class="row end"><button data-act="refresh">Discard changes</button><button class="primary" data-act="fs-save">Save permissions</button></div></div></div>`);
drawRoots();
};
function drawRoots() {
const box = $('#fsRoots'); if (!box) return;
const ex = {}; arr(fs.perm && fs.perm.allowed_roots).forEach(r => { ex[r.path] = r; });
box.innerHTML = String(table(['Path', 'Resolved', 'Exists', 'Mode', ['', 'act']], fs.roots.map((r, i) => {
const e = ex[r.path];
return H`<tr><td><code>${r.path}</code></td><td class="small muted">${e ? e.resolved : 'save to resolve'}</td><td>${e ? okb(e.exists, 'yes', 'missing') : '—'}</td>
<td><button class="sm" data-act="fs-mode" data-i="${i}" aria-label="Toggle mode for ${r.path}">${r.mode === 'rw' ? 'read/write' : 'read-only'}</button></td><td class="act"><button class="sm danger" data-act="fs-revoke" data-i="${i}">Revoke</button></td></tr>`;
}), 'No allowed roots: file tools cannot reach anything.'));
}
C['fs-target'] = t => { location.hash = '#/filesystem?target=' + enc(t.value); };
A['fs-mode'] = t => { const r = fs.roots[+t.dataset.i]; r.mode = r.mode === 'rw' ? 'ro' : 'rw'; drawRoots(); };
A['fs-revoke'] = t => { fs.roots.splice(+t.dataset.i, 1); drawRoots(); };
F['fs-add'] = (f, o) => {
if (!o.path) return;
if (fs.roots.some(r => r.path === o.path)) { toast('Already allowed', 'error'); return; }
fs.roots.push({ path: o.path, mode: o.mode }); f.reset(); $('#fsVal').innerHTML = ''; drawRoots();
};
I['fs-validate'] = t => {
clearTimeout(fs.timer); const p = t.value.trim(), out = $('#fsVal');
if (!p) { out.innerHTML = ''; return; }
if (fs.target !== 'local') { out.innerHTML = '<span class="muted">Remote paths are validated by the target when used.</span>'; return; }
fs.timer = setTimeout(async () => {
try {
const r = await api('/api/admin/permissions/validate-path', { method: 'POST', body: { path: p }, quiet: true });
if (t.value.trim() !== p) return;
out.innerHTML = String(H`<div class="row">${r.exists ? badge(r.is_dir ? 'directory' : 'file', 'ok') : badge('does not exist', 'warn')} ${r.within_home === false ? badge('outside home', 'warn') : ''} <span>→ <code>${r.resolved}</code></span>${r.symlink_target ? H` <span class="muted">symlink to <code>${r.symlink_target}</code></span>` : ''}</div>
${arr(r.warnings).map(w => H`<div class="alert warning small"><span>${w}</span></div>`)}`);
t.classList.toggle('invalid', !r.exists);
} catch (e) { out.innerHTML = String(errorsHtml(e)); }
}, 350);
};
A['fs-save'] = async () => {
const denied = lines($('#fsDenied').value), box = $('#fsErr'); showErrors(box, null);
try {
if (fs.target === 'local') await put('/api/admin/policy', { allowed_roots: fs.roots, denied_roots: denied });
else await put('/api/admin/permissions/' + enc(fs.target), { allowed_roots: fs.roots, denied_roots: denied });
done('Permissions saved');
} catch (e) { if (e instanceof ApiError) box.innerHTML = String(errorsHtml(e)); throw e; }
};
A['fs-drop'] = async () => {
if (!await confirmDo('Remove override?', H`<p><b>${fs.target}</b> falls back to the default remote permissions.</p>`, 'Remove override')) return;
await del('/api/admin/permissions/' + enc(fs.target)); done('Override removed');
};


views.shell = async v => {
const [prof, perm, policy, appr, cfg] = await Promise.all([get('/api/admin/policy/profiles'), get('/api/admin/permissions?target=local'), get('/api/admin/policy'), soft('/api/admin/approvals'), get('/api/admin/config')]);
const profiles = (prof && prof.profiles) || {}, aliases = (prof && prof.aliases) || {};
const curP = aliases[policy.profile] || policy.profile, sb = perm.sandbox || {}, ack = !!((cfg.sandbox || {}).acknowledge_unenforced);
const flag = (k, t, d) => H`<label class="switch"><span><b>${t}</b><small>${d}</small></span><input type="checkbox" data-change="policy-flag" data-key="${k}"${chk(policy[k])} aria-label="${t}"></label>`;
v.render(H`${head('Shell', 'Choose how much an MCP client may do with commands on this machine.')}
<div class="grid">${Object.entries(profiles).map(([name, p]) => H`<section class="card c4 ${name === curP ? 'sel' : ''}"><div class="card-head"><h2>${p.title || name}</h2>${name === curP ? badge('active', 'accent') : ''}</div>
<p class="muted">${p.summary || ''}</p><div class="chips">${p.allow_shell === false ? badge('no shell', 'off') : p.allow_shell ? badge('shell') : ''}${p.file_mode ? badge('files: ' + p.file_mode) : ''}${p.approvals ? badge('approvals: ' + p.approvals) : ''}${p.sandbox_required ? badge('sandbox required', 'info') : ''}</div>
${name === curP ? '' : H`<div class="row end"><button class="sm" data-act="set-profile" data-name="${name}" data-title="${p.title || name}">Use ${p.title || name}</button></div>`}</section>`)}
${card('Effective permissions', H`${permsHtml(perm, sb)}<p class="small muted">Profile + switches + what the OS sandbox enforces.</p>`)}
${card('Capabilities', H`${flag('allow_process_control', 'Process control', 'List and signal processes owned by the service user.')}${flag('allow_fleet', 'Fleet routing', 'Route MCP calls to registered nodes and SSH targets.')}${flag('allow_browser', 'Browser automation', 'Optional headless browser adapter.')}${flag('allow_desktop', 'Desktop automation', 'Native keyboard, mouse and screenshots.')}`)}
${card('Execution security', H`${sandboxHtml(sb)}
<label class="switch"><span><b>OS sandbox enforcement</b><small>On: automatic OS confinement. Off: commands run with the service account's normal OS privileges, including its existing sudo rights.</small></span><input type="checkbox" data-change="sandbox-enforcement"${chk((cfg.sandbox || {}).backend !== 'none')} aria-label="OS sandbox enforcement"></label>
<p class="small muted">${sb.backend === 'landlock' ? 'Landlock sets NoNewPrivileges and prevents sudo elevation.' : sb.active ? 'An active sandbox can constrain privilege elevation.' : 'No OS confinement. Sudo still depends on the operating system’s authorization.'} Changes apply to newly launched processes; existing jobs and terminals retain their previous execution context.</p>`, 'c6')}
${card('Unenforced shell acknowledgement', H`${sb.active ? H`<div class="alert ok"><span>The OS sandbox (${sb.backend}) is active; no acknowledgement is needed.</span></div>` :
al('critical', 'No OS sandbox is active.', H`Acknowledging lets restricted profiles run shell commands <b>without confinement</b>: they can touch anything the service user can. Prefer bubblewrap or Landlock.`)}
<label class="check"><input type="checkbox" data-change="ack"${chk(ack)}> <span>I understand shell commands may run without OS confinement on this machine<small>Writes <code>sandbox.acknowledge_unenforced</code></small></span></label>`, { cls: 'c6', id: 'ack' })}
${card('Pending approvals', H`<p class="small muted">Review the complete command before deciding. An approval binds the exact command, working directory, target and caller.</p>${approvalsTable(arr(appr, 'approvals'))}`, { cls: 'c12', actions: H`<button class="sm" data-act="appr-reload">Refresh</button>` })}
${card('Approval history', H`<div id="appr-history" aria-live="polite"><div class="empty">Loading history…</div></div>`, 'c12')}</div>`);
loadApprHistory();
};
A['set-profile'] = async t => {
if (!await confirmDo('Switch profile?', H`<p>Switch this machine to <b>${t.dataset.title}</b>? It applies to new MCP calls immediately.</p>`, 'Switch profile', false)) return;
await put('/api/admin/policy', { profile: t.dataset.name }); done('Profile changed');
};
C['policy-flag'] = async t => {
try { await put('/api/admin/policy', { [t.dataset.key]: t.checked }); toast('Saved', 'ok'); } catch (e) { t.checked = !t.checked; throw e; }
};
C['sandbox-enforcement'] = async t => {
const enabled = t.checked;
if (!enabled && !await modal({title: 'Disable OS sandbox?', danger: true, typed: 'DISABLE SANDBOX', ok: 'Disable sandbox', body: H`<p>New shell commands, jobs and terminals will run without OS filesystem confinement. They can access anything the service account can access, and may use its existing sudo rights. This also removes kernel protection of denied paths. MCP authentication and command policy remain in effect. Only proceed on a machine you deliberately administer.</p>`})) { t.checked = true; return; }
t.disabled = true;
try {
await put('/api/admin/config', {sandbox: enabled ? {backend:'auto', require_enforcement:true, acknowledge_unenforced:false} : {backend:'none', require_enforcement:false, acknowledge_unenforced:true}});
done(enabled ? 'Automatic OS sandbox selected' : 'OS sandbox disabled');
} catch(e) { t.checked = !enabled; throw e; }
finally { t.disabled = false; }
};
C.ack = async t => {
if (t.checked && !await confirmDo('Allow unconfined shell?', H`<p>Commands from MCP clients will run <b>without OS sandboxing</b>. Path policy cannot stop a shell command from reading other files.</p>`, 'I understand')) { t.checked = false; return; }
try { await put('/api/admin/config', { sandbox: { acknowledge_unenforced: t.checked } }); done(); } catch (e) { t.checked = !t.checked; throw e; }
};



/* -- MCP tools */
/* The server merges every enable/disable against its authoritative lists (POST /api/admin/policy/tools) and
 * returns the resulting catalog, which is rendered back verbatim. Changes are serialized through one queue so a
 * rapid second click can never overwrite the first, and the checkbox state always comes from the server. */
const tl = { queue: Promise.resolve(), tools: [] };
const toolConfigured = t => t.configured ?? (t.enabled !== false);
const toolAdvertised = t => t.advertised ?? (t.enabled !== false);
function toolExposure(t) {
const readiness = { blocked: 'Blocked by policy', unavailable: 'Missing prerequisite', prerequisites_present: 'Prerequisites found', unknown: 'Readiness unknown' };
const check = t.last_adapter_check;
return H`<div class="chips">${badge(toolAdvertised(t) ? 'Advertised' : 'Hidden', toolAdvertised(t) ? 'ok' : 'off')}
${badge(readiness[t.readiness] || readiness.unknown, t.readiness === 'blocked' || t.readiness === 'unavailable' ? 'warn' : 'info')}</div>
<div class="small muted">${t.hidden_reason || t.readiness_reason || ''}</div>
${check ? H`<div class="small muted">Last browser adapter check ${check.ok ? 'passed' : 'failed'}.</div>` : ''}`;
}
function toolRows(T) {
const groups = {};
T.forEach(t => { (groups[t.category || 'other'] = groups[t.category || 'other'] || []).push(t); });
const ann = t => {
const a = t.annotations || {}, c = [];
if (a.readOnlyHint) c.push(badge('read-only', 'ok'));
if (a.destructiveHint) c.push(badge('destructive', 'bad'));
if (a.idempotentHint) c.push(badge('idempotent', 'info'));
if (t.network || a.openWorldHint) c.push(badge('network', 'warn'));
return c;
};
return Object.keys(groups).sort().map(g => H`<tr class="group-row" data-group="${g}"><td colspan="7"><span class="grow">${g} <span class="muted">· ${groups[g].filter(toolAdvertised).length}/${groups[g].length} advertised</span></span>
<span class="group-actions"><button type="button" class="sm ghost" data-act="tools-group" data-group="${g}" data-on="1">All on</button><button type="button" class="sm ghost" data-act="tools-group" data-group="${g}" data-on="0">All off</button></span></td></tr>${groups[g].map(t => H`<tr data-tool="${(t.name + ' ' + (t.title || '') + ' ' + g).toLowerCase()}" data-tool-name="${t.name}" data-tool-group="${g}">
<td><input type="checkbox" data-change="tool-toggle" data-name="${t.name}"${chk(toolConfigured(t))} aria-label="Allow ${t.name} in tool policy"></td>
<td><code>${t.name}</code>${t.title && t.title !== t.name ? H` <b>${t.title}</b>` : ''}<div class="small muted">${String(t.description || '').slice(0, 160)}</div></td>
<td data-tool-exposure="${t.name}">${toolExposure(t)}</td><td><div class="chips">${ann(t)}</div></td><td><code class="small">${t.scope || ''}</code></td><td>${t.target || ''}</td><td>${t.approval && t.approval !== 'none' ? badge(t.approval, 'warn') : badge('none', 'off')}</td></tr>`)}`);
}
function toolSummary(T) {
const profile = T[0]?.policy_profile;
return `${T.length} registered · ${T.filter(toolConfigured).length} allowed by tool policy · ${T.filter(toolAdvertised).length} advertised in tools/list${profile ? ` · ${profile} profile` : ''}`;
}
views.tools = async v => {
const tools = await get('/api/admin/tools');
const T = tl.tools = arr(tools, 'tools');
v.render(H`${head('MCP tools', raw(`<span data-tools-summary>${esc(toolSummary(T))}</span>`), H`<input type="search" placeholder="Filter tools" data-input="tool-filter" aria-label="Filter tools">`)}
<div class="card"><p class="small muted">The gateway shows its current catalog. Clients can retain an earlier list until they refresh it. The scope column shows what each call requires. Client authorization and end-to-end execution are unverified here.</p>
<div class="row bulk-bar" data-testid="tools-bulk"><span class="small muted grow" data-tools-scope>Bulk actions apply to all ${T.length} tools.</span>
<button type="button" class="sm" data-act="tools-bulk" data-on="1" data-testid="tools-select-all">Select all</button>
<button type="button" class="sm" data-act="tools-bulk" data-on="0" data-testid="tools-deselect-all">Deselect all</button></div>
${table(['Allowed', 'Tool', 'Gateway exposure', 'Annotations', 'Required scope', 'Target', 'Approval'], toolRows(T), 'No tools reported.')}</div>`);
};
const visibleToolNames = () => $$('tr[data-tool]').filter(r => !r.hidden).map(r => r.dataset.toolName);
I['tool-filter'] = t => {
const q = t.value.trim().toLowerCase();
$$('tr[data-tool]').forEach(r => { r.hidden = !!q && !r.dataset.tool.includes(q); });
$$('tr.group-row').forEach(r => { r.hidden = !!q && !$$(`tr[data-tool-group="${CSS.escape(r.dataset.group)}"]`).some(x => !x.hidden); });
const n = visibleToolNames().length, scope = $('[data-tools-scope]');
if (scope) scope.textContent = q ? `Bulk actions apply to the ${n} tools matching “${t.value.trim()}”.` : `Bulk actions apply to all ${tl.tools.length} tools.`;
const sa = $('[data-testid="tools-select-all"]'), da = $('[data-testid="tools-deselect-all"]');
if (sa) sa.textContent = q ? `Select ${n} shown` : 'Select all';
if (da) da.textContent = q ? `Deselect ${n} shown` : 'Deselect all';
};

function applyTools(res) {
const T = tl.tools = arr(res && res.tools, 'tools').length ? arr(res.tools) : tl.tools;
T.forEach(t => {
const name = CSS.escape(t.name);
const box = $(`input[data-change="tool-toggle"][data-name="${name}"]`);
if (box) box.checked = toolConfigured(t);
const exposure = $(`[data-tool-exposure="${name}"]`);
if (exposure) exposure.innerHTML = String(toolExposure(t));
});
$$('tr.group-row').forEach(r => { const g = r.dataset.group, rows = T.filter(t => (t.category || 'other') === g); const c = $('.muted', r); if (c) c.textContent = `· ${rows.filter(toolAdvertised).length}/${rows.length} advertised`; });
const sum = $('[data-tools-summary]'); if (sum) sum.textContent = toolSummary(T);
arr(res && res.warnings).forEach(w => toast(w, 'warn', 6000));
}

function toolChange(body, label) {
const job = tl.queue.then(async () => { const res = await post('/api/admin/policy/tools', body); applyTools(res); if (label) toast(label, 'ok'); return res; });
tl.queue = job.catch(() => {});
return job;
}
C['tool-toggle'] = async t => {
const name = t.dataset.name, on = t.checked;
try { await toolChange({ changes: { [name]: on } }, `${name} ${on ? 'allowed' : 'denied'} in tool policy`); }
catch (e) { t.checked = !on; throw e; }
};
A['tools-bulk'] = async t => {
const on = t.dataset.on === '1', names = visibleToolNames(), all = names.length === tl.tools.length;
if (!on && all && !await confirmDo('Disable every tool?', H`<p>The gateway will hide all <b>${names.length}</b> tools from fresh listings and refuse their calls. The policy records an explicit deny-all.</p>`, 'Disable all')) return;
await toolChange(all ? { all: on } : { all: on, names }, `${on ? 'Allowed' : 'Denied'} ${names.length} tool${names.length === 1 ? '' : 's'}`);
};
A['tools-group'] = async t => {
const on = t.dataset.on === '1', names = $$(`tr[data-tool-group="${CSS.escape(t.dataset.group)}"]`).map(r => r.dataset.toolName);
await toolChange({ all: on, names }, `${on ? 'Allowed' : 'Denied'} ${t.dataset.group} tools`);
};


/* -- Authentication */
views.auth = async v => {
const a = await get('/api/admin/auth');
const tokens = arr(a.api_tokens), clients = arr(a.clients), grants = arr(a.grants), sessions = arr(a.sessions), events = arr(a.events), methods = arr(a.methods);
const legacy = !!a.legacy_machine_token_mcp;
const cName = id => (clients.find(c => c.client_id === id) || {}).client_name || id;
v.render(H`${head('Authentication', 'Who can reach the MCP endpoint and the dashboard.', H`<button class="primary" data-act="create-token">Create API token</button>`)}
${legacy ? al('warning big', 'Legacy shared machine token is enabled for MCP', 'Its holders get full access with no per-client revocation. Migrate, then disable it.', H`<a class="btn sm" href="#legacy">Migration checklist</a>`) : ''}
<div class="grid">
${card('Methods', methods.length ? H`${methods.map(m => H`<div class="alert ${m.recommended ? 'ok' : m.discouraged || /legacy/i.test(m.id || m.name || '') ? 'warning' : 'info'}"><span><b>${m.title || m.name || m.id}</b>${m.description || m.summary || ''}</span>${m.enabled === undefined ? '' : okb(m.enabled, 'enabled', 'off')}</div>`)}` :
H`${al('ok', 'OAuth 2.1 + PKCE (recommended)', 'Per-client, scoped, revocable grants for clients that support it.')}
${al('info', 'API tokens', 'For bearer-only clients. Scoped, expiring, revocable.')}
${al('warning', 'Legacy shared machine token (discouraged)', 'One secret for everything. Keep it for local recovery only.')}`)}
${card('Summary', kv([['Dashboard password', okb(a.password_set, 'set', 'not set')], ['OAuth clients', a.oauth_clients ?? clients.length], ['Active grants', a.active_oauth_grants ?? grants.length], ['API tokens', a.api_tokens ?? tokens.length], ['Issuers', arr(a.issuers).length ? H`${a.issuers.map(u => H`<div><code>${u}</code></div>`)}` : null], ['Resource URIs', arr(a.resource_uris).length ? H`${a.resource_uris.map(u => H`<div><code>${u}</code></div>`)}` : null]]))}
${card('API tokens', table(['Name', 'Scopes', 'Created', 'Expires', 'Last used', 'State', ['', 'act']], tokens.map(t => {
const dead = t.revoked_at || (t.expires_at && t.expires_at < now());
return H`<tr><td><b>${t.name}</b><div class="small muted"><code>lbk_${t.id}_…</code> ${t.note || ''}</div></td><td><div class="chips">${String(t.scope || '').split(' ').filter(Boolean).map(s => badge(s))}</div></td><td>${time(t.created_at)}</td><td>${t.expires_at ? time(t.expires_at) : 'never'}</td><td>${time(t.last_used_at)}</td>
<td>${t.revoked_at ? badge('revoked', 'off') : dead ? badge('expired', 'off') : badge('active', 'ok')}</td><td class="act">${dead ? '' : H`<button class="sm danger" data-act="revoke" data-kind="tokens" data-id="${t.id}" data-label="${t.name}">Revoke</button>`}</td></tr>`;
}), 'No API tokens yet.'), 'c12')}
${card('OAuth clients', table(['Name', 'Kind', 'Created', 'Last used', ['Grants', 'num'], 'State', ['', 'act']], clients.map(c => H`<tr><td><b>${c.client_name || c.client_id}</b><div class="small muted">${arr(c.redirect_uris).slice(0, 2).join(' · ')}</div></td><td>${c.kind}</td><td>${time(c.created_at)}</td><td>${time(c.last_used_at)}</td><td class="num">${c.active_grants ?? 0}</td>
<td>${c.revoked_at ? badge('revoked', 'off') : badge('active', 'ok')}</td><td class="act">${c.revoked_at ? '' : H`<button class="sm danger" data-act="revoke" data-kind="clients" data-id="${c.client_id}" data-label="${c.client_name || c.client_id}">Revoke</button>`}</td></tr>`), 'No OAuth clients have connected yet.'), 'c12')}
${card('OAuth grants', table(['Client', 'Scopes', 'Resource', 'Created', 'Expires', ['', 'act']], grants.map(g => H`<tr><td>${cName(g.client_id)}</td><td><div class="chips">${String(g.scope || '').split(' ').filter(Boolean).map(s => badge(s))}</div></td><td><code class="small">${g.resource || ''}</code></td><td>${time(g.created_at)}</td><td>${time(g.expires_at)}</td>
<td class="act"><button class="sm danger" data-act="revoke" data-kind="grants" data-id="${g.family_id}" data-label="grant for ${cName(g.client_id)}">Revoke</button></td></tr>`), 'No active grants.'), 'c12')}
${card('Dashboard sessions', H`${table(['Signed in', 'Last seen', 'Expires', 'IP', 'Browser'], sessions.map(s => H`<tr><td>${time(s.created_at)}</td><td>${time(s.last_seen_at)}</td><td>${time(s.expires_at)}</td><td>${s.ip}</td><td class="small muted">${String(s.user_agent || '').slice(0, 80)}</td></tr>`), 'No sessions.')}
<div class="row end"><button class="danger" data-act="revoke-sessions">Sign out all sessions</button></div>`)}
${card('Dashboard account', H`<p class="small">Current username: <b>${a.dashboard_username || 'Not set (legacy password login)'}</b>. Account changes sign out every dashboard session.</p>
<form data-form="dashboard-account" autocomplete="off">${errBox}
${fld('Current password or machine token', 'ac_current', inp('current', '', { id: 'ac_current', type: 'password', req: true }))}
${fld('Dashboard username', 'ac_username', inp('username', a.dashboard_username || '', { id: 'ac_username', req: true, extra: 'autocomplete="username" maxlength="80"' }))}
${fld('New password', 'ac_password', inp('password', '', { id: 'ac_password', type: 'password', req: true, extra: 'autocomplete="new-password" minlength="10"' }))}
${fld('Repeat password', 'ac_repeat', inp('repeat', '', { id: 'ac_repeat', type: 'password', req: true, extra: 'autocomplete="new-password"' }))}
<button class="primary" type="submit">Save account and sign out</button></form>`)}
${card('Connector setup key', H`<p>Reusable authorization key: ${a.connector_key_set ? 'set' : 'not set'}. Add the MCP URL in an OAuth client, then enter this key on the Loopback consent page and approve the scopes.</p>
<p class="small">The key cannot open the dashboard or call MCP tools directly. Rotation prevents future approvals with the old key. Existing OAuth grants and bearer API tokens remain valid. Revoke a grant or client separately to remove its access.</p>
<button data-act="connector-key" class="primary">${a.connector_key_set ? 'Rotate' : 'Create'} setup key</button>`)}
${card('Change dashboard password', H`<form data-form="password" autocomplete="off">${errBox}
${fld('Current password or machine token', 'f_current', inp('current', '', { type: 'password', req: true, extra: 'autocomplete="current-password"' }))}
${fld('New password', 'f_new', inp('new', '', { type: 'password', req: true, extra: 'autocomplete="new-password" minlength="10"' }), 'At least 10 characters; a passphrase is best.')}
${fld('Repeat new password', 'f_new2', inp('new2', '', { type: 'password', req: true, extra: 'autocomplete="new-password"' }))}
<div class="row end"><button type="submit" class="primary">Change password</button></div></form>`)}
<section class="card c6" id="legacy"><div class="card-head"><h2>Legacy machine token</h2>${legacy ? badge('enabled', 'bad') : badge('disabled', 'ok')}</div>
<ol class="small"><li>Give every machine-token client an API token or OAuth.</li><li>Confirm each client shows a recent “last used”.</li><li>Disable the legacy token here.</li><li>Rotate the machine token so any leaked copy is useless.</li></ol>
<div class="row end">${legacy ? H`<button class="primary" data-act="legacy" data-on="0">Disable legacy token for MCP</button>` : H`<button class="danger" data-act="legacy" data-on="1">Re-enable legacy token</button>`}</div></section>
<section class="card c6 danger-zone"><div class="card-head"><h2>Rotate credentials</h2></div>
<div class="switch"><span><b>Machine token</b><small>The new value is never shown here; read it locally with <code>loopback token</code>.</small></span><button class="danger sm" data-act="rotate" data-what="machine-token">Rotate</button></div>
<div class="switch"><span><b>OAuth signing key</b><small>Invalidates every OAuth access token; clients refresh automatically.</small></span><button class="danger sm" data-act="rotate" data-what="signing-key">Rotate</button></div></section>
${card('Recent auth events', table(['When', 'Event', 'Principal', 'IP'], events.slice(0, 50).map(e => H`<tr><td>${time(e.ts)}</td><td>${badge(e.event, /fail|revoked|locked/.test(e.event) ? 'warn' : '')}</td><td>${e.principal || ''}</td><td>${e.ip || ''}</td></tr>`), 'No events.'), 'c12')}
</div>`);
};
const SCOPES = [['loopback:read', 'Read files, list directories, diagnostics'], ['loopback:write', 'Modify files in permitted locations'], ['loopback:exec', 'Run commands, jobs and terminals'], ['loopback:fleet', 'Route to nodes and SSH targets']];
A['create-token'] = async () => {
const o = await modal({
title: 'Create API token', ok: 'Create token', danger: false,
body: H`${fld('Name', 'tk_name', inp('name', '', { id: 'tk_name', req: true, ph: 'e.g. perplexity-desktop' }))}
<div class="field"><span class="label">Scopes</span>${SCOPES.map(([s, d], i) => H`<label class="check"><input type="checkbox" name="scope:${s}"${chk(i === 0)}> <span><code>${s}</code><small>${d}</small></span></label>`)}</div>
${fld('Expires', 'tk_ttl', raw(`<select id="tk_ttl" name="ttl"><option value="604800">in 7 days</option><option value="2592000" selected>in 30 days</option><option value="7776000">in 90 days</option><option value="31536000">in 1 year</option><option value="">never</option></select>`))}
${fld('Note', 'tk_note', inp('note', '', { id: 'tk_note', ph: 'optional' }))}`,
});
if (!o) return;
const scopes = Object.keys(o).filter(k => k.startsWith('scope:') && o[k]).map(k => k.slice(6));
if (!scopes.length) { toast('Pick at least one scope', 'error'); return; }
const r = await post('/api/admin/auth/tokens', { name: o.name, scopes, ttl_seconds: o.ttl ? Number(o.ttl) : null, note: o.note || '' });
let secret = r.token;
await modal({
title: 'Copy your API token now', ok: 'Done', okOnly: true,
body: H`${al('warning', 'Shown once.', 'Only a hash is stored. If lost, revoke it and create another.')}
<div class="secret-once" id="secretOnce">${secret}</div><div class="row"><button type="button" class="sm" data-act="copy-secret">Copy</button><span class="small muted">Use as <code>Authorization: Bearer …</code></span></div>`,
});
secret = null; r.token = null;
if (parseHash().name === 'auth') refresh();
};
A['copy-secret'] = async t => {
const el = $('#secretOnce'); if (!el) return;
try { await navigator.clipboard.writeText(el.textContent); t.textContent = 'Copied'; }
catch { const s = getSelection(), r = doc.createRange(); r.selectNodeContents(el); s.removeAllRanges(); s.addRange(r); toast('Press Ctrl/Cmd+C to copy'); }
};
A.revoke = async t => {
if (!await confirmDo('Revoke?', H`<p>Revoke <b>${t.dataset.label}</b>? Clients using it lose access immediately.</p>`, 'Revoke')) return;
await del(`/api/admin/auth/${t.dataset.kind}/${enc(t.dataset.id)}`); done('Revoked');
};
A['revoke-sessions'] = async () => {
if (!await confirmDo('Sign out everywhere?', H`<p>Every dashboard session, including this one, is ended.</p>`, 'Sign out all')) return;
await post('/api/admin/auth/sessions/revoke-all'); toLogin();
};
F['dashboard-account'] = async (f, o) => {
if (o.password !== o.repeat) throw new ApiError('The passwords do not match.', 400);
await post('/api/admin/auth/account', { current: o.current, username: o.username, password: o.password }); toLogin();
};
A['connector-key'] = async () => {
const o = await modal({ title: 'Create or rotate connector setup key', ok: 'Generate key',
body: H`<p>The old key stops authorizing new clients. Existing grants remain valid. Revoke grants separately to remove access.</p>${fld('Current password or machine token', 'ck_current', inp('current', '', { id: 'ck_current', type: 'password', req: true }))}` });
if (!o) return;
const r = await post('/api/admin/auth/connector-key', { current: o.current });
await modal({ title: 'Copy your connector setup key now', ok: 'Done', okOnly: true,
body: H`<p>Shown once. Enter it only on this Loopback instance's OAuth consent page. Reuse it to authorize additional clients.</p><div class="secret-once" id="secretOnce">${r.key}</div><button type="button" data-act="copy-secret">Copy</button>` });
r.key = null; refresh();
};
F.password = async (f, o) => {
if (o.new !== o.new2) throw new ApiError('The new passwords do not match.', 400);
await post('/api/admin/auth/password', { current: o.current, new: o.new }); f.reset(); toast('Password changed', 'ok');
};
A.legacy = async t => {
const on = t.dataset.on === '1';
if (!await confirmDo(on ? 'Re-enable legacy token?' : 'Disable legacy token?', on ? H`<p>Holders of the machine token regain full MCP access. Use only to recover an unmigrated client.</p>` : H`<p>Clients still using the machine token get 401 and must switch to OAuth or an API token.</p>`, on ? 'Enable' : 'Disable', on)) return;
await post('/api/admin/auth/legacy-token', { enabled: on }); done(on ? 'Legacy token enabled' : 'Legacy token disabled');
};
A.rotate = async t => {
const mt = t.dataset.what === 'machine-token';
if (!await confirmDo(mt ? 'Rotate machine token?' : 'Rotate signing key?', mt ? H`<p>The old machine token stops working. Read the new one on this machine with <code>loopback token</code>; it is never sent to the browser.</p>` : H`<p>All OAuth access tokens become invalid; clients refresh automatically.</p>`, 'Rotate')) return;
await post('/api/admin/auth/rotate-' + t.dataset.what); done('Rotated');
};


async function ingressData() { const [ing, cfg] = await Promise.all([get('/api/admin/ingress'), get('/api/admin/config')]); return { ing: ing || {}, cfg: (cfg.ingress || {}) }; }
const bothNote = ing => (ing.cloudflare || {}).enabled && (ing.tailscale || {}).enabled
? al('info', 'Both ingress paths are active', H`Clients can reach this machine through Cloudflare (public) and Tailscale (${ing.tailscale.mode === 'funnel' ? 'public funnel' : 'tailnet only'}).`) : '';
async function diagInto(name) {
const box = $('#diag'); if (!box) return;
const d = await soft(`/api/admin/ingress/${name}/diagnostics`);
const list = arr(d, 'checks', 'diagnostics');
if (box.isConnected) box.innerHTML = String(list.length ? table(['', 'Check', 'Detail'], list.map(c => H`<tr><td>${dot(c.ok ? 'healthy' : 'unreachable')}</td><td>${c.name}</td><td class="small">${c.detail || ''}</td></tr>`)) : H`<div class="empty">No diagnostics available.</div>`);
}
A['ing-restart'] = async t => {
if (!await confirmDo('Restart ' + t.dataset.name + '?', H`<p>Connections through this path drop for a few seconds.</p>`, 'Restart', false)) return;
await post(`/api/admin/ingress/${t.dataset.name}/restart`); done('Restarted');
};
A['ing-diag'] = t => diagInto(t.dataset.name);
const ngrokCard = (ing, cfg) => {
const n = ing.ngrok || {}, c = cfg.ngrok || {};
return card('ngrok · fixed public URL', H`<p>Use an ngrok account hostname without buying a domain. The official agent and a v3 credentials file must already exist.</p>
${kv([['Exposure', n.enabled ? badge('public', 'bad') : badge('off', 'off')], ['Status', n.status || 'disabled'], ['Agent installed', ob(n.installed)], ['Running', ob(n.running)], ['MCP URL', n.enabled && n.hostname ? H`<code>https://${n.hostname}/mcp</code>` : null], ['Last error', n.last_error || null]])}
<form data-form="ngrok">${errBox}<label class="check"><input type="checkbox" name="enabled"${chk(c.enabled)}> <span>Enable ngrok public ingress</span></label>
${fld('Fixed ngrok hostname', 'ng_hostname', inp('hostname', c.hostname, {id:'ng_hostname', ph:'your-name.ngrok-free.app'}), 'Use the hostname assigned or reserved in your ngrok account. Random URLs cannot preserve OAuth connections.')}
${fld('ngrok v3 config file', 'ng_config_file', inp('config_file', c.config_file, {id:'ng_config_file', ph:'~/.config/ngrok/ngrok.yml'}), 'Path only. Credentials remain in this file. Agent traffic inspection and its local web UI are disabled.')}
<label class="check"><input type="checkbox" name="confirm_public"> <span>I understand this exposes Loopback to the public internet.</span></label>
<div class="row end"><button type="submit" class="primary">Save &amp; apply ngrok</button></div></form>
<p class="small muted">Loopback OAuth protects MCP access. Other configured ingress paths remain enabled. A running agent does not verify an authenticated MCP connection.</p>`, 'c12');
};
F.ngrok = async (f, o) => {
if (o.enabled && !o.confirm_public) throw new ApiError('Confirm public exposure before enabling ngrok.', 400);
await put('/api/admin/ingress/ngrok', {enabled: !!o.enabled, hostname: o.hostname || null, config_file: o.config_file || null, confirm_public: !!o.confirm_public});
ingressDone('ngrok applied');
};
views.cloudflare = async v => {
const { ing, cfg } = await ingressData(), cf = ing.cloudflare || {}, c = cfg.cloudflare || {};
const prot = c.access_policy === 'cloudflare-access' || c.access_policy === 'both';
v.render(H`${head('Public tunnels', 'Publish this machine through a named Cloudflare tunnel or a fixed ngrok URL.', H`<button data-act="ing-restart" data-name="cloudflare">Restart</button>`)}${bothNote(ing)}
<div class="grid">${card('Status', H`<div class="chips">${cf.enabled ? badge('public', 'bad') : badge('off', 'off')}${cf.enabled && prot ? badge('access-protected', 'ok') : ''}</div><hr class="sep">
${kv([['Enabled', yes(cf.enabled)], ['Hostname', cf.hostname ? H`<code>${cf.hostname}</code>` : null], ['Tunnel', cf.tunnel_id_prefix ? H`<code>${cf.tunnel_id_prefix}…</code>` : null], ['cloudflared installed', ob(cf.installed)], ['Running', ob(cf.running, 'running', 'stopped')], ['Supervisor', cf.supervisor], ['Status', cf.status], ['DNS', ob(cf.dns_ok, 'ok', 'not resolving')], ['Public health', cf.public_health == null ? null : typeof cf.public_health === 'object' ? safeKv(cf.public_health) : cf.public_health], ['Last error', cf.last_error || null]])}`)}
${card('Configuration', H`<form data-form="cloudflare">${errBox}
<label class="check"><input type="checkbox" name="enabled"${chk(c.enabled)}> <span><b>Enable Cloudflare Tunnel</b><small>Publishes the MCP endpoint on the internet.</small></span></label>
${fld('Public hostname', 'f_hostname', inp('hostname', c.hostname, { ph: 'loopback.example.com' }))}
${fld('Tunnel ID', 'f_tunnel_id', inp('tunnel_id', '', { ph: cf.tunnel_id_prefix ? cf.tunnel_id_prefix + '… (unchanged)' : 'named tunnel UUID' }), 'Empty keeps the current tunnel. Credentials are never shown.')}
${fld('Tunnel token file', 'f_token_file', inp('token_file', c.token_file, { ph: '~/.cloudflared/token' }), 'Path only, for token-based tunnels.')}
${fld('Access policy', 'f_access_policy', H`<select id="f_access_policy" name="access_policy">${opt('oauth', c.access_policy || 'oauth', 'Loopback OAuth only')}${opt('cloudflare-access', c.access_policy, 'Cloudflare Access only')}${opt('both', c.access_policy, 'Cloudflare Access + Loopback OAuth')}</select>`)}
<div class="row end"><button type="submit" class="primary">Save &amp; apply</button></div></form>`)}
${card('Diagnostics', raw('<div id="diag"><span class="spin"></span></div>'), { cls: 'c12', actions: H`<button class="sm" data-act="ing-diag" data-name="cloudflare">Re-run</button>` })}
${ngrokCard(ing, cfg)}
${card('Other tunnel providers', H`<p>Cloudflare Quick Tunnels do not support SSE. Loopback does not offer them for MCP. Localtunnel cannot guarantee the requested subdomain. Tunnelto needs a reserved origin and streaming verification before managed support.</p><p class="muted">Use the named Cloudflare tunnel above for a persistent Cloudflare URL, or configure ngrok with a fixed account hostname.</p>`, 'c12')}</div>`);
diagInto('cloudflare');
};
F.cloudflare = async (f, o) => {
const body = { enabled: o.enabled, hostname: o.hostname || null, access_policy: o.access_policy, token_file: o.token_file || null };
if (o.tunnel_id) body.tunnel_id = o.tunnel_id;
if (o.enabled && !await confirmDo('Expose publicly?', H`<p>Loopback becomes reachable from the internet at <b>${o.hostname}</b>. OAuth${o.access_policy !== 'oauth' ? ' and Cloudflare Access' : ''} still protect it.</p>`, 'Apply', false)) return;
await put('/api/admin/ingress/cloudflare', body); ingressDone('Cloudflare applied');
};
views.tailscale = async v => {
const { ing, cfg } = await ingressData(), ts = ing.tailscale || {}, c = cfg.tailscale || {};
const mode = c.mode || ts.mode || 'serve';
v.render(H`${head('Tailscale', 'Reach this machine privately over your tailnet, or publicly through Funnel.', H`<button data-act="ing-restart" data-name="tailscale">Restart</button>`)}${bothNote(ing)}
<div class="grid">${card('Status', H`<div class="chips">${ts.enabled ? (ts.mode === 'funnel' ? badge('public', 'bad') : badge('tailnet', 'info')) : badge('off', 'off')}</div><hr class="sep">
${kv([['Enabled', yes(ts.enabled)], ['Mode', ts.mode], ['Installed', ob(ts.installed)], ['Backend state', ts.backend_state], ['DNS name', ts.dns_name ? H`<code>${ts.dns_name}</code>` : null], ['Serve active', ob(ts.serve_active, 'active', 'off')], ['Funnel active', ts.funnel_active === undefined ? undefined : (ts.funnel_active ? badge('active · public', 'bad') : badge('off', 'off'))], ['Peers', ts.peers_count], ['Public health', ts.public_health == null ? null : typeof ts.public_health === 'object' ? safeKv(ts.public_health) : ts.public_health]])}`, 'c5')}
${card('Configuration', H`<form data-form="tailscale">${errBox}
<label class="check"><input type="checkbox" name="enabled"${chk(c.enabled)}> <span><b>Enable Tailscale ingress</b></span></label>
<label class="choice"><input type="radio" name="mode" value="serve"${chk(mode === 'serve')}> <b>Serve — tailnet only (private)</b><span class="muted">Only devices signed in to your tailnet can connect. Recommended.</span></label>
<label class="choice public"><input type="radio" name="mode" value="funnel"${chk(mode === 'funnel')}> <b>Funnel — public internet</b><span class="muted">Anyone on the internet can reach it; only OAuth/API tokens protect it.</span></label>
<label class="check"><input type="checkbox" name="confirm_public"> <span>I understand Funnel exposes Loopback to the public internet<small>Required when choosing Funnel.</small></span></label>
${fld('HTTPS port', 'f_https_port', H`<select id="f_https_port" name="https_port">${[443, 8443, 10000].map(p => opt(p, c.https_port || 443))}</select>`)}
<div class="row end"><button type="submit" class="primary">Save &amp; apply</button></div></form>`, 'c7')}
${card('Diagnostics', raw('<div id="diag"><span class="spin"></span></div>'), { cls: 'c12', actions: H`<button class="sm" data-act="ing-diag" data-name="tailscale">Re-run</button>` })}</div>`);
diagInto('tailscale');
};
F.tailscale = async (f, o) => {
if (o.enabled && o.mode === 'funnel' && !o.confirm_public) throw new ApiError('Tick the confirmation to enable public Funnel.', 400);
const body = { enabled: o.enabled, mode: o.mode || 'serve', https_port: Number(o.https_port) || 443 };
if (o.mode === 'funnel') body.confirm_public = !!o.confirm_public;
await put('/api/admin/ingress/tailscale', body); ingressDone('Tailscale applied');
};


views.ssh = async v => {
const S = arr(await get('/api/admin/ssh'), 'targets', 'ssh'), edit = v.params.get('edit'), e = S.find(s => s.name === edit) || {};
v.render(H`${head('SSH config', 'Managed SSH targets, probed with BatchMode. Key material never leaves this machine.')}
<div class="grid">${card('Targets', table(['', 'Name', 'Address', 'Identity file', 'Kind', 'Group', 'Via', 'Last probe', ['', 'act']], S.map(s => {
const p = s.last_probe || {};
return H`<tr><td>${dot(p.status || 'untested')}</td><td><b>${s.name}</b>${s.display_name ? H`<div class="small muted">${s.display_name}</div>` : ''}</td><td><code>${s.user ? s.user + '@' : ''}${s.host}:${s.port || 22}</code></td><td><code class="small">${s.identity_file || 'default'}</code></td><td>${s.kind || ''}</td><td>${s.group || ''}</td><td>${s.via || ''}</td>
<td>${p.status ? H`${st(p.status)}<div class="small muted">${p.latency_ms != null ? p.latency_ms + ' ms · ' : ''}${rel(p.checked_at)}${(p.remote || {}).os ? ' · ' + p.remote.os : ''}</div>${p.error ? H`<div class="small">${p.error}</div>` : ''}` : st('untested')}</td>
<td class="act"><button class="sm" data-act="probe" data-kind="ssh" data-name="${s.name}">Probe</button> <a class="btn sm" href="#/ssh?edit=${enc(s.name)}">Edit</a> <a class="btn sm" href="#/filesystem?target=${enc(s.name)}">Permissions</a> <button class="sm danger" data-act="remove-machine" data-kind="ssh" data-name="${s.name}">Remove</button></td></tr>`;
}), 'No SSH targets yet.'), 'c12')}
${card(edit ? 'Edit ' + edit : 'Add SSH target', H`<form data-form="ssh">${errBox}<label class="check"><input type="checkbox" name="use_ssh_config"${chk(e.use_ssh_config)}> Use SSH alias settings (host, port and user from this machine’s SSH config)</label><div class="fields">
${fld('Name', 'f_name', inp('name', e.name, { req: true, ph: 'db-1', extra: edit ? 'readonly' : 'pattern="[A-Za-z0-9._-]+"' }))}
${fld('Host', 'f_host', inp('host', e.host, { req: true, ph: 'db-1.tailnet.ts.net' }))}
${fld('Port', 'f_port', inp('port', e.port || 22, { type: 'number', extra: 'min="1" max="65535"' }))}
${fld('User', 'f_user', inp('user', e.user, { ph: 'remote user' }))}
${fld('Identity file', 'f_identity_file', inp('identity_file', e.identity_file, { ph: '~/.ssh/id_ed25519' }), 'Path on this machine; must exist and be readable by the service user.')}
${fld('Display name', 'f_display_name', inp('display_name', e.display_name))}
${fld('Kind', 'f_kind', H`<select id="f_kind" name="kind">${['remote-physical', 'remote-vm', 'container', 'unknown'].map(k => opt(k, e.kind || 'remote-vm'))}</select>`)}
${fld('Group', 'f_group', inp('group', e.group))}
${fld('Via', 'f_via', H`<select id="f_via" name="via">${['auto', 'tailscale', 'lan', 'public'].map(x => opt(x, e.via || 'auto'))}</select>`)}</div>
<div class="row end">${edit ? H`<a class="btn" href="#/ssh">Cancel</a>` : ''}<button type="submit" class="primary">${edit ? 'Save target' : 'Add target'}</button></div></form>`, 'c12')}</div>`);
};
F.ssh = async (f, o) => {
await post('/api/admin/ssh', { name: o.name, host: o.host, port: o.port || 22, user: o.user || null, identity_file: o.identity_file || null, display_name: o.display_name || null, kind: o.kind, group: o.group || null, via: o.via, use_ssh_config: o.use_ssh_config });
toast('SSH target saved', 'ok'); if (parseHash().params.get('edit')) location.hash = '#/ssh'; else refresh();
};


views.jobs = async v => {
const load = async quiet => {
const d = await api('/api/admin/jobs', { quiet });
const jobs = arr(d, 'jobs'), terms = Array.isArray(d) ? [] : arr(d && d.terminals);
if (!v.alive()) return;
v.render(H`${head('Jobs', 'Background jobs and persistent terminals started by MCP clients.', H`<button class="sm" data-act="refresh">Refresh</button>`)}
<div class="grid">${card('Background jobs', table(['ID', 'Target', 'Command', 'Cwd', 'PID', 'Started', 'State', ['', 'act']], jobs.map(j => H`<tr><td><code>${j.id}</code></td><td>${targetBadge(j.target)}</td><td><code>${String(j.command || '').slice(0, 200)}</code></td><td class="small"><code>${j.cwd || ''}</code></td><td>${j.pid ?? ''}</td><td>${time(j.started_at)}</td>
<td>${j.running ? badge('running', 'ok') : badge('exit ' + (j.returncode ?? '?'), j.returncode === 0 ? '' : 'warn')}</td><td class="act">${j.running ? H`<button class="sm danger" data-act="stop-job" data-id="${j.id}">Stop</button>` : ''}</td></tr>`), 'No background jobs.'), 'c12')}
${card('Persistent terminals', table(['ID', 'Target', 'Shell', 'Cwd', 'PID', 'Started', 'Output', 'State', ['', 'act']], terms.map(t => H`<tr><td><code>${t.id}</code></td><td>${targetBadge(t.target)}</td><td><code>${t.shell || ''}</code></td><td class="small"><code>${t.cwd || ''}</code></td><td>${t.pid ?? ''}</td><td>${time(t.started_at)}</td><td>${bytes(t.bytes_seen)}</td>
<td>${t.alive ? badge('alive', 'ok') : badge('closed', 'off')}</td><td class="act">${t.alive ? H`<button class="sm danger" data-act="close-term" data-id="${t.id}">Close</button>` : ''}</td></tr>`), 'No persistent terminals.'), 'c12')}</div>`);
stamp();
};
await load(false); v.poll(5000, load);
};
A['stop-job'] = async t => { if (!await confirmDo('Stop job?', H`<p>Send SIGTERM to job <code>${t.dataset.id}</code>?</p>`, 'Stop')) return; await post(`/api/admin/jobs/${enc(t.dataset.id)}/stop`); done('Stopped'); };
A['close-term'] = async t => { if (!await confirmDo('Close terminal?', H`<p>Close terminal <code>${t.dataset.id}</code>? Its processes are terminated.</p>`, 'Close')) return; await post(`/api/admin/terminals/${enc(t.dataset.id)}/close`); done('Closed'); };



/* -- Execution traces -----------------------------------------------------
 * A trace joins the local client recorder (when one is available) to the
 * gateway's authenticated receipt. Missing gateway evidence stays unknown:
 * the dashboard never turns it into an OpenAI safety classification.
 */
const traceFilters = { status: 'all', search: '', since: '', until: '' };
let traceSearchTimer = null;
const traceUtc = ts => ts == null ? 'unavailable' : new Date(Number(ts) * 1000).toISOString().replace('.000Z', 'Z');
const traceStatusParam = status => status === 'successful' ? 'success' : status;
const traceStateLabel = t => {
const c = String(t.classification || '').toLowerCase();
const s = String(t.state || '').toLowerCase();
if (c.includes('safety') || c.includes('blocked') || c.includes('denied') || c.includes('rejection') || c.includes('approval_required') || s.includes('blocked') || s === 'policy_denied' || s === 'insufficient_scope' || s === 'approval_required') return 'blocked';
if (c.includes('success') || c === 'completed' || s === 'completed' || s === 'handler_completed' || (s === 'complete' && t.returncode === 0)) return 'successful';
if (c.includes('failure') || c.includes('error') || c.includes('transport') || c.includes('remote_command') || c.includes('nonzero') || s.includes('failed') || ['execution_error', 'http_error', 'protocol_error', 'nonzero_exit', 'ssh_exit_255', 'timed_out', 'cancelled'].includes(s)) return 'failed';
return 'unresolved';
};
const traceOutcomeText = t => {
const c = String(t.classification || '');
if (c) return c.replaceAll('_', ' ');
return String(t.state || 'pending').replaceAll('_', ' ');
};
function traceStages(t) {
const ev = arr(t.events).slice().sort((a, b) => Number(a.ts || 0) - Number(b.ts || 0));
return ev.length ? H`<ol class="trace-stages">${ev.map(e => H`<li><span class="trace-stage-name">${String(e.stage || 'event').replaceAll('_', ' ')}</span><time>${traceUtc(e.ts)}</time>${e.detail && Object.keys(e.detail).length ? H`<small>${Object.entries(e.detail).map(([k, v]) => `${k.replaceAll('_', ' ')}: ${typeof v === 'object' ? JSON.stringify(v) : String(v)}`).join(' · ')}</small>` : ''}</li>`)}</ol>` : H`<p class="muted">No gateway stages recorded.</p>`;
}
function traceRows(traces) {
const groups = new Map();
for (const t of traces) {
const key = [traceStateLabel(t), t.classification || t.state || 'unknown result', t.tool || 'unknown tool', t.target || 'unknown target'].join('|');
groups.set(key, (groups.get(key) || 0) + 1);
}
return traces.map(rawTrace => {
const t = rawTrace.trace || rawTrace, state = traceStateLabel(t), id = t.trace_id || 'unknown';
const key = [state, t.classification || t.state || 'unknown result', t.tool || 'unknown tool', t.target || 'unknown target'].join('|');
const grp = groups.get(key) || 1;
const reports = arr(t.client_reports);
const gateway = t.gateway_seen_at ? `Observed at gateway ${traceUtc(t.gateway_seen_at)}` : 'No gateway receipt observed';
const remote = t.remote_execution === 'completed' ? 'Remote execution completed' : t.remote_execution === 'dispatch_attempted' ? 'SSH dispatch attempted; final result unknown' : t.remote_execution === 'not_observed' ? 'Remote execution not observed' : 'Remote execution state unknown';
const reportLinks = H`<span class="row"><a class="btn sm" href="/api/admin/traces/${enc(id)}/export?format=json" download>JSON report</a><a class="btn sm" href="/api/admin/traces/${enc(id)}/export?format=markdown" download>Markdown report</a></span>`;
return H`<tr class="trace-row" data-testid="trace-row"><td><time>${traceUtc(t.created_at)}</time><div class="small muted">${rel(t.created_at)}</div></td>
<td>${badge(state, state === 'successful' ? 'ok' : state === 'blocked' ? 'bad' : state === 'failed' ? 'warn' : 'off')}<div class="small">${traceOutcomeText(t)}</div></td>
<td><b>${t.tool || 'unknown tool'}</b><div class="small muted">Target: ${t.target || 'not specified'}</div><div class="small muted">Client: ${t.client || 'unknown'}</div></td>
<td>${t.receipt_id ? H`<code>${t.receipt_id}</code>` : H`<span class="muted">not recorded</span>`}<div class="small muted">${gateway}</div><div class="small">${remote}${t.returncode != null ? ` (exit ${t.returncode})` : ''}</div></td>
<td>${grp > 1 ? badge(`${grp} similar`, 'info') : badge('single', 'info')}<div class="small muted">same classification, tool and target</div></td></tr>
<tr class="trace-detail-row"><td colspan="5"><details><summary>Trace ${id} · inspect evidence</summary>
<div class="trace-detail"><div><b>Client evidence</b>${reports.length ? H`<ul>${reports.map(r => H`<li>${r.outcome || 'reported'}${r.error_message ? `: ${r.error_message}` : ''}${r.receipt_id ? ` · receipt ${r.receipt_id}` : ''} <span class="muted">(${traceUtc(r.reported_at)})</span></li>`)}</ul>` : H`<p class="muted">No client report attached.</p>`}</div>
<div><b>Gateway timeline</b>${traceStages(t)}</div></div>
${t.last_successful_receipt_id ? H`<p class="small">Last successful receipt: <code>${t.last_successful_receipt_id}</code></p>` : ''}
<p class="small muted">${remote}. A successful exit does not establish whether the requested state change occurred. Missing gateway evidence alone cannot identify why a request did not arrive.</p>${reportLinks}</details></td></tr>`;
});
}
views.traces = async v => {
const params = new URLSearchParams({ limit: '200', status: traceStatusParam(traceFilters.status) });
if (traceFilters.search.trim()) params.set('search', traceFilters.search.trim());
if (traceFilters.since) params.set('since', String(Date.parse(traceFilters.since + 'Z') / 1000));
if (traceFilters.until) params.set('until', String(Date.parse(traceFilters.until + 'Z') / 1000));
const data = await soft(`/api/admin/traces?${params}`), traces = arr(data, 'traces');
if (!v.alive()) return;
const coverage = data && data.coverage || {};
v.render(H`${head('Execution traces', 'Persistent request evidence from client intent through gateway dispatch and result.', H`<button class="sm" data-act="traces-refresh">Refresh</button>`)}
<div class="alert info trace-coverage"><span><b>Coverage:</b> Gateway evidence is automatic. Client preflight and explicit error reports appear only for instrumented clients. ${coverage.chatgpt_web === 'unavailable' || !coverage.chatgpt_web ? 'ChatGPT Web does not expose pre-dispatch events to this gateway; an upstream rejection may leave no client record here.' : ''} An absent receipt is unresolved until the client reports its own outcome.</span></div>
<section class="card c12 trace-filters"><div class="row">
<label class="field inline"><span>Status</span><select data-change="trace-status" aria-label="Filter trace status">${[['all','All'],['successful','Successful'],['failed','Failed'],['blocked','Blocked'],['unresolved','Unresolved']].map(([x,l]) => opt(x, traceFilters.status, l))}</select></label>
<label class="field inline grow"><span>Target, tool, receipt or client</span><input type="search" value="${traceFilters.search}" placeholder="Search traces" data-input="trace-search" aria-label="Search traces"></label>
<label class="field inline"><span>From (UTC)</span><input type="datetime-local" value="${traceFilters.since}" data-change="trace-since" aria-label="From time in UTC"></label>
<label class="field inline"><span>To (UTC)</span><input type="datetime-local" value="${traceFilters.until}" data-change="trace-until" aria-label="To time in UTC"></label>
</div><div class="small muted">${traces.length} trace${traces.length === 1 ? '' : 's'} shown · filters use UTC · newest first</div></section>
${table(['Time', 'Outcome', 'Operation', 'Gateway / remote', 'Related group'], traceRows(traces), data ? 'No traces match these filters.' : 'Trace endpoint unavailable.')} `);
v.poll(30000, async () => {
if (!v.alive()) return;
const detailOpen = $('#main .trace-detail-row details[open]');
const filterFocused = doc.activeElement?.closest?.('.trace-filters');
if (detailOpen || filterFocused) return;
await views.traces(v);
});
};
async function reloadTraces() { await route(); }
C['trace-status'] = t => { traceFilters.status = t.value; return reloadTraces(); };
C['trace-since'] = t => { traceFilters.since = t.value; return reloadTraces(); };
C['trace-until'] = t => { traceFilters.until = t.value; return reloadTraces(); };
I['trace-search'] = t => {
traceFilters.search = t.value;
clearTimeout(traceSearchTimer);
traceSearchTimer = setTimeout(() => { if (parseHash().name === 'traces') reloadTraces(); }, 300);
};
A['traces-refresh'] = () => reloadTraces();

const lg = { file: 'server', lines: 200, auto: false };
views.logs = async v => {
const [doctor, metrics, audit] = await Promise.all([soft('/api/admin/doctor'), soft('/api/admin/metrics'), soft('/api/admin/audit?limit=100')]);
const checks = arr(doctor, 'checks'), m = metrics || {};
v.render(H`${head('Logs & diagnostics', 'Health checks, redacted logs and a support bundle.', H`<a class="btn sm" href="#/traces">Execution traces</a><button class="primary" data-act="bundle">Create diagnostic bundle</button>`)}
<div id="bundleOut"></div><div class="grid">
${card('Doctor', table(['', 'Check', 'Detail', 'Fix'], checks.map(c => H`<tr><td>${dot(c.ok ? 'healthy' : c.level === 'warning' || c.level === 'warn' ? 'degraded' : 'unreachable')}</td><td>${c.name}</td><td class="small">${c.detail || ''}</td><td class="small">${c.fix ? H`<code>${c.fix}</code>` : ''}</td></tr>`), doctor ? 'No checks.' : 'Doctor endpoint unavailable.'), { cls: 'c8', actions: H`<button class="sm" data-act="refresh">Re-run</button>` })}
${card('Resource usage', kv([['Gateway RSS', bytes(m.rss_bytes)], ['CPU', m.cpu_percent != null ? Number(m.cpu_percent).toFixed(1) + '%' : null], ['Audit DB', bytes(m.db_bytes)], ['Auth DB', bytes(m.auth_db_bytes)], ['Job logs', bytes(m.job_logs_bytes)], ['Probe cost', m.probe_cost_ms != null ? m.probe_cost_ms + ' ms' : null]]), 'c4')}
<section class="card c12"><div class="card-head"><h2>Log tail</h2><div class="actions row">
<select data-change="log-file" aria-label="Log file">${['server', 'cloudflared', 'tailscale'].map(x => opt(x, lg.file, x + '.log'))}</select>
<select data-change="log-lines" aria-label="Lines">${[100, 200, 500, 1000].map(x => opt(x, lg.lines, x + ' lines'))}</select>
<label class="check"><input type="checkbox" data-change="log-auto"${chk(lg.auto)}> auto-refresh</label><button class="sm" data-act="log-load">Reload</button></div></div>
<pre class="log" id="logOut" tabindex="0" aria-label="Log output">Loading…</pre></section>
${card('Recent MCP activity', auditTable(arr(audit, 'rows', 'events')), 'c12')}</div>`);
await loadLog();
if (lg.auto) v.poll(5000, () => loadLog(true));
};
async function loadLog(quiet) {
const out = $('#logOut'); if (!out) return;
try {
const r = await api(`/api/admin/logs?lines=${lg.lines}&file=${enc(lg.file)}`, { quiet });
const text = typeof r === 'string' ? r : Array.isArray(r) ? r.join('\n') : Array.isArray(r && r.lines) ? r.lines.join('\n') : (r && (r.text || r.content)) || '';
const atEnd = out.scrollTop + out.clientHeight >= out.scrollHeight - 20;
out.textContent = text.slice(-400000) || '(empty)';
if (atEnd) out.scrollTop = out.scrollHeight;
} catch (e) { out.textContent = 'Could not load log: ' + e.message; }
}
C['log-file'] = t => { lg.file = t.value; return loadLog(); };
C['log-lines'] = t => { lg.lines = Number(t.value); return loadLog(); };
C['log-auto'] = t => { lg.auto = t.checked; if (lg.auto) cur.poll(5000, () => loadLog(true)); else { pollFn = null; clearTimeout(pollT); } };
A['log-load'] = () => loadLog();
A.bundle = async t => {
const old = t.textContent; t.innerHTML = '<span class="spin"></span> Collecting…';
try {
const r = await post('/api/admin/diagnostics/bundle');
$('#bundleOut').innerHTML = String(al('ok', 'Diagnostic bundle created', H`<code>${r.path}</code> · ${bytes(r.size)} · ${r.redactions ?? 0} values redacted. Copy it from this machine.`));
} finally { t.textContent = old; }
};


let secRB=null,secEv=[],secEF={d:'all',q:''};
const sN=v=>typeof v==='number'&&isFinite(v)?v:null;
const sG=p=>api(p,{quiet:true}).then(data=>({ok:1,s:200,data}),e=>({ok:0,s:e.status||0,e:e.message||'unavailable'}));
const sOn=c=>c&&(c.active===true||/^(active|paused)$/i.test(c.state||c.status||''));
const sId=c=>c.control_id||c.id||'';
const sRef=c=>c.ref??c.target??c.grant_ref??(c.scope==='gateway'?'all':'');
const sOwn=(s,r)=>!(r?.s===403)&&!(r?.ok&&r.data?.can_manage===false)&&!(s&&(s.is_owner===false||s.owner===false||(s.role!=null&&s.role!=='owner')));
const sCur=(v,c)=>{const n=sN(v);return n===null?'—':c?`${c} ${n.toFixed(2)}`:`${n.toFixed(2)} (cur?)`;};
const sMiss=(l,r)=>H`<p class="muted" role="status">${l}: ${r.s===403?'owner session required (403)':r.s===404?'unavailable (404)':'unavailable ('+(r.e||'no response')+')'}. No data inferred.</p>`;
const sTm=e=>e.time_utc||(e.ts!=null?abs(e.ts):e.created_at!=null?abs(e.created_at):'—');
const sDec=e=>String(e.decision||e.action||e.severity||e.kind||'unknown');
const sTon=d=>/deny|block|pause|crit|err|bad/i.test(d)?'bad':/warn|throttl|stale|part/i.test(d)?'warn':/allow|resum|ok/i.test(d)?'ok':'info';
const sSt=(l,n)=>H`<div class="shield-stat"><b>${n}</b><small>${l}</small></div>`;
const sPL=(s,r)=>`#/security?pause_scope=${enc(s)}${r?'&pause_ref='+enc(r):''}`;
const sArr=r=>r.ok?arr(r.data,'controls','active_controls','items'):[];
const sCtrls=(res,own,pre,refs)=>{
const d=res.ok&&res.data&&typeof res.data==='object'?res.data:{},list=sArr(res),dis=own?'':raw(' disabled');
const rb=secRB?al(secRB.ok?'ok':'warn',secRB.ok?'Readback verified':'Readback unconfirmed',secRB.m):'';
const body=!res.ok?sMiss('Security controls',res):H`${rb}<p class="small muted">Owner-only server controls (CSRF). Verified by readback. Rev: ${d.revision??'—'}${d.readback_at?H` · ${time(d.readback_at)}`:''}.</p>
<form data-form="sec-pause">${errBox}<div class="fields">${fld('Scope','sec_scope',H`<select id="sec_scope" name="scope"${dis}>${[['grant','Grant'],['api_token','API token'],['tool','Tool'],['target','Target'],['gateway','Gateway (all)']].map(([x,l])=>opt(x,pre.s||'grant',l))}</select>`)}
${fld('Reference','sec_ref',inp('ref',pre.r||'',{id:'sec_ref',ph:'grant-4 / node-2',extra:own?'list="sec_refs"':'disabled'}),'Required unless gateway.')}<datalist id="sec_refs">${arr(refs?.data,'references').map(r=>H`<option value="${r.ref}">${r.scope} · ${r.name||r.client_id||r.ref}</option>`)}</datalist>
${fld('Reason','sec_reason',inp('reason','',{id:'sec_reason',req:true,ph:'Why pause?',extra:own?'':'disabled'}))}</div><div class="row end"><button type="submit" class="danger"${dis}>Pause…</button></div></form>
<h3>Controls</h3>${table(['Control','Scope & ref','State','Reason','Recorded',['','act']],list.map(c=>{
const id=sId(c),on=sOn(c),sc=c.scope||'unknown',rf=sRef(c)||'all',stt=c.state||c.status||(c.active===true?'active':c.active===false?'resumed':'unknown'),ob=c.observed_state||c.observed_effect||c.effect;
return H`<tr><td><code>${scrub(id||'—')}</code>${c.revision!=null?H`<div class="small muted">rev ${c.revision}</div>`:''}</td><td>${badge(sc,on?'warn':'off')} <code>${scrub(rf)}</code></td><td>${badge(stt,on?'bad':'ok')}${ob?H`<div class="small muted">${scrub(ob)}</div>`:''}</td><td>${scrub(c.reason||'—')}</td><td class="small">${c.created_at||c.started_at?time(c.created_at||c.started_at):'—'}${c.expires_at?H`<div>exp ${time(c.expires_at)}</div>`:''}</td><td class="act">${on&&id?H`<button class="sm" data-act="sec-resume" data-id="${id}" data-scope="${sc}" data-ref="${rf}" data-reason="${scrub(c.reason||'')}"${dis}>Resume…</button>`:'—'}</td></tr>`;
}),'No security controls recorded.')}`;
return card('Admission controls',body,{cls:'c12',actions:badge(own?'owner only':'owner required · read-only',own?'info':'warn')});
};
function secEvTbl(){
const q=secEF.q.toLowerCase(),fd=secEF.d;
const rows=secEv.map((e,i)=>[e,i]).filter(([e])=>{const d=sDec(e).toLowerCase();return(fd==='all'||d.includes(fd))&&(!q||[e.principal_ref,e.grant_ref,e.target_ref,e.operation,e.reason,e.source,e.ingress,e.control_ref,d].join(' ').toLowerCase().includes(q));});
return table(['Time','Decision','Source','Attribution','Operation & reason',['','act']],rows.slice(0,100).map(([e,i])=>{
const d=sDec(e),at=[e.principal_ref,e.grant_ref,e.target_ref].filter(Boolean).map(scrub).join(' · ');
return H`<tr><td class="small">${e.ts!=null?time(e.ts):scrub(sTm(e))}</td><td>${badge(d,sTon(d))}${e.count>1?H` ×${e.count}`:''}</td><td class="small">${scrub(e.source||'—')}${e.ingress?H`<div class="muted">${scrub(e.ingress)}</div>`:''}</td><td class="small">${at||H`<span class="muted">unattributed</span>`}</td><td class="small"><code>${scrub(e.operation||'—')}</code>${e.reason?H`<div>${scrub(e.reason)}</div>`:''}</td><td class="act"><button class="sm ghost" data-act="sec-event" data-idx="${i}" data-key="${i}">Inspect</button></td></tr>`;
}),secEv.length?'No events match filter.':'No security events recorded.');
}
function sEvCard(res){
if(!res.ok){secEv=[];return card('Security events',sMiss('Security events',res),'c12');}
const d=res.data&&typeof res.data==='object'?res.data:{};secEv=arr(res.data,'events','items');
const loss=sN(d.dropped_count)??sN(d.loss_count),gap=d.truncated||(loss!=null&&loss>0)||(Array.isArray(d.gaps)&&d.gaps.length);
return card('Security events',H`${gap?al('warn','Coverage gap',`${loss?loss+' dropped. ':''}${d.truncated?'Truncated. ':''}${Array.isArray(d.gaps)?d.gaps.map(scrub).join('; '):''}`):''}${typeof d.coverage==='string'?H`<p class="small muted">Coverage: ${scrub(d.coverage)}</p>`:''}<div class="row toolbar"><label class="field inline"><span>Decision</span><select id="secEvDec" data-change="sec-ev-dec" aria-label="Filter by decision">${['all','deny','allow','pause','resume','error'].map(x=>opt(x,secEF.d,x))}</select></label><label class="field inline grow"><span>Search</span><input id="secEvQ" type="search" value="${secEF.q}" placeholder="principal, target, reason" data-input="sec-ev-q" aria-label="Search events"></label></div><div id="secEvList">${secEvTbl()}</div>`,{cls:'c12',actions:H`<span class="small muted">${secEv.length} loaded</span>`});
}
function sValCard(res,own){
if(!res.ok)return card('Usage & value',sMiss('Usage & value',res),'c12');
const d=res.data,cur=d.currency||null,arms=d.display_arms||[],gaps=arr(d.gaps).map(scrub);
return card('Usage & value',H`<p class="small muted">Audit records in 24h: ${d.observed_audit_records??'—'}. API equivalents are hypothetical.</p>
${al('info','No savings headline','Independent comparison required.')}${table(['Arm','Accepted','Direct spend','Cost/ok','Active m','Elapsed m','API equiv.','Source'],arms.map(a=>H`<tr><td>${a.arm}</td><td>${a.accepted_jobs??'—'}</td><td>${sCur(a.direct_cost,cur)}</td><td>${sCur(a.cost_per_success,cur)}</td><td>${sN(a.active_minutes)??'—'}</td><td>${sN(a.elapsed_minutes)??'—'}</td><td>${sCur(a.api_equivalent,cur)}</td><td>${a.confidence}</td></tr>`))}
<p class="small muted">${gaps.join(', ')}</p><label>Import verified numeric records <input type="file" accept=".json,application/json" data-change="usage-import"${own?'':raw(' disabled')}></label>`,'c12');
}
C['usage-import']=async t=>{
const f=t.files[0];if(!f)return;
if(f.size>524288){t.value='';throw new ApiError('Import too large',413);}
const data=JSON.parse(await f.text());t.value='';
if(!await confirmDo('Import usage records?',H`<p>Import ${arr(data.records).length} operator-verified records?</p>`,'Import',false))return;
const r=await post('/api/admin/security/value/import',data);done(`Imported ${r.inserted}; skipped ${r.skipped}`);
};
function sResourceCard(r,own){
if(!r.ok)return card('Resource admission',sMiss('Resource admission',r),'c12');
const d=r.data,l=d.limits||{},disk=d.disk||{};
return card('Resource admission',H`${kv([['New jobs / terminals',d.admission_enabled?'Guarded':'Guard disabled'],['Disk state',disk.state||'unknown'],['Aggregate jobs',l.max_running_jobs_total??'—'],['Aggregate terminals',l.max_terminals_total??'—'],['OS resource limits',d.os_enforcement||'unknown']])}<button data-act="resource-toggle" data-enabled="${d.admission_enabled?'0':'1'}"${own?'':raw(' disabled')}>${d.admission_enabled?'Disable':'Enable'} admission guard</button>`,'c12');
}
A['resource-toggle']=async t=>{
await put('/api/admin/config',{maintenance:{resource_admission_enabled:t.dataset.enabled==='1'}});
const r=await sG('/api/admin/security/resources');
if(!r.ok||r.data.admission_enabled!==(t.dataset.enabled==='1'))throw new ApiError('Resource guard readback unconfirmed',409);
done('Resource guard readback verified');
};
const learnCard=(r,own)=>card('Behavior baseline',r.ok?H`${kv([['State',r.data.state],['Samples',r.data.samples??'—'],['15 min audit records',r.data.observed_records??'—'],['Baseline median',r.data.baseline_median??'—']])}<div class="row">${(r.data.enabled?[r.data.frozen?'unfreeze':'freeze','reset','disable']:['enable']).map(a=>H`<button data-act="learn-action" data-key="${a}"${own?'':raw(' disabled')}>${a}</button>`)}</div><p class="small muted">Advisory only. Incident intervals excluded.</p>`:sMiss('Learning',r),'c12');
A['learn-action']=async t=>{
const r=await post('/api/admin/security/learning',{action:t.dataset.key});
if(!r||typeof r.enabled!=='boolean')throw new ApiError('Learning state unavailable',409);
done('Learning state updated');
};
views.security = async v => {
const [policy, auth, sess, shield, cr, er, vr, rr, refs, adv, learn] = await Promise.all([get('/api/admin/policy'), soft('/api/admin/auth'), session().catch(() => null), soft('/api/admin/shield'), sG('/api/admin/security/controls'), sG('/api/admin/security/events'), sG('/api/admin/security/value'), sG('/api/admin/security/resources'), sG('/api/admin/security/references'), sG('/api/admin/security/advisories'), sG('/api/admin/security/learning')]);
const ta = (id, list, label) => H`<textarea id="${id}" name="${id}" aria-label="${label}" spellcheck="false">${arr(list).join('\n')}</textarea>`;
v.render(H`${head('Security', 'Controls, events, usage value, command rules and session protection.')}
<div class="grid">${sCtrls(cr, sOwn(sess, cr), { s: v.params.get('pause_scope') || 'grant', r: v.params.get('pause_ref') || '' },refs)}</div>
<form data-form="security" class="grid"><div class="c12">${errBox}</div>
${card('Hard-deny command patterns', H`<p class="small muted">Python regexes, one per line. Always refused, in every profile.</p>${ta('deny_command_patterns', policy.deny_command_patterns, 'Hard-deny patterns')}<div class="small" data-regex-out="deny_command_patterns"></div>`)}
${card('Approval patterns', H`<p class="small muted">Matching commands wait for a dashboard approval.</p>${ta('require_approval_patterns', policy.require_approval_patterns, 'Approval patterns')}<div class="small" data-regex-out="require_approval_patterns"></div>`)}
${card('Allowed tools', H`<p class="small muted"><code>*</code> or one tool name per line.</p>${ta('allowed_tools', policy.allowed_tools, 'Allowed tools')}`, 'c4')}
${card('Denied tools', H`<p class="small muted">Always wins over allowed.</p>${ta('denied_tools', policy.denied_tools, 'Denied tools')}`, 'c4')}
${card('Approvals & sandbox', H`${fld('Approval lifetime (seconds)', 'f_approval_ttl_seconds', inp('approval_ttl_seconds', policy.approval_ttl_seconds, { type: 'number', extra: 'min="30" max="86400"' }))}
<label class="check"><input type="checkbox" name="sandbox_required"${chk(policy.sandbox_required)}> <span>Require an OS sandbox for restricted shell<small>Custom profile only; built-in profiles set this themselves.</small></span></label>`, 'c4')}
<div class="c12 row end"><button type="button" data-act="refresh">Discard</button><button type="submit" class="primary">Save security policy</button></div></form>
<div class="grid">${sEvCard(er)}${sValCard(vr,sOwn(sess,vr))}${sResourceCard(rr,sOwn(sess,rr))}${learnCard(learn,sOwn(sess,learn))}${card('Security advisories',H`${adv.ok?kv([['Coverage',adv.data.coverage],['Mode',adv.data.mode],['Imported records',adv.data.advisory_count],['Offline data stale',adv.data.staleness?.is_stale?'yes':'no'],['Last OSV check',adv.data.last_osv_check?.issued_at||'none'],['OSV coverage',adv.data.last_osv_check?.coverage||'unknown']]):sMiss('Advisory data',adv)}<form data-form="osv">${fld('PyPI package','osvpkg',inp('package','',{id:'osvpkg',req:true}))}<label><input type="checkbox" name="consent" required> Send this package name to OSV</label><button>Check</button>${errBox}</form><div id="osvResult"></div>`,'c12')}
${card('Session & CSRF', kv([['Session cookie', H`<code>loopback_admin</code> · HttpOnly · SameSite=Strict`], ['CSRF protection', H`${badge('active', 'ok')} header <code>X-Loopback-CSRF</code> on every change`], ['Session expires', sess ? time(sess.expires_at) : null], ['Dashboard password', sess ? okb(sess.password_set, 'set', 'not set') : null], ['Content-Security-Policy', H`<code class="small">default-src 'self'; frame-ancestors 'none'</code>`]]), { cls: 'c6', actions: H`${lnk('#/auth', 'Sessions')}` })}
${card('Configuration rollback', H`<p class="muted">Restore the newest automatic backup of <code>config.json</code> (taken before every change).</p><div class="row end"><button class="danger" data-act="rollback">Roll back configuration</button></div>`)}
${shieldCard(shield)}
${card('Auth events', table(['When', 'Event', 'Principal', 'IP'], arr(auth && auth.events).slice(0, 30).map(e => H`<tr><td>${time(e.ts)}</td><td>${e.event}</td><td>${e.principal || ''}</td><td>${e.ip || ''}</td></tr>`), 'No events.'), 'c12')}</div>`);
['deny_command_patterns', 'require_approval_patterns'].forEach(id => { const t = $('#' + id); t.dataset.input = 'regex'; I.regex(t); });
};
F.osv=async(f,o)=>{
if(!f.elements.consent.checked)throw new ApiError('Consent required',400);
const r=await post('/api/admin/security/advisories/refresh',{consent:true,packages:[{name:o.package,ecosystem:'PyPI'}]});
$('#osvResult').innerHTML=String(H`<p>Coverage: ${r.coverage} · Advisories: ${arr(r.advisories).length} · Errors: ${r.errors}</p>${table(['ID','Package','Severity'],arr(r.advisories).map(a=>H`<tr><td>${a.osv_id}</td><td>${a.package_name}</td><td>${a.severity||'unknown'}</td></tr>`))}`);
};
F['sec-pause']=async(f,o)=>{
const scope=o.scope||'grant',ref=scope==='gateway'?(o.ref||'all'):o.ref,reason=o.reason;
if(scope!=='gateway'&&!ref)throw new ApiError('Reference required.',400);
if(!reason)throw new ApiError('Reason required.',400);
if(!await confirmDo('Pause admission?',H`<p>Pause <b>${scope}</b> <code>${ref}</code>? Reason: ${reason}</p><p class="small muted">Verified via readback after submit.</p>`,'Pause'))return;
const r=await post('/api/admin/security/pause',{scope,ref,reason});
const cid=r&&(r.control_id||r.id||r.control?.control_id||r.control?.id),rb=await sG('/api/admin/security/controls');
const hit=sArr(rb).find(c=>sOn(c)&&((cid&&sId(c)===cid)||(c.scope===scope&&String(sRef(c)||'all')===String(ref))));
secRB=hit?{ok:1,m:`Active ${sId(hit)||cid||''} (${scope}: ${ref}) confirmed.`}:{ok:0,m:`Requested ${scope}: ${ref}; not confirmed in readback.`};
toast(secRB.ok?'Pause verified':'Pause unconfirmed',secRB.ok?'ok':'info');refresh();
};
A['sec-resume']=async t=>{
const {id,scope,ref,reason}=t.dataset;if(!id)return;
if(!await confirmDo('Resume admission?',H`<p>Lift <code>${id}</code> (${scope}: <code>${ref}</code>)?${reason?' '+reason:''}</p>`,'Resume',false))return;
await post('/api/admin/security/resume',{control_id:id});
const rb=await sG('/api/admin/security/controls'),still=sArr(rb).find(c=>sId(c)===id&&sOn(c));
secRB=rb.ok&&!still?{ok:1,m:`Control ${id} lifted in readback.`}:{ok:0,m:`Requested resume of ${id}; not confirmed lifted.`};
toast(secRB.ok?'Resume verified':'Resume unconfirmed',secRB.ok?'ok':'info');refresh();
};
C['sec-ev-dec']=t=>{secEF.d=t.value;const el=$('#secEvList');if(el)el.innerHTML=String(secEvTbl());};
I['sec-ev-q']=t=>{secEF.q=t.value;const el=$('#secEvList');if(el)el.innerHTML=String(secEvTbl());};
A['sec-event']=t=>{
const e=secEv[Number(t.dataset.idx)];if(!e)return;
const sc=e.grant_ref?'grant':e.target_ref?'target':null,rf=e.grant_ref||e.target_ref||e.principal_ref||'';
panel.open(`Event · ${sDec(e)}`,H`<section>${kv([['Time',sTm(e)],['Decision',badge(sDec(e),sTon(sDec(e)))],['Reason',scrub(e.reason||null)],['Source',scrub(e.source||null)],['Ingress',scrub(e.ingress||null)],['Peer',scrub(e.peer_class||null)],['Principal',scrub(e.principal_ref||'unattributed')],['Grant',scrub(e.grant_ref||null)],['Target',scrub(e.target_ref||null)],['Op',scrub(e.operation||null)],['Rev',e.policy_revision??null],['Control',scrub(e.control_ref||null)],['Trace',e.trace_ref?H`<a href="#/traces">${scrub(e.trace_ref)}</a>`:null],['IP conf.',scrub(e.ip_confidence||null)],['IP',e.visitor_ip?scrub(e.visitor_ip):null],['Latency',sN(e.latency_ms)!=null?e.latency_ms+' ms':null],['Count',e.count??null],['Loss',e.loss_count??null]])}</section>${sc?H`<section><div class="row"><a class="btn sm danger" href="${sPL(sc,rf)}">Pause ${sc}…</a><a class="btn sm" href="#/security">Security</a></div></section>`:''}`);
};

function shieldCard(sh) {
if (!sh || !sh.summary) return card('Endpoint protection', H`<p class="muted">Shield is not mounted in this runtime. Floods, brute force and scanner probes are only limited by the OAuth rate limiter.</p>`, 'c12');
const s = sh.summary, kinds = s.events_24h || {}, blocked = arr(s.blocked_now), prefixes = arr(s.rate_limited_prefixes);
const KIND = { flood: 'warn', brute_force: 'bad', scanner: 'warn', exploit: 'bad', rotating_ip: 'warn', blocked: 'bad' };
const stat = (label, n, tone) => H`<div class="shield-stat"><b class="${tone || ''}">${n}</b><small>${label}</small></div>`;
return card('Endpoint protection', H`<p class="section-desc">${s.enabled ? 'Shield is active. It throttles floods, blocks brute force and scanner sources for a while, and records every decision with the visitor country when a trusted proxy supplies it. It mitigates abuse; it does not guarantee protection.' : 'Shield is disabled in the configuration.'}</p>
<div class="shield-stats" data-testid="shield-stats">${stat('throttled · 24h', s.throttled_24h || 0)}${stat('blocked now', blocked.length, blocked.length ? 'bad' : '')}${Object.keys(kinds).sort().map(k => stat(k.replace('_', ' ') + ' · 24h', kinds[k]))}${stat('last event', s.last_event_at ? rel(s.last_event_at) : 'none')}</div>
${blocked.length ? H`<h3>Blocked addresses</h3>${table(['Address', 'Until', 'Reason', ['', 'act']], blocked.map(b => H`<tr><td><code>${b.ip}</code></td><td>${time(b.until)}</td><td>${b.reason || b.kind || ''}</td><td class="act"><button class="sm" data-act="shield-unblock" data-ip="${b.ip}">Unblock</button></td></tr>`))}` : ''}
${prefixes.length ? H`<p class="small muted">Tightened budget for rotating-address prefixes: ${prefixes.map(p => H`<code>${p.prefix || p}</code> `)}</p>` : ''}
<h3>Recent events</h3>${table(['When', 'Kind', 'Action', 'Address', 'Country', 'Path'], arr(sh.events).slice(0, 40).map(e => H`<tr><td>${time(e.ts)}</td><td>${badge(e.kind, KIND[e.kind] || 'info')}</td><td>${e.action}</td><td><code>${e.ip}</code></td><td>${e.country || '—'}</td><td><code class="small">${String(e.method || '')} ${String(e.path || '').slice(0, 60)}</code></td></tr>`), 'No protection events recorded yet.')}`, { cls: 'c12', actions: H`<a class="btn sm ghost" href="#/topology">Topology marker</a>` });
}
A['shield-unblock'] = async t => { await post('/api/admin/shield/unblock', { ip: t.dataset.ip }); done(`Unblocked ${t.dataset.ip}`); };
I.regex = t => {
const out = $(`[data-regex-out="${t.id}"]`); if (!out) return;
const bad = lines(t.value).filter(p => { try { new RegExp(p.replace(/\(\?[aiLmsux]+\)/g, '')); return false; } catch { return true; } });
out.innerHTML = bad.length ? String(H`<span class="badge warn">${bad.length} pattern(s) look invalid</span> <span class="muted">The server validates on save.</span>`) : '';
t.classList.toggle('invalid', bad.length > 0);
};
F.security = async (f, o) => {
await put('/api/admin/policy', { deny_command_patterns: lines(o.deny_command_patterns), require_approval_patterns: lines(o.require_approval_patterns), allowed_tools: lines(o.allowed_tools), denied_tools: lines(o.denied_tools), approval_ttl_seconds: o.approval_ttl_seconds, sandbox_required: o.sandbox_required });
done('Security policy saved');
};
A.rollback = async () => {
if (!await confirmDo('Roll back configuration?', H`<p>The current <code>config.json</code> is replaced by the newest backup. Services may restart.</p>`, 'Roll back')) return;
await post('/api/admin/config/rollback'); done('Configuration rolled back');
};


views.backup = async v => {
const B = arr(await get('/api/admin/backups'), 'backups');
v.render(H`${head('Backup & recovery', 'Snapshots of configuration and policy.', H`<button class="primary" data-act="backup-create">Create backup</button>`)}
<div class="grid">${card('Backups', table(['Name', 'Created', ['Size', 'num'], ['', 'act']], B.map(b => H`<tr><td><code>${b.name}</code></td><td>${time(b.created_at)}</td><td class="num">${bytes(b.size)}</td><td class="act"><button class="sm danger" data-act="backup-restore" data-name="${b.name}">Restore</button></td></tr>`), 'No backups yet.'), 'c8')}
${card('Config rollback', H`<p class="muted">Every configuration change keeps the previous <code>config.json</code> under <code>config.backups/</code>. Roll back to undo the latest change.</p><div class="row end"><button class="danger" data-act="rollback">Roll back configuration</button></div>
<hr class="sep"><p class="small muted">If the dashboard is unreachable, use <code>loopback doctor</code> and <code>loopback backup restore</code> on the machine.</p>`, 'c4')}</div>`);
};
A['backup-create'] = async () => { const r = await post('/api/admin/backups'); done('Backup created' + (r && r.name ? ': ' + r.name : '')); };
A['backup-restore'] = async t => {
const n = t.dataset.name;
if (!await modal({ title: 'Restore backup?', body: H`<p>Restore <code>${n}</code>? Restore settings and policy only. For credentials, database, tunnel or sandbox changes, use loopback restore offline.</p>`, ok: 'Restore', danger: true, typed: n })) return;
await post(`/api/admin/backups/${enc(n)}/restore`, { confirm: true }); done('Backup restored');
};


views.updates = async v => {
const [u, cfg] = await Promise.all([get('/api/admin/updates'), get('/api/admin/config')]);
const mt = cfg.maintenance || {};
const notes = u.notes_url && /^https:\/\//.test(u.notes_url) ? u.notes_url : null;
v.render(H`${head('Updates', 'The dashboard checks for releases; it never applies them.', H`<button class="primary" data-act="update-check">Check now</button>`)}
${u.available ? H`<div class="alert info"><span><b>Loopback ${u.latest} is available</b>Apply it on the machine with <code>loopback upgrade</code>.</span>${notes ? H`<a class="btn sm" href="${notes}" target="_blank" rel="noopener noreferrer">Release notes</a>` : ''}</div>` : ''}
<div class="grid">${card('Version', kv([['Current', H`<b>${u.current}</b>`], ['Latest', u.latest || 'unknown'], ['Channel', u.channel], ['Last checked', time(u.checked_at)], ['Status', u.available ? badge('update available', 'info') : badge('up to date', 'ok')], ['Release notes', notes ? H`<a href="${notes}" target="_blank" rel="noopener noreferrer">${notes}</a>` : null]]))}
${card('Update settings', H`<form data-form="updates">${errBox}
${fld('Channel', 'f_update_channel', H`<select id="f_update_channel" name="update_channel">${opt('stable', mt.update_channel, 'stable')}${opt('prerelease', mt.update_channel, 'prerelease')}${opt('off', mt.update_channel, 'off (no checks)')}</select>`)}
${fld('Check interval (hours)', 'f_update_check_interval_hours', inp('update_check_interval_hours', mt.update_check_interval_hours, { type: 'number', extra: 'min="0" max="720"' }))}
<p class="small muted">Updates are applied with <code>loopback upgrade</code> on the machine.</p>
<div class="row end"><button type="submit" class="primary">Save</button></div></form>`)}</div>`);
};
A['update-check'] = async t => { t.innerHTML = '<span class="spin"></span> Checking'; await post('/api/admin/updates/check'); done('Update check complete'); };
F.updates = async (f, o) => { await put('/api/admin/config', { maintenance: { update_channel: o.update_channel, update_check_interval_hours: o.update_check_interval_hours } }); done(); };


const MAINT = [['backup_retention', 'Backups kept', ''], ['log_max_bytes', 'Log size before rotation (bytes)', ''], ['log_backups', 'Rotated logs kept', ''], ['probe_interval_seconds', 'Probe interval (s)', '0 disables background probes; minimum 10.'], ['history_retention_days', 'Probe history (days)', ''], ['audit_retention_days', 'Audit retention (days)', ''], ['disk_warn_percent', 'Disk warning threshold (%)', ''], ['job_log_max_bytes', 'Job log cap (bytes)', ''], ['max_completed_jobs', 'Completed jobs kept', '']];
views.settings = async v => {
const cfg = await get('/api/admin/config'), mt = cfg.maintenance || {}, th = localStorage.getItem('lb-theme') || 'auto';
v.render(H`${head('Settings', 'Validated server-side and backed up before saving.')}
<form data-form="settings">${errBox}<div class="grid">
${card('Machine', H`<div class="fields">${fld('Display name', 'f_display_name', inp('display_name', cfg.display_name, { ph: cfg.public_host || 'this machine' }))}
${fld('Node kind', 'f_node_kind', kindSel('node_kind', cfg.node_kind))}
${fld('Port', 'f_port', inp('port', cfg.port, { type: 'number', extra: 'min="1" max="65535"' }), 'Changing the port restarts the service.')}</div>`)}
${card('Execution limits', H`<div class="fields">${fld('Command timeout (s)', 'f_command_timeout', inp('command_timeout', cfg.command_timeout, { type: 'number', extra: 'min="1" max="86400"' }))}
${fld('Max output (bytes)', 'f_max_output_bytes', inp('max_output_bytes', cfg.max_output_bytes, { type: 'number', extra: 'min="1"' }))}</div>`)}
${card('Maintenance', H`<div class="fields">${MAINT.map(([k, l, h]) => fld(l, 'f_' + k, inp('m_' + k, mt[k], { id: 'f_' + k, type: 'number', extra: 'min="0"' }), h))}</div>`, 'c12')}
<div class="c12 row end"><button type="button" data-act="refresh">Discard</button><button type="submit" class="primary">Save settings</button></div></div></form>
<div class="grid">${card('Appearance', fld('Theme', 'f_theme', H`<select id="f_theme" data-change="theme">${opt('auto', th, 'Follow system')}${opt('dark', th, 'Dark')}${opt('light', th, 'Light')}</select>`))}</div>`);
};
F.settings = async (f, o) => {
const m = {}; MAINT.forEach(([k]) => { if (o['m_' + k] != null) m[k] = o['m_' + k]; });
await put('/api/admin/config', { display_name: o.display_name || null, node_kind: o.node_kind, port: o.port, command_timeout: o.command_timeout, max_output_bytes: o.max_output_bytes, maintenance: m });
done('Settings saved');
};
C.theme = t => { if (t.value === 'auto') localStorage.removeItem('lb-theme'); else localStorage.setItem('lb-theme', t.value); applyTheme(); };


const wz = { step: 0 };
const WSTEPS = ['Name this machine', 'Choose ingress', 'Review filesystem', 'Connect a client', 'Done'];
views.welcome = async v => {
const step = Math.max(0, Math.min(4, Number(v.params.get('step') || wz.step) || 0)); wz.step = step;
const nav = H`<ol class="steps">${WSTEPS.map((s, i) => H`<li class="${i === step ? 'cur' : i < step ? 'done' : ''}"${i === step ? raw(' aria-current="step"') : ''}>${i + 1}. ${s}</li>`)}</ol>`;
const back = step ? H`<a class="btn" href="#/welcome?step=${step - 1}">Back</a>` : '';
let body;
if (step === 0) {
const cfg = await get('/api/admin/config');
body = H`<form data-form="wiz-identity">${errBox}<p class="muted">Shown in the dashboard, topology and to other nodes.</p><div class="fields">
${fld('Display name', 'f_display_name', inp('display_name', cfg.display_name, { ph: cfg.public_host || 'My workstation' }))}${fld('Node kind', 'f_node_kind', kindSel('node_kind', cfg.node_kind))}</div>
<div class="row end">${back}<button type="submit" class="primary">Save &amp; continue</button></div></form>`;
} else if (step === 1) {
body = H`<form data-form="wiz-ingress">${errBox}<p class="muted">How should MCP clients reach this machine?</p>
<label class="choice"><input type="radio" name="ingress" value="local" checked> <b>Local only</b><span class="muted">Clients on this machine via 127.0.0.1. Nothing is exposed.</span></label>
<label class="choice"><input type="radio" name="ingress" value="serve"> <b>Tailscale Serve — tailnet only</b><span class="muted">Private HTTPS for devices in your tailnet.</span></label>
<label class="choice public"><input type="radio" name="ingress" value="funnel"> <b>Tailscale Funnel — public internet</b><span class="muted">Needed for cloud clients. Anyone can reach it; OAuth protects it.</span></label>
<label class="choice public"><input type="radio" name="ingress" value="cloudflare"> <b>Cloudflare Tunnel — public internet</b><span class="muted">Your own hostname, optional Cloudflare Access.</span></label>
<label class="choice public"><input type="radio" name="ingress" value="ngrok"> <b>ngrok — public internet</b><span class="muted">A fixed account hostname and existing v3 agent configuration.</span></label>
<label class="check"><input type="checkbox" name="confirm_public"> <span>I understand public options expose Loopback to the internet</span></label>
<div class="row end">${back}<button type="submit" class="primary">Continue</button></div></form>`;
} else if (step === 2) {
const perm = await get('/api/admin/permissions?target=local');
body = H`<p class="muted">MCP clients can only reach these locations. Everything else is denied.</p>${permsHtml(perm, perm.sandbox)}
<div class="row end">${back}<a class="btn" href="#/filesystem">Edit filesystem roots</a><a class="btn primary" href="#/welcome?step=3">Looks good</a></div>`;
} else if (step === 3) {
const a = await soft('/api/admin/auth') || {};
body = H`<div class="grid"><div class="card flat c6"><h2>OAuth client (recommended)</h2><p class="muted">Add this MCP URL in an OAuth-capable client; it opens a consent page here.</p>
${arr(a.resource_uris).length ? H`${a.resource_uris.map(u => H`<div class="secret-once">${u}</div>`)}` : H`<p class="small muted">Enable an ingress path to get a reachable URL.</p>`}<p class="small">Approve the client here with your reusable connector setup key. <a href="#/auth">Create or rotate the setup key and manage OAuth clients</a>.</p></div>
<div class="card flat c6"><h2>API token</h2><p class="muted">For bearer-only clients and scripts. Scoped and revocable; shown once.</p><button class="primary" data-act="create-token">Create API token</button></div></div>
<div class="row end">${back}<a class="btn primary" href="#/welcome?step=4">Continue</a></div>`;
} else {
body = H`${al('ok', 'Setup complete', 'Your machine is ready. Everything here can be changed later.')}
<div class="row"><a class="btn primary" href="#/">Overview</a><a class="btn" href="#/topology">Topology</a><a class="btn" href="#/fleet">Add machines</a><a class="btn" href="#/security">Security</a></div>`;
}
v.render(H`${head('Welcome to Loopback', 'A few steps to make this machine useful and safe.')}${nav}<div class="card">${body}</div>`);
};
const wizGo = n => { wz.step = n; location.hash = '#/welcome?step=' + n; };
F['wiz-identity'] = async (f, o) => { await put('/api/admin/config', { display_name: o.display_name || null, node_kind: o.node_kind }); wizGo(1); };
F['wiz-ingress'] = async (f, o) => {
if (['funnel', 'cloudflare', 'ngrok'].includes(o.ingress) && !o.confirm_public) throw new ApiError('Tick the confirmation to choose a public option.', 400);
if (o.ingress === 'serve' || o.ingress === 'funnel') {
await put('/api/admin/ingress/tailscale', { enabled: true, mode: o.ingress, https_port: 443, ...(o.ingress === 'funnel' ? { confirm_public: true } : {}) });
toast('Tailscale ' + o.ingress + ' enabled', 'ok');
} else if (o.ingress === 'cloudflare' || o.ingress === 'ngrok') { toast('Configure the selected tunnel, then return to the wizard'); location.hash = '#/cloudflare'; wz.step = 2; return; }
wizGo(2);
};


const LB = { bytes, kbs, dm, ICON, discoveryHtml, api, get, put, post, del, soft, H, raw, esc, toast, modal, confirmDo, panel, rel, abs, time, badge, dot, st, kv, safeKv, table, card, head, stamp, A, C, F, I, STATUS, STATUS_LABEL, isSecretKey, scrub, arr, enc, probeHtml, state, refresh, ApiError, errorsHtml };
window.LB = LB;
$$('#nav a[data-route]').forEach(a => { a.insertAdjacentHTML('afterbegin', dm(a.dataset.route || 'overview', 'nav-icon')); });
applyTheme();
$('.skip').addEventListener('click', e => { e.preventDefault(); $('#main').focus(); });
$('#themeToggle').addEventListener('click', () => { localStorage.setItem('lb-theme', currentTheme() === 'dark' ? 'light' : 'dark'); applyTheme(); });
$('#navToggle').addEventListener('click', () => setNav(!doc.body.classList.contains('nav-open')));
$('#scrim').addEventListener('click', () => setNav(false));
window.addEventListener('hashchange', () => { window.scrollTo(0, 0); route(); });
session().catch(() => {});
route();
})();

