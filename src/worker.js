import {daily, easternKey} from '../divvy-core.js';

/* Static files are served straight from the repo. This Worker handles:
     /api/divvy/today        today's Divvy puzzle (Eastern time)
     /api/tester-request     Front Office Dynasty tester form (Turnstile-checked)
     /alpha/...              tester area, behind Cloudflare Access (checked again here)
*/
export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const path = url.pathname;

    if (path === '/api/divvy/today') return divvyToday(request);
    if (path === '/api/path') return packetPath(request);
    if (path === '/api/path/ping') return new Response(null, {status: 204, headers: {'cache-control': 'no-store'}});
    if (path === '/api/tester-request') return testerRequest(request, env);
    if (path === '/alpha' || path.startsWith('/alpha/')) return alpha(request, env, url, ctx);

    return withNotFound(request, env, await env.ASSETS.fetch(request));
  }
};

/* ---------- helpers ---------- */
function json(data, status = 200, extra = {}) {
  return new Response(JSON.stringify(data), {
    status, headers: {'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', ...extra}
  });
}
function esc(s) {
  return String(s ?? '').replace(/[&<>"']/g, c => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[c]));
}
function clean(v, max) { return String(v ?? '').replace(/[\r\n\t]+/g, ' ').trim().slice(0, max); }

/* ---------- Divvy ---------- */
function divvyToday(request) {
  if (request.method !== 'GET' && request.method !== 'HEAD') return new Response('Method not allowed', {status: 405});
  const body = daily(easternKey(new Date()));
  body.timeZone = 'America/New_York';
  return new Response(JSON.stringify(body), {
    headers: {'content-type': 'application/json; charset=utf-8', 'cache-control': 'public, max-age=60'}
  });
}

/* ---------- tester request form ---------- */
const EMAIL_RE = /^[^\s@<>"]+@[^\s@<>"]+\.[^\s@<>"]+$/;

async function testerRequest(request, env) {
  if (request.method !== 'POST') return json({ok: false, error: 'Method not allowed'}, 405, {allow: 'POST'});
  let f;
  try { f = await request.json(); } catch { return json({ok: false, error: 'Bad request'}, 400); }

  const name = clean(f.name, 80), email = clean(f.email, 200).toLowerCase(), notes = clean(f.notes, 1000);
  const token = String(f.token || '');
  if (!name) return json({ok: false, error: 'Please enter your name.'}, 400);
  if (!EMAIL_RE.test(email)) return json({ok: false, error: 'Please enter a valid email address.'}, 400);
  if (!token) return json({ok: false, error: 'Please complete the check above the button.'}, 400);

  /* Turnstile: confirm a real person filled this in */
  if (!env.TURNSTILE_SECRET) return json({ok: false, error: 'The form is not set up yet. Email jer@jermorgan.com instead.'}, 503);
  const form = new FormData();
  form.append('secret', env.TURNSTILE_SECRET);
  form.append('response', token);
  const ip = request.headers.get('cf-connecting-ip');
  if (ip) form.append('remoteip', ip);
  let check;
  try {
    const r = await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', {method: 'POST', body: form});
    check = await r.json();
  } catch { check = {success: false}; }
  if (!check.success) return json({ok: false, error: 'The check did not pass. Please try again.'}, 403);

  /* Save the request (source of truth), then try to email a heads-up */
  const at = new Date().toISOString();
  const record = {at, name, email, notes, country: request.cf?.country || null};
  const key = `requests/${at}-${crypto.randomUUID().slice(0, 8)}.json`;
  try {
    await env.BUILDS.put(key, JSON.stringify(record), {httpMetadata: {contentType: 'application/json'}});
  } catch {
    return json({ok: false, error: 'Something went wrong saving your request. Please try again.'}, 500);
  }

  if (env.EMAIL && env.NOTIFY_TO) {
    try {
      await env.EMAIL.send({
        to: env.NOTIFY_TO,
        from: {email: 'jer@jermorgan.com', name: 'Front Office Dynasty'},
        replyTo: {email, name},
        subject: `Tester request: ${name}`,
        text: `New Front Office Dynasty tester request\n\nName: ${name}\nEmail: ${email}\nNotes: ${notes || '(none)'}\nWhen: ${at}\n\n` +
              `To approve: https://jermorgan.com/alpha/requests (click Approve, then send the welcome email).`
      });
      record.emailed = true;
    } catch (e) {
      record.emailError = String((e && (e.code || e.message)) || e).slice(0, 300);
      console.log('tester request email failed (request was saved):', record.emailError);
    }
    /* note on the saved request whether the heads-up email went out */
    try { await env.BUILDS.put(key, JSON.stringify(record), {httpMetadata: {contentType: 'application/json'}}); } catch {}
  }
  return json({ok: true});
}

/* ---------- Cloudflare Access check ----------
   Access already blocks anyone not on the list before the request reaches us.
   We verify its signed token too, so the downloads stay closed even if the
   Access app were ever misconfigured or removed. */
let certCache = {at: 0, keys: null};

function b64urlBytes(s) {
  s = s.replace(/-/g, '+').replace(/_/g, '/');
  while (s.length % 4) s += '=';
  const bin = atob(s), out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
const b64urlJSON = s => JSON.parse(new TextDecoder().decode(b64urlBytes(s)));

async function accessKeys(team, force) {
  if (!force && certCache.keys && Date.now() - certCache.at < 3600_000) return certCache.keys;
  const r = await fetch(`https://${team}/cdn-cgi/access/certs`);
  if (!r.ok) throw new Error('certs ' + r.status);
  certCache = {at: Date.now(), keys: (await r.json()).keys || []};
  return certCache.keys;
}

async function verifyAccess(request, env) {
  const team = env.ACCESS_TEAM_DOMAIN, aud = env.ACCESS_AUD;
  if (!team || !aud || team.includes('FILL') || aud.includes('FILL')) return {error: 'not-configured'};
  const token = request.headers.get('cf-access-jwt-assertion');
  if (!token) return {error: 'no-token'};
  try {
    const [h, p, s] = token.split('.');
    const header = b64urlJSON(h), payload = b64urlJSON(p);
    if (header.alg !== 'RS256') return {error: 'bad-alg'};
    let jwk = (await accessKeys(team)).find(k => k.kid === header.kid);
    if (!jwk) jwk = (await accessKeys(team, true)).find(k => k.kid === header.kid);
    if (!jwk) return {error: 'unknown-key'};
    const key = await crypto.subtle.importKey('jwk', jwk, {name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256'}, false, ['verify']);
    const ok = await crypto.subtle.verify('RSASSA-PKCS1-v1_5', key, b64urlBytes(s), new TextEncoder().encode(h + '.' + p));
    if (!ok) return {error: 'bad-signature'};
    const now = Math.floor(Date.now() / 1000);
    const auds = Array.isArray(payload.aud) ? payload.aud : [payload.aud];
    if (!auds.includes(aud)) return {error: 'bad-aud', detail: 'token for a different Access app'};
    if (payload.iss !== `https://${team}`) return {error: 'bad-iss', detail: String(payload.iss || '').replace('https://', '')};
    if (!payload.exp || payload.exp < now) return {error: 'expired'};
    return {email: String(payload.email || '').toLowerCase()};
  } catch (e) {
    return {error: 'invalid', detail: String((e && e.message) || e).slice(0, 120)};
  }
}

/* ---------- /alpha tester area ---------- */
async function alpha(request, env, url, ctx) {
  const who = await verifyAccess(request, env);
  if (who.error) {
    console.log('alpha denied', who.error, who.detail || '');
    const msg = who.error === 'not-configured'
      ? 'The tester area is not switched on yet.'
      : 'You need to sign in as an approved tester to see this page.';
    return new Response(`<!doctype html><meta name="viewport" content="width=device-width,initial-scale=1"><title>Testers only</title>` +
      `<body style="font:16px/1.5 system-ui,sans-serif;max-width:520px;margin:60px auto;padding:0 20px">` +
      `<h1>Testers only</h1><p>${msg}</p><p><a href="/front-office-dynasty">Request tester access</a></p>` +
      `<p style="color:#888;font-size:13px">Code: ${esc(who.error)}${who.detail ? ' (' + esc(who.detail) + ')' : ''}</p>`,
      {status: 403, headers: {'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store'}});
  }
  const owner = !!env.OWNER_EMAIL && who.email === String(env.OWNER_EMAIL).toLowerCase();
  const path = url.pathname;

  if (path === '/alpha/api/me') return json({email: who.email, owner});

  if (path === '/alpha/api/builds') return json({builds: await listBuilds(env)});

  if (path.startsWith('/alpha/download/')) {
    if (request.method !== 'GET' && request.method !== 'HEAD') return new Response('Method not allowed', {status: 405});
    const name = decodeURIComponent(path.slice('/alpha/download/'.length));
    if (!name || name.includes('/')) return new Response('Not found', {status: 404});
    const obj = await env.BUILDS.get('builds/' + name);
    if (!obj) return new Response('Not found', {status: 404});
    console.log('download', name, 'by', who.email);
    if (request.method === 'GET') {
      const rec = logDownload(env, request, who.email, name, obj.size);
      if (ctx && ctx.waitUntil) ctx.waitUntil(rec); else await rec;
    }
    const safe = name.replace(/["\\]/g, '_');
    return new Response(request.method === 'HEAD' ? null : obj.body, {headers: {
      'content-type': 'application/octet-stream',
      'content-length': String(obj.size),
      'content-disposition': `attachment; filename="${safe}"`,
      'etag': obj.httpEtag,
      'cache-control': 'private, no-store'
    }});
  }

  if (path === '/alpha/requests/approve' || path === '/alpha/requests/remove') {
    if (!owner) return new Response('Not found', {status: 404});
    return changeTester(request, env, url, path.endsWith('approve'));
  }
  if (path === '/alpha/requests') {
    if (!owner) return new Response('Not found', {status: 404});
    return requestsPage(env, url);
  }

  const res = await env.ASSETS.fetch(request);
  const out = new Response(res.body, res);
  out.headers.set('cache-control', 'private, no-store');
  return out;
}

/* ---------- approving testers (owner only) ----------
   The Approve button adds the email to the "Alpha testers" Access policy through
   Cloudflare's API. Needs the CF_API_TOKEN secret (Access: Apps and Policies Write)
   plus CF_ACCOUNT_ID and ACCESS_POLICY_ID in wrangler.jsonc. */
const CF_API = 'https://api.cloudflare.com/client/v4';
/* fields we send back when rewriting the policy (the API replaces the whole thing) */
const POLICY_FIELDS = ['name', 'decision', 'include', 'exclude', 'require', 'session_duration', 'approval_groups',
  'approval_required', 'isolation_required', 'purpose_justification_required', 'purpose_justification_prompt',
  'mfa_config', 'connection_rules'];

function apiReady(env) {
  return !!(env.CF_API_TOKEN && env.CF_ACCOUNT_ID && env.ACCESS_POLICY_ID && !String(env.CF_ACCOUNT_ID).includes('FILL'));
}
async function cfApi(env, method, body) {
  const r = await fetch(`${CF_API}/accounts/${env.CF_ACCOUNT_ID}/access/policies/${env.ACCESS_POLICY_ID}`, {
    method, headers: {'authorization': 'Bearer ' + env.CF_API_TOKEN, 'content-type': 'application/json'},
    body: body ? JSON.stringify(body) : undefined
  });
  let d = null;
  try { d = await r.json(); } catch {}
  if (!r.ok || !d || !d.success) {
    const m = d && d.errors && d.errors[0] ? `${d.errors[0].code}: ${d.errors[0].message}` : 'HTTP ' + r.status;
    throw new Error('Cloudflare API ' + m);
  }
  return d.result;
}
function policyEmails(policy) {
  return (policy.include || []).filter(x => x && x.email && x.email.email).map(x => String(x.email.email).toLowerCase());
}

async function changeTester(request, env, url, add) {
  if (request.method !== 'POST') return json({ok: false, error: 'Method not allowed'}, 405);
  /* only accept clicks from our own page */
  if (request.headers.get('origin') !== url.origin) return json({ok: false, error: 'Bad origin'}, 403);
  if (!apiReady(env)) return json({ok: false, error: 'Approve buttons are not set up yet (API token missing).'}, 503);
  let email;
  try { email = clean((await request.json()).email, 200).toLowerCase(); } catch { return json({ok: false, error: 'Bad request'}, 400); }
  if (!EMAIL_RE.test(email)) return json({ok: false, error: 'Bad email'}, 400);
  if (!add && email === String(env.OWNER_EMAIL).toLowerCase()) return json({ok: false, error: "You can't remove yourself."}, 400);
  try {
    const policy = await cfApi(env, 'GET');
    const has = policyEmails(policy).includes(email);
    if (add === has) return json({ok: true, unchanged: true});
    const body = {};
    POLICY_FIELDS.forEach(k => { if (policy[k] !== undefined && policy[k] !== null) body[k] = policy[k]; });
    body.include = add
      ? [...(policy.include || []), {email: {email}}]
      : (policy.include || []).filter(x => !(x && x.email && String(x.email.email).toLowerCase() === email));
    await cfApi(env, 'PUT', body);
    console.log(add ? 'approved' : 'removed', email);
    return json({ok: true});
  } catch (e) {
    console.log('policy change failed', e.message);
    return json({ok: false, error: e.message}, 502);
  }
}

function welcomeLink(name, email) {
  const first = String(name || '').trim().split(/\s+/)[0] || 'there';
  const body =
`Hi ${first},

You're approved for the Front Office Dynasty closed alpha. Thanks for helping test it!

1. Go to https://jermorgan.com/alpha
2. Enter this email address (${email}). You'll get a sign-in code from noreply@notify.cloudflare.com. Check spam if it doesn't show up.
3. Download the newest build and follow the install steps on that page.

It's an alpha, so expect rough edges. If something is broken, confusing or dull, just reply to this email or write to jer@jermorgan.com.

Thanks,
Jerome`;
  return 'https://mail.google.com/mail/?view=cm&fs=1&to=' + encodeURIComponent(email) +
    '&su=' + encodeURIComponent("You're in: Front Office Dynasty alpha") + '&body=' + encodeURIComponent(body);
}

async function requestsPage(env, url) {
  const list = await env.BUILDS.list({prefix: 'requests/', limit: 1000});
  const keys = list.objects.map(o => o.key).sort().reverse().slice(0, 200);
  const rows = (await Promise.all(keys.map(async k => {
    const o = await env.BUILDS.get(k);
    try { return o ? await o.json() : null; } catch { return null; }
  }))).filter(Boolean);

  let approved = null, apiNote = '';
  if (!apiReady(env)) apiNote = 'Approve buttons are not set up yet: add the CF_API_TOKEN secret and account ID.';
  else {
    try { approved = policyEmails(await cfApi(env, 'GET')); }
    catch (e) { apiNote = 'Could not read the Alpha testers policy: ' + e.message; }
  }
  const owner = String(env.OWNER_EMAIL || '').toLowerCase();
  const names = {};
  rows.forEach(r => { if (!names[r.email]) names[r.email] = r.name; });

  function actions(email, name) {
    if (!approved) return '-';
    const welcome = `<a class="mail" href="${esc(welcomeLink(name, email))}" target="_blank" rel="noopener">Welcome email</a>`;
    if (approved.includes(email)) {
      return `<span class="ok">Approved</span> · ${welcome}` +
        (email === owner ? '' : ` · <button class="act rm" data-email="${esc(email)}">Remove</button>`);
    }
    return `<button class="act ap" data-email="${esc(email)}" data-welcome="${esc(welcomeLink(name, email))}">Approve</button>`;
  }

  const reqRows = rows.map(r =>
    `<tr><td>${esc(r.at.slice(0, 16).replace('T', ' '))}</td><td>${esc(r.name)}</td>` +
    `<td><a href="mailto:${esc(r.email)}">${esc(r.email)}</a></td><td>${esc(r.notes)}</td><td>${esc(r.country)}</td>` +
    `<td>${r.emailed ? 'sent' : r.emailError ? 'failed: ' + esc(r.emailError) : '-'}</td><td>${actions(r.email, r.name)}</td></tr>`).join('');

  const testerRows = (approved || []).map(e =>
    `<tr><td>${esc(e)}${e === owner ? ' (you)' : ''}</td><td>${esc(names[e] || '')}</td><td>${actions(e, names[e])}</td></tr>`).join('');

  const html = `<!doctype html><meta name="viewport" content="width=device-width,initial-scale=1"><title>Tester requests</title>
<style>body{font:15px/1.5 system-ui,sans-serif;max-width:1000px;margin:30px auto;padding:0 16px}table{border-collapse:collapse;width:100%}
td,th{border-top:1px solid #ddd;padding:6px 8px;text-align:left;vertical-align:top}th{font-size:13px;color:#555}
.act{font:inherit;font-size:14px;padding:4px 12px;border-radius:6px;border:1px solid #888;background:#fff;cursor:pointer}
.ap{background:#2f6bff;border-color:#2f6bff;color:#fff;font-weight:600}.rm{color:#b42318;border-color:#e4a5a0}
.ok{color:#127a3e;font-weight:600}.announce{background:#f3f6ff;border:1px solid #c9d6ff;border-radius:8px;padding:12px 16px;margin:16px 0}.announce a.go{display:inline-block;margin-top:6px;background:#2f6bff;color:#fff;font-weight:600;text-decoration:none;padding:6px 14px;border-radius:6px}.note{background:#fff4d6;border:1px solid #f0d58a;padding:8px 12px;border-radius:6px}
#msg{min-height:22px;color:#b42318}h2{margin-top:36px}
@media (max-width:700px){
  body{margin:16px auto;font-size:16px}
  table,tbody,tr,td{display:block;width:100%;box-sizing:border-box}
  tr:has(th){display:none}
  tr{border:1px solid #ddd;border-radius:10px;padding:8px 12px;margin:0 0 12px;background:#fff}
  td{border:0;padding:4px 0;overflow-wrap:anywhere}
  td[data-label]::before{content:attr(data-label);display:block;font-size:12px;color:#666;text-transform:uppercase;letter-spacing:.04em}
  td:empty,td.blank{display:none}
  td[colspan]::before{content:none}
  .act{min-height:44px;padding:8px 18px;font-size:16px;margin:4px 0}
  .mail{display:inline-block;padding:8px 0}
  .announce a.go{display:block;text-align:center;padding:12px;font-size:16px;margin-top:10px}
}</style>
<p><a href="/alpha/">← Tester area</a></p>
${await announceBlock(env, approved, owner)}
<h1>Tester requests (${rows.length})</h1>
${apiNote ? `<p class="note">${esc(apiNote)}</p>` : ''}
<p id="msg" role="status"></p>
<table><tr><th>When (UTC)</th><th>Name</th><th>Email</th><th>Notes</th><th>Country</th><th>Notified</th><th>Access</th></tr>
${reqRows || '<tr><td colspan="7">None yet.</td></tr>'}</table>
${approved ? `<h2>Approved testers (${approved.length})</h2><table><tr><th>Email</th><th>Name</th><th>Access</th></tr>${testerRows}</table>` : ''}
${await downloadsSection(env, names, owner)}
<script>
document.addEventListener('click', function (e) {
  var b = e.target.closest('button.act'); if (!b) return;
  var add = b.classList.contains('ap'), email = b.getAttribute('data-email');
  if (!add && !confirm('Remove ' + email + ' from the testers? They will lose access to the downloads.')) return;
  b.disabled = true; b.textContent = add ? 'Approving...' : 'Removing...';
  fetch('/alpha/requests/' + (add ? 'approve' : 'remove'), {method: 'POST', headers: {'content-type': 'application/json'}, body: JSON.stringify({email: email})})
    .then(function (r) { return r.json().catch(function () { return {ok: false, error: 'HTTP ' + r.status}; }); })
    .then(function (r) {
      if (!r.ok) { document.getElementById('msg').textContent = r.error || 'Something went wrong.'; b.disabled = false; b.textContent = add ? 'Approve' : 'Remove'; return; }
      if (add) { sessionStorage.setItem('welcome', JSON.stringify({email: email, url: b.getAttribute('data-welcome')})); }
      location.reload();
    });
});
/* phones: label each cell with its column name so rows read as cards */
document.querySelectorAll('table').forEach(function (t) {
  var heads = Array.prototype.map.call(t.querySelectorAll('th'), function (th) { return th.textContent; });
  t.querySelectorAll('tr').forEach(function (tr) {
    Array.prototype.forEach.call(tr.children, function (td, i) {
      if (td.tagName !== 'TD' || td.hasAttribute('colspan')) return;
      if (heads[i]) td.setAttribute('data-label', heads[i]);
      var x = td.textContent.trim(); if (x === '' || x === '-') td.classList.add('blank');
    });
  });
});
/* phones: open drafts in the phone's mail app (Gmail's website handles drafts poorly there) */
var UA = navigator.userAgent;
/* iPhone/iPad, including Safari/Chrome "desktop site" mode (reports as a Mac with a touch screen) */
var IOS = /iPhone|iPad|iPod/i.test(UA) || (/Macintosh/.test(UA) && navigator.maxTouchPoints > 1);
var PHONE = IOS || /Android/i.test(UA);
function toMailto(url) {
  try {
    var q = new URL(url).searchParams, out = [];
    if (q.get('bcc')) out.push('bcc=' + encodeURIComponent(q.get('bcc')));
    out.push('subject=' + encodeURIComponent(q.get('su') || ''));
    out.push('body=' + encodeURIComponent((q.get('body') || '').replace(/\\r?\\n/g, '\\r\\n')));
    return 'mailto:' + encodeURIComponent(q.get('to') || '').replace(/%40/g, '@') + '?' + out.join('&');
  } catch (e) { return url; }
}
/* iPhone: open the draft straight in the Gmail app */
function toGmailApp(url) {
  try {
    var q = new URL(url).searchParams, out = [];
    ['to', 'bcc'].forEach(function (k) { if (q.get(k)) out.push(k + '=' + encodeURIComponent(q.get(k))); });
    out.push('subject=' + encodeURIComponent(q.get('su') || ''));
    out.push('body=' + encodeURIComponent((q.get('body') || '').replace(/\\r?\\n/g, '\\r\\n')));
    return 'googlegmail://co?' + out.join('&');
  } catch (e) { return url; }
}
var CONVERT = IOS ? toGmailApp : toMailto;
if (PHONE) {
  document.querySelectorAll('a.mail, .announce a.go').forEach(function (a) { a.href = CONVERT(a.href); a.removeAttribute('target'); });
  document.querySelectorAll('button.ap').forEach(function (b) { b.setAttribute('data-welcome', CONVERT(b.getAttribute('data-welcome'))); });
}
(function () {
  var w = null; try { w = JSON.parse(sessionStorage.getItem('welcome')); sessionStorage.removeItem('welcome'); } catch (e) {}
  if (!w) return;
  var m = document.getElementById('msg'); m.style.color = '#127a3e'; m.style.fontSize = '16px';
  m.innerHTML = '';
  m.appendChild(document.createTextNode(w.email + ' is approved. '));
  var a = document.createElement('a'); a.href = w.url; if (!PHONE) a.target = '_blank'; a.rel = 'noopener'; a.textContent = 'Send them the welcome email →';
  m.appendChild(a);
})();
</script>`;
  return new Response(html, {headers: {'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store'}});
}

/* ---------- download tracking (owner sees it on /alpha/requests) ----------
   One small record per download in R2 under downloads/. The key includes a
   10-minute time slot plus who/what, so a browser that fetches the same file
   several times in a row (retries, split downloads) still counts once. */
const SLOT_MS = 10 * 60 * 1000;

async function shortHash(text) {
  const d = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
  return [...new Uint8Array(d)].slice(0, 6).map(b => b.toString(16).padStart(2, '0')).join('');
}

async function logDownload(env, request, email, file, size) {
  try {
    const now = Date.now();
    const slot = new Date(Math.floor(now / SLOT_MS) * SLOT_MS).toISOString();
    const key = `downloads/${slot}--${await shortHash(email + '|' + file)}.json`;
    const cf = request.cf || {};
    const rec = {at: new Date(now).toISOString(), email, file, size,
      ip: request.headers.get('cf-connecting-ip') || '',
      country: cf.country || '', region: cf.region || '', city: cf.city || ''};
    await env.BUILDS.put(key, JSON.stringify(rec), {httpMetadata: {contentType: 'application/json'}});
  } catch (e) {
    console.log('download log failed', e && e.message);
  }
}

function place(r) { return [r.city, r.region, r.country].filter(Boolean).join(', '); }
function when(iso) { return esc(String(iso).slice(0, 16).replace('T', ' ')); }

async function downloadsSection(env, names, owner) {
  const keys = [];
  let cursor;
  do {
    const page = await env.BUILDS.list({prefix: 'downloads/', limit: 1000, cursor});
    page.objects.forEach(o => keys.push(o.key));
    cursor = page.truncated ? page.cursor : undefined;
  } while (cursor && keys.length < 5000);
  keys.sort().reverse();
  const recs = (await Promise.all(keys.slice(0, 500).map(async k => {
    const o = await env.BUILDS.get(k);
    try { return o ? await o.json() : null; } catch { return null; }
  }))).filter(Boolean);

  if (!recs.length) return '<h2>Downloads (0)</h2><p>No downloads yet.</p>';

  const per = {};
  recs.forEach(r => {
    const t = per[r.email] || (per[r.email] = {count: 0, files: new Set(), last: r});
    t.count++; t.files.add(r.file);
    if (r.at > t.last.at) t.last = r;
  });
  const summary = Object.keys(per).sort((a, b) => per[b].last.at.localeCompare(per[a].last.at)).map(e => {
    const t = per[e];
    return `<tr><td>${esc(e)}${e === owner ? ' (you)' : ''}</td><td>${esc(names[e] || '')}</td><td>${t.count}</td>` +
      `<td>${when(t.last.at)}</td><td>${esc(t.last.ip)}</td><td>${esc(place(t.last))}</td><td>${esc([...t.files].join(', '))}</td></tr>`;
  }).join('');
  const recent = recs.slice(0, 50).map(r =>
    `<tr><td>${when(r.at)}</td><td>${esc(r.email)}</td><td>${esc(r.file)}</td><td>${esc(r.ip)}</td><td>${esc(place(r))}</td></tr>`).join('');

  return `<h2>Downloads (${recs.length}${keys.length > recs.length ? '+' : ''})</h2>
<p style="color:#666;font-size:13px">Repeat downloads of the same file by the same person within 10 minutes count once.</p>
<table><tr><th>Tester</th><th>Name</th><th>Downloads</th><th>Last (UTC)</th><th>Last IP</th><th>Last location</th><th>Builds</th></tr>${summary}</table>
<h3 style="margin-top:24px">Recent downloads</h3>
<table><tr><th>When (UTC)</th><th>Tester</th><th>Build</th><th>IP</th><th>Location</th></tr>${recent}</table>`;
}

/* ---------- builds + release notes ----------
   builds/<name>.zip is a build; builds/<same name>.txt (or .md) is its release notes. */
const NOTE_RE = /\.(txt|md)$/i;
function baseName(n) { return n.replace(/\.[^.]+$/, ''); }

async function listBuilds(env) {
  const list = await env.BUILDS.list({prefix: 'builds/', limit: 1000});
  const files = list.objects.filter(o => o.key.length > 'builds/'.length && !o.key.endsWith('/'));
  const notes = {};
  files.filter(o => NOTE_RE.test(o.key)).forEach(o => { notes[baseName(o.key.slice(7))] = o.key; });
  const builds = files.filter(o => !NOTE_RE.test(o.key))
    .map(o => ({name: o.key.slice(7), size: o.size, uploaded: o.uploaded}))
    .sort((a, b) => new Date(b.uploaded) - new Date(a.uploaded));
  await Promise.all(builds.map(async b => {
    const k = notes[baseName(b.name)];
    if (!k) return;
    try { const o = await env.BUILDS.get(k); if (o) b.notes = (await o.text()).slice(0, 20000).trim(); } catch {}
  }));
  return builds;
}

function versionOf(name) {
  const m = String(name).match(/(\d+(?:\.\d+)+)/);
  return m ? m[1] : baseName(name);
}

async function announceBlock(env, approved, owner) {
  let builds = [];
  try { builds = await listBuilds(env); } catch {}
  const latest = builds[0];
  if (!latest) return '<div class="announce">No builds uploaded yet.</div>';
  const testers = (approved || []).filter(e => e !== owner);
  const v = versionOf(latest.name);
  let notes = latest.notes || '';
  if (notes.length > 1500) notes = notes.slice(0, 1500).replace(/\s+\S*$/, '') + '\n...(full notes on the tester page)';
  const body =
`Hi everyone,

A new Front Office Dynasty alpha build is up: ${v}.
${notes ? `\nWhat's new:\n${notes}\n` : ''}
Get it at https://jermorgan.com/alpha (sign in with your email like before), then extract the zip to a new folder and run the game.

Heads up: saves from older builds may not carry over or load in this one.

As always, reply here or write to jer@jermorgan.com with bugs or anything that feels off.

Thanks for testing!
Jerome`;
  const link = 'https://mail.google.com/mail/?view=cm&fs=1&to=' + encodeURIComponent(owner) +
    '&bcc=' + encodeURIComponent(testers.join(',')) +
    '&su=' + encodeURIComponent(`New Front Office Dynasty build: ${v}`) + '&body=' + encodeURIComponent(body);
  const up = new Date(latest.uploaded).toISOString().slice(0, 16).replace('T', ' ');
  return `<div class="announce"><b>Latest build:</b> ${esc(latest.name)} <span style="color:#666">(uploaded ${esc(up)} UTC${latest.notes ? ', has release notes' : ', no release notes'})</span><br>` +
    (approved === null ? '<span style="color:#666">Tester list unavailable, so announcing is off.</span>'
      : testers.length
        ? `<a class="go" href="${esc(link)}" target="_blank" rel="noopener">Announce to ${testers.length} tester${testers.length === 1 ? '' : 's'} →</a> <span style="color:#666;font-size:13px">Opens an email draft to you (Gmail app on iPhone), with testers in BCC.</span>`
        : '<span style="color:#666">No approved testers to announce to yet.</span>') +
    '</div>';
}

/* ---------- "Your packet's path" (/path) ----------
   Everything comes from the request itself (request.cf); nothing is stored. */
const EDGE_FALLBACK = {
  EWR: ['Newark', 'US', 40.69, -74.17], IAD: ['Ashburn', 'US', 39.04, -77.49], ATL: ['Atlanta', 'US', 33.64, -84.43],
  ORD: ['Chicago', 'US', 41.98, -87.9], DFW: ['Dallas', 'US', 32.9, -97.04], IAH: ['Houston', 'US', 29.98, -95.34],
  LAX: ['Los Angeles', 'US', 33.94, -118.41], SJC: ['San Jose', 'US', 37.36, -121.93], SEA: ['Seattle', 'US', 47.45, -122.31],
  MIA: ['Miami', 'US', 25.79, -80.29], BOS: ['Boston', 'US', 42.36, -71.01], DEN: ['Denver', 'US', 39.86, -104.67],
  PHX: ['Phoenix', 'US', 33.43, -112.01], PHL: ['Philadelphia', 'US', 39.87, -75.24], PIT: ['Pittsburgh', 'US', 40.49, -80.23],
  CLT: ['Charlotte', 'US', 35.21, -80.94], BNA: ['Nashville', 'US', 36.12, -86.68], MSP: ['Minneapolis', 'US', 44.88, -93.22],
  MCI: ['Kansas City', 'US', 39.3, -94.71], STL: ['St. Louis', 'US', 38.75, -90.37], SLC: ['Salt Lake City', 'US', 40.79, -111.98],
  LAS: ['Las Vegas', 'US', 36.08, -115.15], PDX: ['Portland', 'US', 45.59, -122.6], RIC: ['Richmond', 'US', 37.51, -77.32],
  YYZ: ['Toronto', 'CA', 43.68, -79.63], YUL: ['Montreal', 'CA', 45.47, -73.74], YVR: ['Vancouver', 'CA', 49.19, -123.18],
  LHR: ['London', 'GB', 51.47, -0.45], FRA: ['Frankfurt', 'DE', 50.03, 8.57], AMS: ['Amsterdam', 'NL', 52.31, 4.76],
  CDG: ['Paris', 'FR', 49.01, 2.55], NRT: ['Tokyo', 'JP', 35.77, 140.39], SIN: ['Singapore', 'SG', 1.36, 103.99],
  SYD: ['Sydney', 'AU', -33.94, 151.18]
};
let edgeCache = {at: 0, map: null};

async function edgeInfo(code) {
  if (!code) return null;
  if (!edgeCache.map || Date.now() - edgeCache.at > 86400000) {
    try {
      const r = await fetch('https://speed.cloudflare.com/locations', {cf: {cacheTtl: 86400, cacheEverything: true}});
      const list = await r.json();
      const map = {};
      (Array.isArray(list) ? list : []).forEach(l => {
        const iata = String(l.iata || l.code || '').toUpperCase();
        const lat = +(l.lat ?? l.latitude), lon = +(l.lon ?? l.lng ?? l.longitude);
        if (iata && isFinite(lat) && isFinite(lon)) map[iata] = {city: l.city || '', country: l.cca2 || l.country || '', lat, lon};
      });
      if (Object.keys(map).length > 20) edgeCache = {at: Date.now(), map};
    } catch {}
  }
  const hit = edgeCache.map && edgeCache.map[code];
  if (hit) return {code, ...hit};
  const f = EDGE_FALLBACK[code];
  return f ? {code, city: f[0], country: f[1], lat: f[2], lon: f[3]} : {code, city: '', country: '', lat: null, lon: null};
}

function km(aLat, aLon, bLat, bLon) {
  const R = 6371, rad = x => x * Math.PI / 180;
  const dLat = rad(bLat - aLat), dLon = rad(bLon - aLon);
  const h = Math.sin(dLat / 2) ** 2 + Math.cos(rad(aLat)) * Math.cos(rad(bLat)) * Math.sin(dLon / 2) ** 2;
  return 2 * R * Math.asin(Math.sqrt(h));
}

async function packetPath(request) {
  const cf = request.cf || {};
  const ip = request.headers.get('cf-connecting-ip') || '';
  const edge = await edgeInfo(String(cf.colo || '').toUpperCase());
  const lat = cf.latitude != null ? +cf.latitude : null, lon = cf.longitude != null ? +cf.longitude : null;
  const dist = (edge && edge.lat != null && lat != null && isFinite(lat)) ? km(lat, lon, edge.lat, edge.lon) : null;
  const rtt = cf.clientTcpRtt || cf.clientQuicRtt || null;
  return json({
    ip, ipVersion: ip.includes(':') ? 6 : 4,
    you: {city: cf.city || '', region: cf.region || '', country: cf.country || '', timezone: cf.timezone || '',
          asn: cf.asn || null, asOrg: cf.asOrganization || ''},
    edge,
    distanceKm: dist != null ? Math.round(dist) : null,
    /* light in fiber covers about 204 km per millisecond (refractive index ~1.47); there and back */
    fiberFloorMs: dist != null ? +(2 * dist / 204).toFixed(2) : null,
    rttMs: rtt,
    httpProtocol: cf.httpProtocol || '', tlsVersion: cf.tlsVersion || '', tlsCipher: cf.tlsCipher || ''
  });
}

/* Unknown addresses get the site's own 404.html, with a real 404 status.
   (Done here, not with the assets "404-page" setting: that setting answers
   unknown paths before this Worker runs, which skips every /api/ route.) */
async function withNotFound(request, env, res) {
  if (res.status !== 404) return res;
  try {
    const page = await env.ASSETS.fetch(new Request(new URL('/404.html', request.url), {method: 'GET'}));
    if (page.ok) return new Response(request.method === 'HEAD' ? null : page.body,
      {status: 404, headers: {'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store'}});
  } catch {}
  return res;
}
