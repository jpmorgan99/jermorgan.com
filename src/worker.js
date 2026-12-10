import {daily, easternKey} from '../divvy-core.js';

/* Static files are served straight from the repo. This Worker handles:
     /api/divvy/today        today's Divvy puzzle (Eastern time)
     /api/tester-request     Front Office Dynasty tester form (Turnstile-checked)
     /alpha/...              tester area, behind Cloudflare Access (checked again here)
*/
export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;

    if (path === '/api/divvy/today') return divvyToday(request);
    if (path === '/api/tester-request') return testerRequest(request, env);
    if (path === '/alpha' || path.startsWith('/alpha/')) return alpha(request, env, url);

    return env.ASSETS.fetch(request);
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
              `To approve: add ${email} to the Access policy for jermorgan.com/alpha, then reply to let them know.\n` +
              `All requests: https://jermorgan.com/alpha/requests`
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
async function alpha(request, env, url) {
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

  if (path === '/alpha/api/builds') {
    const list = await env.BUILDS.list({prefix: 'builds/', limit: 1000});
    const builds = list.objects
      .filter(o => o.key.length > 'builds/'.length && !o.key.endsWith('/'))
      .map(o => ({name: o.key.slice('builds/'.length), size: o.size, uploaded: o.uploaded}))
      .sort((a, b) => new Date(b.uploaded) - new Date(a.uploaded));
    return json({builds});
  }

  if (path.startsWith('/alpha/download/')) {
    if (request.method !== 'GET' && request.method !== 'HEAD') return new Response('Method not allowed', {status: 405});
    const name = decodeURIComponent(path.slice('/alpha/download/'.length));
    if (!name || name.includes('/')) return new Response('Not found', {status: 404});
    const obj = await env.BUILDS.get('builds/' + name);
    if (!obj) return new Response('Not found', {status: 404});
    console.log('download', name, 'by', who.email);
    const safe = name.replace(/["\\]/g, '_');
    return new Response(request.method === 'HEAD' ? null : obj.body, {headers: {
      'content-type': 'application/octet-stream',
      'content-length': String(obj.size),
      'content-disposition': `attachment; filename="${safe}"`,
      'etag': obj.httpEtag,
      'cache-control': 'private, no-store'
    }});
  }

  if (path === '/alpha/requests') {
    if (!owner) return new Response('Not found', {status: 404});
    const list = await env.BUILDS.list({prefix: 'requests/', limit: 1000});
    const keys = list.objects.map(o => o.key).sort().reverse().slice(0, 200);
    const rows = await Promise.all(keys.map(async k => {
      const o = await env.BUILDS.get(k);
      try { return o ? await o.json() : null; } catch { return null; }
    }));
    const body = rows.filter(Boolean).map(r =>
      `<tr><td>${esc(r.at.slice(0, 16).replace('T', ' '))}</td><td>${esc(r.name)}</td>` +
      `<td><a href="mailto:${esc(r.email)}">${esc(r.email)}</a></td><td>${esc(r.notes)}</td><td>${esc(r.country)}</td>` +
      `<td>${r.emailed ? 'sent' : r.emailError ? 'failed: ' + esc(r.emailError) : '-'}</td></tr>`).join('');
    return new Response(`<!doctype html><meta name="viewport" content="width=device-width,initial-scale=1"><title>Tester requests</title>` +
      `<style>body{font:15px/1.5 system-ui,sans-serif;max-width:960px;margin:30px auto;padding:0 16px}table{border-collapse:collapse;width:100%}` +
      `td,th{border-top:1px solid #ddd;padding:6px 8px;text-align:left;vertical-align:top}th{font-size:13px;color:#555}</style>` +
      `<p><a href="/alpha/">← Tester area</a></p><h1>Tester requests (${rows.filter(Boolean).length})</h1>` +
      `<table><tr><th>When (UTC)</th><th>Name</th><th>Email</th><th>Notes</th><th>Country</th><th>Email</th></tr>${body || '<tr><td colspan="6">None yet.</td></tr>'}</table>`,
      {headers: {'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store'}});
  }

  const res = await env.ASSETS.fetch(request);
  const out = new Response(res.body, res);
  out.headers.set('cache-control', 'private, no-store');
  return out;
}
