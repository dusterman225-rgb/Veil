// Veil call helper: hands a signed-in Veil user short-lived relay (TURN) credentials so video calls connect on any network.
// It never sees call video, audio or messages. Secret (Cloudflare dashboard only): TURN_KEY_API_TOKEN. Variables: TURN_KEY_ID, FIREBASE_PROJECT_ID, ALLOWED_ORIGIN.
import { whoIs, lastFail } from './auth.js';

const hits = new Map();   // best-effort limit per person, per worker instance
function cors(req, env) {
  const o = req.headers.get('Origin') || '', ok = String(env.ALLOWED_ORIGIN || '').split(',').map(s => s.trim()).filter(Boolean);
  return { 'Access-Control-Allow-Origin': ok.indexOf(o) >= 0 ? o : (ok[0] || 'null'), 'Access-Control-Allow-Headers': 'Authorization, Content-Type', 'Access-Control-Allow-Methods': 'POST, OPTIONS', 'Vary': 'Origin' };
}
function out(obj, status, h) { return new Response(JSON.stringify(obj), { status: status || 200, headers: Object.assign({ 'Content-Type': 'application/json', 'Cache-Control': 'no-store' }, h) }); }

export default {
  async fetch(req, env, ctx, fetchFn) {
    fetchFn = fetchFn || fetch;
    const h = cors(req, env), url = new URL(req.url);
    if (req.method === 'OPTIONS') return new Response(null, { status: 204, headers: h });
    const origin = req.headers.get('Origin');
    if (origin && h['Access-Control-Allow-Origin'] !== origin) return out({ error: 'origin-not-allowed' }, 403, h);
    if (url.pathname === '/health') return out({ ok: true, turn: !!(env.TURN_KEY_ID && env.TURN_KEY_API_TOKEN) }, 200, h);
    if (url.pathname !== '/ice' || req.method !== 'POST') return out({ error: 'not-found' }, 404, h);
    if (!env.TURN_KEY_ID || !env.TURN_KEY_API_TOKEN) return out({ error: 'turn-not-set-up' }, 503, h);
    const me = await whoIs(req, env, fetchFn);
    if (!me) return out({ error: 'sign-in', why: lastFail }, 401, h);
    const now = Date.now(), list = (hits.get(me.uid) || []).filter(t => now - t < 3600000);
    if (list.length >= 30) return out({ error: 'slow-down' }, 429, h);
    list.push(now); hits.set(me.uid, list); if (hits.size > 500) hits.clear();
    let r;
    try {
      r = await fetchFn('https://rtc.live.cloudflare.com/v1/turn/keys/' + encodeURIComponent(env.TURN_KEY_ID) + '/credentials/generate-ice-servers', { method: 'POST', headers: { 'Authorization': 'Bearer ' + env.TURN_KEY_API_TOKEN, 'Content-Type': 'application/json' }, body: JSON.stringify({ ttl: 7200 }) });
    } catch (e) { return out({ error: 'relay-unreachable' }, 502, h); }
    if (!r.ok) return out({ error: 'relay-refused' }, 502, h);
    const j = await r.json().catch(() => null);
    if (!j || !Array.isArray(j.iceServers)) return out({ error: 'relay-bad-answer' }, 502, h);
    return out({ iceServers: j.iceServers }, 200, h);
  }
};
