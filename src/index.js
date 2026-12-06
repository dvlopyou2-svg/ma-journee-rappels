/* Ma Journée — serveur de rappels (Cloudflare Worker + un Durable Object par téléphone)
   POST /sync  { deviceId, subscription, tasks[] }  -> enregistre et programme les rappels
   GET  /vapid                                     -> clé publique pour s'abonner            */
import { DurableObject } from 'cloudflare:workers';
import { sendPush, generateVapid } from './webpush.js';

const CORS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET,POST,OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type'
};
const json = (d, s = 200) => new Response(JSON.stringify(d), { status: s, headers: { 'Content-Type': 'application/json', ...CORS } });
const stub = (env, name) => env.DEVICES.get(env.DEVICES.idFromName(name));

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    if (req.method === 'OPTIONS') return new Response(null, { headers: CORS });
    if (url.pathname === '/vapid') return json({ publicKey: (await stub(env, '__vapid__').vapid()).publicKey });
    if (url.pathname === '/sync' && req.method === 'POST') {
      let b; try { b = await req.json(); } catch { return json({ error: 'JSON invalide' }, 400); }
      if (!b || typeof b.deviceId !== 'string' || !/^[\w-]{16,64}$/.test(b.deviceId)) return json({ error: 'deviceId invalide' }, 400);
      return json(await stub(env, 'dev:' + b.deviceId).sync(b.subscription || null, Array.isArray(b.tasks) ? b.tasks : []));
    }
    if (url.pathname === '/') return json({ ok: true, service: 'Ma Journée — rappels' });
    return json({ error: 'introuvable' }, 404);
  }
};

export class Device extends DurableObject {
  /* Clés VAPID, créées au premier appel et conservées */
  async vapid() {
    let v = await this.ctx.storage.get('vapid');
    if (!v) { v = await generateVapid(); await this.ctx.storage.put('vapid', v); }
    return v;
  }

  async sync(subscription, tasks) {
    if (subscription && typeof subscription.endpoint === 'string' && subscription.keys && subscription.keys.p256dh && subscription.keys.auth) {
      await this.ctx.storage.put('sub', { endpoint: subscription.endpoint, keys: subscription.keys });
    }
    const live = tasks.slice(0, 500)
      .filter(t => t && !t.done && Number(t.nextAt) > 0)
      .map(t => ({
        id: String(t.id).slice(0, 40),
        title: String(t.title || '').slice(0, 200),
        time: typeof t.time === 'string' ? t.time.slice(0, 5) : null,
        prio: t.prio ? 1 : 0,
        snooze: Math.min(Math.max(Number(t.snooze) || 10, 1), 240),
        reminders: Number(t.reminders) || 0,
        nextAt: Number(t.nextAt)
      }));
    await this.ctx.storage.put('tasks', live);
    const next = await this.plan(live);
    return { ok: true, scheduled: live.length, next, subscribed: !!(await this.ctx.storage.get('sub')) };
  }

  async plan(tasks) {
    const n = tasks.map(t => t.nextAt).filter(Boolean);
    if (!n.length) { await this.ctx.storage.deleteAlarm(); return null; }
    const at = Math.max(Math.min(...n), Date.now() + 1000);
    await this.ctx.storage.setAlarm(at);
    return at;
  }

  /* Réveil programmé : envoie chaque rappel dû, puis le reprogramme
     (il revient tant que l'appli n'a pas signalé l'action comme faite) */
  async alarm() {
    const sub = await this.ctx.storage.get('sub');
    const tasks = (await this.ctx.storage.get('tasks')) || [];
    if (!sub) return;
    const vapid = await stub(this.env, '__vapid__').vapid();
    const subject = this.env.VAPID_SUBJECT || 'mailto:rappels@example.com';
    const now = Date.now();
    for (const t of tasks) {
      if (!t.nextAt || t.nextAt > now + 2000) continue;
      t.reminders += 1;
      t.nextAt = now + t.snooze * 60000;
      const status = await sendPush(sub, { type: 'reminder', task: t }, vapid, subject);
      if (status === 404 || status === 410) { // abonnement expiré : on arrête
        await this.ctx.storage.delete('sub');
        await this.ctx.storage.put('tasks', tasks);
        await this.ctx.storage.deleteAlarm();
        return;
      }
    }
    await this.ctx.storage.put('tasks', tasks);
    await this.plan(tasks);
  }
}
