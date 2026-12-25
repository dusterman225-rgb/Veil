// Veil: a small private group chat. Messages are locked on your phone before they leave it.
(function () {
  'use strict';
  var C = window.VeilCrypto, cfg = window.VEIL_FIREBASE, root = document.getElementById('app');
  var MAX_FILE = 5 * 1024 * 1024, INLINE = 450 * 1024, PART = 512 * 1024, PHOTO = 1536 * 1024, NAME_RE = /^[a-z0-9_]{3,20}$/, IMG_OK = /^image\/(jpeg|png|webp|gif)$/;
  if (!cfg || /PASTE_HERE/.test(cfg.apiKey || 'PASTE_HERE')) { root.textContent = 'Veil is not set up yet: open firebase-config.js and fill in your Firebase values (see README).'; return; }
  firebase.initializeApp(cfg);
  var auth = firebase.auth(), db = firebase.firestore();
  try { db.settings({ experimentalAutoDetectLongPolling: true, merge: true }); } catch (e) { /* older settings are fine */ }
  var SV = function () { return firebase.firestore.FieldValue.serverTimestamp(); };

  var S = { call: null, cw: {}, seenCalls: {}, ice: null, admin: false, invite: null, uid: null, name: '', pub: '', priv: null, chats: [], keys: {}, titles: {}, cur: null, unsubs: [], msgUnsub: null, dec: {}, big: {}, urls: {}, busy: false, msg: '' };

  // ---------- tiny helpers ----------
  function h(tag, attrs) {
    var el = document.createElement(tag), kids = Array.prototype.slice.call(arguments, 2);
    Object.keys(attrs || {}).forEach(function (k) {
      var v = attrs[k]; if (v == null || v === false) return;
      if (k === 'class') el.className = v; else if (k === 'text') el.textContent = v; else if (k.slice(0, 2) === 'on') el.addEventListener(k.slice(2), v); else el.setAttribute(k, v === true ? '' : v);
    });
    kids.forEach(function (c) { if (c != null && c !== false) el.appendChild(typeof c === 'string' ? document.createTextNode(c) : c); });
    return el;
  }
  function clear(el) { while (el.firstChild) el.removeChild(el.firstChild); }
  function when(ts) { var d = ts && ts.toDate ? ts.toDate() : new Date(); return d.toLocaleString([], { month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit' }); }
  function kb(n) { return Math.max(1, Math.round(n / 1024)) + ' KB'; }
  function nice(e) {
    var c = e && e.code || '';
    if (/invalid-credential|wrong-password|user-not-found|invalid-login/.test(c)) return 'Wrong name, passphrase or code.';
    if (/email-already-in-use/.test(c)) return 'That name is already taken. Pick another.';
    if (/too-many-requests/.test(c)) return 'Too many tries. Wait a few minutes and try again.';
    if (/network/.test(c)) return 'No connection. Check your internet.';
    if (/permission-denied/.test(c)) return 'Not allowed. If you are new, ask whoever runs this app to check the database rules.';
    if (/operation-not-allowed|admin-restricted/.test(c)) return 'New sign-ups are switched off.';
    return (e && e.message) ? String(e.message).slice(0, 160) : 'Something went wrong.';
  }

  // ---------- keep-me-signed-in storage (only your locked-in private key object, which cannot be read back out) ----------
  function idb() { return new Promise(function (res, rej) { var r = indexedDB.open('veil2', 1); r.onupgradeneeded = function () { r.result.createObjectStore('k'); }; r.onsuccess = function () { res(r.result); }; r.onerror = function () { rej(r.error); }; }); }
  async function idbPut(v) { var d = await idb(); return new Promise(function (res, rej) { var t = d.transaction('k', 'readwrite'); t.objectStore('k').put(v, 'me'); t.oncomplete = res; t.onerror = function () { rej(t.error); }; }); }
  async function idbGet() { try { var d = await idb(); return await new Promise(function (res) { var q = d.transaction('k').objectStore('k').get('me'); q.onsuccess = function () { res(q.result || null); }; q.onerror = function () { res(null); }; }); } catch (e) { return null; } }
  async function idbClear() { try { var d = await idb(); d.transaction('k', 'readwrite').objectStore('k').clear(); } catch (e) { /* nothing stored */ } }

  // ---------- sign up / sign in ----------
  async function signUp(name, pass, code, stay) {
    S.signing = true; try { await signUp2(name, pass, code, stay); } finally { S.signing = false; }
  }
  async function signUp2(name, pass, code, stay) {
    var k = await C.fromPassphrase(name, pass, code), gate = await C.inviteGate(name, code), email = name + '@veil.invalid';
    await auth.setPersistence(stay ? firebase.auth.Auth.Persistence.LOCAL : firebase.auth.Auth.Persistence.NONE);
    var cred = await auth.createUserWithEmailAndPassword(email, k.auth), id = await C.newIdentity(), sealed = await C.sealBytes(id.priv, k.wrap, 'user:' + cred.user.uid);
    var b = db.batch();
    b.set(db.collection('claims').doc(name), { gate: gate, uid: cred.user.uid });
    b.set(db.collection('usernames').doc(name), { uid: cred.user.uid, pub: id.pub, createdAt: SV() });
    b.set(db.collection('users').doc(cred.user.uid), { name: name, pub: id.pub, sealed: sealed });
    b.delete(db.collection('invites').doc(name));
    try { await b.commit(); } catch (e) {
      try { await cred.user.delete(); } catch (e2) { /* the name stays reserved until the admin removes it */ }
      var err = new Error(e && e.code === 'permission-denied' ? 'That invite code is wrong, expired or already used. Ask your admin for a new one.' : nice(e)); throw err;
    }
    var priv = await C.importPriv(id.priv); if (stay) await idbPut({ uid: cred.user.uid, name: name, pub: id.pub, priv: priv });
    enter(cred.user.uid, name, id.pub, priv);
  }
  async function signIn(name, pass, code, stay) {
    S.signing = true; try { await signIn2(name, pass, code, stay); } finally { S.signing = false; }
  }
  async function signIn2(name, pass, code, stay) {
    var k = await C.fromPassphrase(name, pass, code);
    await auth.setPersistence(stay ? firebase.auth.Auth.Persistence.LOCAL : firebase.auth.Auth.Persistence.NONE);
    var cred = await auth.signInWithEmailAndPassword(name + '@veil.invalid', k.auth), d = await db.collection('users').doc(cred.user.uid).get();
    if (!d.exists) throw new Error('This account has no saved key.');
    var u = d.data(), pkcs8 = await C.openBytes(u.sealed, k.wrap, 'user:' + cred.user.uid), priv = await C.importPriv(pkcs8);
    if (stay) await idbPut({ uid: cred.user.uid, name: u.name, pub: u.pub, priv: priv });
    enter(cred.user.uid, u.name, u.pub, priv);
  }
  function signOut() {
    stopAll(); S.createMode = false; S.uid = null; S.priv = null; S.keys = {}; S.titles = {}; S.chats = []; S.dec = {};
    idbClear().then(function () { return auth.signOut(); }).catch(function () { /* ignore */ }).then(function () { S.view = 'auth'; render(); });
  }
  function stopAll() { S.unsubs.forEach(function (f) { f(); }); S.unsubs = []; Object.keys(S.cw).forEach(function (k) { S.cw[k](); }); S.cw = {}; if (S.call && S.call.ctrl) S.call.ctrl.hangup(); leaveChat(); }

  function enter(uid, name, pub, priv) {
    S.uid = uid; S.name = name; S.pub = pub; S.priv = priv; S.view = 'list'; S.msg = ''; S.admin = false; S.invite = null;
    db.collection('admins').doc(uid).get().then(function (d) { S.admin = d.exists; if (S.view === 'list') render(); }).catch(function () { /* not an admin */ });
    S.unsubs.push(db.collection('chats').where('members', 'array-contains', uid).onSnapshot(async function (snap) {
      S.chats = snap.docs.map(function (d) { var o = d.data(); o.id = d.id; return o; }).sort(function (a, b) { return ms(b.lastAt || b.createdAt) - ms(a.lastAt || a.createdAt); });
      if (S.cur) { var fresh = S.chats.filter(function (x) { return x.id === S.cur.id; })[0]; if (fresh) { S.cur = fresh; if (S.view === 'chat') { draw(); } } }
      mark(); watchCalls();
      if (S.view === 'list') render();
      for (var i = 0; i < S.chats.length; i++) { var c = S.chats[i]; if (c.titleEnc && S.titles[c.id] === undefined) { try { S.titles[c.id] = (await C.decJSON(await chatKey(c), c.titleEnc, 'title:' + c.id)).x; } catch (e) { S.titles[c.id] = ''; } if (S.view === 'list') render(); } }
    }, function (e) { S.msg = nice(e); render(); }));
    render();
  }
  // ---------- read / unread ----------
  function unread(c) { return !!c.lastBy && c.lastBy !== S.uid && ms(c.lastAt) > sm((c.seen || {})[S.uid]); }
  function unreadCount() { return S.chats.filter(unread).length; }
  function mark() { try { document.title = (unreadCount() ? '(' + unreadCount() + ') ' : '') + 'Veil'; } catch (e) { /* ignore */ } }
  // Tell the others you have read this chat. Only your own "seen" time is ever written.
  function markRead() {
    var c = S.cur; if (!c || S.marking || S.view !== 'chat' || document.hidden) return;
    var last = (S.list || []).filter(function (m) { return m.from !== S.uid && m.at; }).pop(); if (!last) return;
    if (ms(last.at) <= sm((c.seen || {})[S.uid])) return;
    S.marking = true; var u = {}; u['seen.' + S.uid] = SV();
    db.collection('chats').doc(c.id).update(u).catch(function () { /* not critical */ }).then(function () { S.marking = false; });
  }
  document.addEventListener('visibilitychange', function () { if (!document.hidden) markRead(); });
  function sm(t) { return t && t.toMillis ? t.toMillis() : 0; }
  function ms(t) { return t && t.toMillis ? t.toMillis() : Date.now(); }
  async function chatKey(c) {
    if (!S.keys[c.id]) S.keys[c.id] = await C.unwrap(c.wraps[S.uid], S.priv);
    return S.keys[c.id];
  }
  function chatName(c) {
    if (S.titles[c.id]) return S.titles[c.id];
    var others = c.members.filter(function (u) { return u !== S.uid; }).map(function (u) { return c.names[u]; });
    return others.join(', ') || 'Chat';
  }

  // ---------- views ----------
  function render() {
    clear(root);
    if (!S.uid) return root.appendChild(viewAuth());
    var v = { list: viewList, invite: viewInvite, newchat: viewNew, chat: viewChat, safety: viewSafety }[S.view] || viewList;
    root.appendChild(v());
    if (S.view === 'chat') { var m = root.querySelector('.msgs'); if (m) m.scrollTop = m.scrollHeight; }
  }

  function viewAuth() {
    var create = S.createMode, err = h('p', { class: 'err', role: 'status', text: S.msg });
    var nm = h('input', { placeholder: 'Your name (letters, numbers, _)', autocomplete: 'username', autocapitalize: 'none', maxlength: 20, 'aria-label': 'Name' });
    var pw = h('input', { type: 'password', placeholder: create ? 'Choose a long passphrase (12+ characters)' : 'Passphrase', autocomplete: create ? 'new-password' : 'current-password', 'aria-label': 'Passphrase' });
    var cd = h('input', { type: 'password', inputmode: 'numeric', pattern: '[0-9]*', maxlength: 4, placeholder: create ? 'Invite code from your admin (4 digits)' : '4-digit code', autocomplete: 'off', 'aria-label': 'Four digit code' });
    var pw2 = create ? h('input', { type: 'password', placeholder: 'Type it again', autocomplete: 'new-password', 'aria-label': 'Passphrase again' }) : null;
    var stay = h('input', { type: 'checkbox', id: 'stay' }), ok = create ? h('input', { type: 'checkbox', id: 'ok' }) : null;
    var go = h('button', { text: create ? 'Create account' : 'Sign in' });
    go.addEventListener('click', async function () {
      var name = nm.value.trim().toLowerCase(); S.msg = '';
      if (!NAME_RE.test(name)) { err.textContent = 'Use 3 to 20 letters, numbers or _ for your name.'; return; }
      if (!/^\d{4}$/.test(cd.value)) { err.textContent = 'The code is exactly 4 digits.'; return; }
      if (create) {
        if (pw.value.length < 12) { err.textContent = 'Make the passphrase at least 12 characters. A few random words works well.'; return; }
        if (pw.value !== pw2.value) { err.textContent = 'The two passphrases do not match.'; return; }
        if (!ok.checked) { err.textContent = 'Tick the box to confirm you understand.'; return; }
      } else if (!pw.value) { err.textContent = 'Enter your passphrase.'; return; }
      go.disabled = true; err.textContent = create ? 'Creating your keys. This takes a few seconds…' : 'Unlocking…';
      try { await (create ? signUp : signIn)(name, pw.value, cd.value, stay.checked); } catch (e) { err.textContent = nice(e); go.disabled = false; }
    });
    return h('div', { class: 'pad' }, h('h1', { text: 'Veil' }), h('p', { class: 'mute', text: 'Private chat. Messages are locked on your phone, so the server only holds scrambled text.' }),
      h('div', { class: 'card' }, nm, cd, pw, pw2,
        h('label', { class: 'row' }, stay, h('span', { class: 'mute', text: 'Keep me signed in on this phone' })),
        create ? h('label', { class: 'row' }, ok, h('span', { class: 'mute', text: 'I understand: my passphrase and this 4-digit code unlock my messages. If I lose either one, nobody can reset it and my messages are gone for good. I will keep the code safe.' })) : null,
        go, err,
        h('a', { class: 'helplink', href: 'https://vyqil.com', target: '_blank', rel: 'noopener noreferrer', text: 'Need help? Visit vyqil.com' }),
        h('button', { class: 'ghost', text: create ? 'I already have an account' : 'Create an account', onclick: function () { S.createMode = !create; S.msg = ''; render(); } })));
  }

  function viewList() {
    var el = h('div', {}, h('div', { class: 'top' }, h('div', { class: 'grow', text: 'Veil · ' + S.name + (unreadCount() ? ' (' + unreadCount() + ' new)' : '') }),
      h('a', { class: 'small ghost btnlink', href: 'https://vyqil.com', target: '_blank', rel: 'noopener noreferrer', text: 'Help' }), S.admin ? h('button', { class: 'small ghost', text: 'Invite', onclick: function () { S.view = 'invite'; S.invite = null; S.msg = ''; render(); } }) : null, h('button', { class: 'small', text: 'New chat', onclick: function () { S.view = 'newchat'; S.msg = ''; render(); } }), h('button', { class: 'small ghost', text: 'Sign out', onclick: signOut })));
    var box = h('div', { class: 'pad' });
    if (S.msg) box.appendChild(h('p', { class: 'err', text: S.msg }));
    if (!S.chats.length) box.appendChild(h('p', { class: 'mute', text: 'No chats yet. Tap New chat and type the exact name of the person (or people) you want to talk to.' }));
    S.chats.forEach(function (c) { var un = unread(c); box.appendChild(h('button', { class: 'chatrow' + (un ? ' unread' : ''), onclick: function () { openChat(c); } }, un ? h('span', { class: 'dot', 'aria-hidden': 'true' }) : null, chatName(c), h('small', { text: c.members.length + ' people' + (un ? ' · new messages' : '') }))); });
    box.appendChild(h('p', { class: 'mute', text: 'Your safety code: ' }), h('p', { class: 'code', id: 'mycode', text: '…' }));
    C.fingerprint(S.pub).then(function (f) { var n = document.getElementById('mycode'); if (n) n.textContent = f; });
    el.appendChild(box); return el;
  }

  // Admin only: makes a one-time 4-digit code for one name. It is valid for 48 hours.
  function viewInvite() {
    var err = h('p', { class: 'err', role: 'status', text: S.msg }), nm = h('input', { placeholder: 'Name for the new person', autocapitalize: 'none', maxlength: 20, 'aria-label': 'Name to invite' });
    var out = h('div', { class: 'card' });
    if (S.invite) { out.appendChild(h('p', { text: 'Give ' + S.invite.name + ' this code. It is shown only once.' })); out.appendChild(h('p', { class: 'code', text: S.invite.code })); out.appendChild(h('p', { class: 'mute', text: 'Tell them to tap "Create an account", use the name ' + S.invite.name + ', enter this code and make their own passphrase. It expires in 48 hours and works once. Send the code a different way than the app address.' })); }
    var go = h('button', { text: S.invite ? 'Make another' : 'Make invite code' });
    go.addEventListener('click', async function () {
      var name = nm.value.trim().toLowerCase(); if (!NAME_RE.test(name)) { err.textContent = 'Use 3 to 20 letters, numbers or _.'; return; }
      go.disabled = true; err.textContent = 'Working…';
      try {
        if ((await db.collection('usernames').doc(name).get()).exists) { err.textContent = 'That name is already taken.'; go.disabled = false; return; }
        var code = C.newCode(), gate = await C.inviteGate(name, code);
        await db.collection('invites').doc(name).set({ gate: gate, expiresAt: firebase.firestore.Timestamp.fromMillis(Date.now() + 48 * 3600 * 1000), by: S.uid });
        S.invite = { name: name, code: code }; S.msg = ''; render();
      } catch (e) { err.textContent = nice(e); go.disabled = false; }
    });
    return h('div', {}, h('div', { class: 'top' }, h('button', { class: 'small ghost', text: 'Back', onclick: function () { S.view = 'list'; S.invite = null; render(); } }), h('div', { class: 'grow', text: 'Invite someone' })), h('div', { class: 'pad' }, out, h('div', { class: 'card' }, nm, go, err)));
  }

  function viewNew() {
    var err = h('p', { class: 'err', role: 'status', text: S.msg }), who = h('input', { placeholder: 'Names, separated by commas', autocapitalize: 'none', 'aria-label': 'Who to chat with' }), title = h('input', { placeholder: 'Group name (optional)', maxlength: 60, 'aria-label': 'Group name' });
    var go = h('button', { text: 'Start chat' });
    go.addEventListener('click', async function () {
      var names = who.value.toLowerCase().split(/[\s,]+/).filter(Boolean).filter(function (n, i, a) { return a.indexOf(n) === i && n !== S.name; });
      if (!names.length) { err.textContent = 'Type at least one name.'; return; }
      if (names.length > 11) { err.textContent = 'A chat can have up to 12 people.'; return; }
      if (names.some(function (n) { return !NAME_RE.test(n); })) { err.textContent = 'Names use only letters, numbers and _.'; return; }
      go.disabled = true; err.textContent = 'Locking the chat…';
      try {
        var people = [{ uid: S.uid, name: S.name, pub: S.pub }], missing = [];
        for (var i = 0; i < names.length; i++) { var d = await db.collection('usernames').doc(names[i]).get(); if (d.exists) people.push({ uid: d.data().uid, name: names[i], pub: d.data().pub }); else missing.push(names[i]); }
        if (missing.length) { err.textContent = 'No account named: ' + missing.join(', ') + '. Check the spelling.'; go.disabled = false; return; }
        var raw = C.rand(32), id = db.collection('chats').doc().id, wraps = {}, nm = {};
        for (var j = 0; j < people.length; j++) { wraps[people[j].uid] = await C.wrapFor(raw, people[j].pub); nm[people[j].uid] = people[j].name; }
        var doc = { members: people.map(function (p) { return p.uid; }), names: nm, wraps: wraps, createdBy: S.uid, createdAt: SV(), lastAt: SV(), seen: {} };
        var t = title.value.trim(); if (t) doc.titleEnc = await C.encJSON(raw, { x: t.slice(0, 60) }, 'title:' + id);
        await db.collection('chats').doc(id).set(doc);
        S.keys[id] = raw; if (t) S.titles[id] = t;
        var snap = await db.collection('chats').doc(id).get(), o = snap.data(); o.id = id; openChat(o);
      } catch (e) { err.textContent = nice(e); go.disabled = false; }
    });
    return h('div', {}, h('div', { class: 'top' }, h('button', { class: 'small ghost', text: 'Back', onclick: function () { S.view = 'list'; S.msg = ''; render(); } }), h('div', { class: 'grow', text: 'New chat' })),
      h('div', { class: 'pad' }, h('div', { class: 'card' }, who, title, go, err),
        h('p', { class: 'mute', text: 'The people in a chat are fixed when you create it. To change who is in it, start a new chat. Everyone in a chat can read everything in it.' })));
  }

  // ---------- one chat ----------
  async function openChat(c) {
    leaveChat(); S.cur = c; S.view = 'chat'; S.dec = {}; S.big = {}; S.drew = false; render();
    var key; try { key = await chatKey(c); } catch (e) { S.msg = 'This chat could not be unlocked on this phone.'; S.view = 'list'; render(); return; }
    S.msgUnsub = db.collection('chats').doc(c.id).collection('messages').orderBy('createdAt').limit(300).onSnapshot(async function (snap) {
      var out = [];
      for (var i = 0; i < snap.docs.length; i++) {
        var d = snap.docs[i], m = d.data(), id = d.id, cached = S.dec[id];
        if (!cached || (cached.pending && m.createdAt)) {
          try { var p = await C.decJSON(key, { iv: m.iv, ct: m.ct }, c.id); cached = { ok: true, p: p }; } catch (e) { cached = { ok: false }; }
          cached.pending = !m.createdAt; S.dec[id] = cached;
        }
        out.push({ id: id, from: m.from, at: m.createdAt, d: cached });
      }
      if (S.cur && S.cur.id === c.id) { S.list = out; draw(); markRead(); }
    }, function (e) { S.msg = nice(e); render(); });
  }
  function leaveChat() { if (S.msgUnsub) { S.msgUnsub(); S.msgUnsub = null; } Object.keys(S.urls).forEach(function (k) { URL.revokeObjectURL(S.urls[k]); }); S.urls = {}; S.cur = null; S.list = []; }
  function blobUrl(id, p) { if (!S.urls[id]) S.urls[id] = URL.createObjectURL(new Blob([C.unb64(p.d)], { type: p.m })); return S.urls[id]; }

  function viewChat() {
    var c = S.cur, el = h('div', { class: 'chat' }), top = h('div', { class: 'top' },
      h('button', { class: 'small ghost', text: 'Back', onclick: function () { leaveChat(); S.view = 'list'; render(); } }), h('div', { class: 'grow', text: chatName(c) }),
      (c.members.length === 2 && window.RTCPeerConnection && window.VeilCall) ? h('button', { class: 'small', text: 'Video call', onclick: function () { startCall(c); } }) : null,
      h('button', { class: 'small ghost', text: 'Safety', onclick: function () { S.view = 'safety'; render(); } }));
    var msgs = h('div', { class: 'msgs', id: 'msgs' });
    var ta = h('textarea', { rows: 1, placeholder: 'Message', maxlength: 4000, 'aria-label': 'Message' });
    var file = h('input', { type: 'file', class: 'hidden', 'aria-label': 'Attach a photo or file' });
    var send = h('button', { text: 'Send' }), att = h('button', { class: 'ghost', text: '+', 'aria-label': 'Attach', onclick: function () { file.click(); } });
    async function sendText() { var t = ta.value.trim(); if (!t) return; ta.value = ''; await post({ t: 'text', x: t }); }
    send.addEventListener('click', sendText);
    ta.addEventListener('keydown', function (e) { if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); sendText(); } });
    file.addEventListener('change', async function () { var f = file.files && file.files[0]; file.value = ''; if (f) await sendFile(f); });
    el.appendChild(top); el.appendChild(msgs);
    if (S.msg) el.appendChild(h('p', { class: 'err pad', text: S.msg }));
    el.appendChild(h('p', { class: 'mute pad hidden', id: 'upstat', role: 'status' }));
    el.appendChild(h('div', { class: 'composer' }, att, ta, send, file));
    setTimeout(draw, 0); return el;
  }
  function draw() {
    var box = document.getElementById('msgs'); if (!box) return; var near = box.scrollHeight - box.scrollTop - box.clientHeight < 120; clear(box);
    var lastMine = -1; (S.list || []).forEach(function (m, i) { if (m.from === S.uid) lastMine = i; });
    (S.list || []).forEach(function (m, idx) {
      var me = m.from === S.uid, who = S.cur.names[m.from] || '?';
      if (!m.d.ok) { box.appendChild(h('div', { class: 'msg bad', text: 'A message could not be unlocked.' })); return; }
      var p = m.d.p, body;
      if (p.t === 'big') body = bigBody(m, p);
      else if (p.t === 'file' && IMG_OK.test(p.m)) body = h('img', { src: blobUrl(m.id, p), alt: p.n || 'photo' });
      else if (p.t === 'file') body = saveBtn(p.n, C.unb64(p.d), kb(C.unb64(p.d).length));
      else body = h('div', { text: String(p.x || '') });
      var del = me ? h('button', { class: 'small ghost', text: 'Delete', onclick: function () { if (confirm('Delete this message for everyone?')) removeMsg(m, p); } }) : null;
      box.appendChild(h('div', { class: 'msg' + (me ? ' me' : '') }, me ? null : h('div', { class: 'who', text: who }), body, h('div', { class: 'when' }, h('span', { text: when(m.at) }), del), me && idx === lastMine ? h('div', { class: 'seen', text: seenText(m) }) : null));
    });
    if (near || !S.drew) box.scrollTop = box.scrollHeight; S.drew = true;
  }
  // "Sent", "Seen" for a one-to-one chat, "Seen by 2 of 3" in a group.
  function seenText(m) {
    if (!m.at) return 'Sending…';
    var others = S.cur.members.filter(function (u) { return u !== S.uid; }), seen = others.filter(function (u) { return sm((S.cur.seen || {})[u]) >= ms(m.at); });
    if (others.length === 1) return seen.length ? 'Seen' : 'Sent';
    return seen.length ? 'Seen by ' + seen.length + ' of ' + others.length : 'Sent';
  }
  function saveBtn(name, bytes, size) {
    return h('button', { class: 'small ghost', text: 'Download ' + String(name || 'file').slice(0, 60) + ' (' + size + ')', onclick: function () {
      var a = document.createElement('a'); a.href = URL.createObjectURL(new Blob([bytes], { type: 'application/octet-stream' })); a.download = String(name || 'file').replace(/[^\w.\- ]/g, '_').slice(0, 80); a.click(); setTimeout(function () { URL.revokeObjectURL(a.href); }, 5000); } });
  }
  // Big files are stored as several locked pieces. They are fetched only when you tap, so opening a chat stays fast.
  function bigBody(m, p) {
    var cached = S.big[m.id], isImg = IMG_OK.test(p.m), label = String(p.n || 'file').slice(0, 60) + ' (' + kb(p.s) + ')';
    if (cached && cached.bytes) return isImg ? h('img', { src: bigUrl(m.id, cached.bytes, p.m), alt: p.n || 'photo' }) : saveBtn(p.n, cached.bytes, kb(p.s));
    return h('button', { class: 'small ghost', text: cached && cached.busy ? 'Loading ' + cached.busy + '…' : (isImg ? 'Show photo ' : 'Load ') + label, disabled: !!(cached && cached.busy), onclick: function () { loadBig(m, p); } });
  }
  function bigUrl(id, bytes, mime) { if (!S.urls[id]) S.urls[id] = URL.createObjectURL(new Blob([bytes], { type: mime })); return S.urls[id]; }
  async function loadBig(m, p) {
    var c = S.cur; S.big[m.id] = { busy: '0%' }; draw();
    try {
      var key = await chatKey(c), snap = await db.collection('chats').doc(c.id).collection('files').doc(p.f).collection('parts').orderBy('i').get(), docs = snap.docs;
      if (docs.length !== p.k) throw new Error('This file is incomplete.');
      var out = new Uint8Array(p.s), at = 0;
      for (var i = 0; i < docs.length; i++) {
        var d = docs[i].data(), bytes = await C.openBytes({ iv: d.iv, ct: d.ct }, key, c.id + '|' + p.f + '|' + i);
        if (at + bytes.length > out.length) throw new Error('This file is damaged.'); out.set(bytes, at); at += bytes.length;
        S.big[m.id] = { busy: Math.round((i + 1) / docs.length * 100) + '%' }; draw();
      }
      if (at !== p.s) throw new Error('This file is damaged.');
      S.big[m.id] = { bytes: out };
    } catch (e) { delete S.big[m.id]; S.msg = e.message || nice(e); render(); return; }
    draw();
  }
  async function removeMsg(m, p) {
    var c = S.cur, base = db.collection('chats').doc(c.id);
    try {
      if (p.t === 'big') { var parts = await base.collection('files').doc(p.f).collection('parts').get(); for (var i = 0; i < parts.docs.length; i++) await base.collection('files').doc(p.f).collection('parts').doc(parts.docs[i].id).delete(); }
      await base.collection('messages').doc(m.id).delete();
    } catch (e) { S.msg = nice(e); render(); }
  }
  async function post(payload) {
    var c = S.cur; if (!c) return; S.msg = '';
    try {
      var key = await chatKey(c), box = await C.encJSON(key, payload, c.id);
      if (box.ct.length > 940000) { S.msg = 'That is too large to send.'; render(); return; }
      await db.collection('chats').doc(c.id).collection('messages').add({ from: S.uid, iv: box.iv, ct: box.ct, createdAt: SV() });
      db.collection('chats').doc(c.id).update({ lastAt: SV(), lastBy: S.uid }).catch(function () { /* ordering only */ });
    } catch (e) { S.msg = nice(e); render(); }
  }
  function shrink(file) {
    return new Promise(function (res, rej) {
      var url = URL.createObjectURL(file), img = new Image();
      img.onload = function () {
        URL.revokeObjectURL(url);
        var dim = 2000, q = 0.82, out;
        for (var tries = 0; tries < 8; tries++) {
          var k = Math.min(1, dim / Math.max(img.width, img.height)), cv = document.createElement('canvas'); cv.width = Math.round(img.width * k); cv.height = Math.round(img.height * k);
          cv.getContext('2d').drawImage(img, 0, 0, cv.width, cv.height); out = cv.toDataURL('image/jpeg', q).split(',')[1];
          if (out.length * 0.75 <= PHOTO) return res(C.unb64(out));
          q = Math.max(0.4, q - 0.08); dim = Math.round(dim * 0.82);
        }
        rej(new Error('That photo is too large even after shrinking.'));
      };
      img.onerror = function () { URL.revokeObjectURL(url); rej(new Error('That picture could not be opened.')); };
      img.src = url;
    });
  }
  function upStat(t) { var n = document.getElementById('upstat'); if (!n) return; n.textContent = t || ''; if (t) n.classList.remove('hidden'); else n.classList.add('hidden'); }
  async function sendFile(f) {
    var c = S.cur; if (!c) return; S.msg = '';
    try {
      var isImg = /^image\//.test(f.type) && f.type !== 'image/gif', bytes, name = f.name || 'file', mime = IMG_OK.test(f.type) ? f.type : 'application/octet-stream';
      if (isImg) { upStat('Preparing photo…'); bytes = await shrink(f); name = name.replace(/\.\w+$/, '') + '.jpg'; mime = 'image/jpeg'; }
      else { if (f.size > MAX_FILE) { upStat(''); S.msg = 'Files can be up to ' + kb(MAX_FILE) + '. Photos are shrunk automatically.'; render(); return; } upStat('Preparing…'); bytes = new Uint8Array(await f.arrayBuffer()); }
      if (bytes.length <= INLINE) { upStat(''); await post({ t: 'file', n: name, m: mime, d: C.b64(bytes) }); return; }
      var key = await chatKey(c), fid = db.collection('chats').doc().id, k = Math.ceil(bytes.length / PART), base = db.collection('chats').doc(c.id).collection('files').doc(fid).collection('parts'), written = [];
      try {
        for (var i = 0; i < k; i++) {
          upStat('Locking and uploading ' + name.slice(0, 30) + ': ' + Math.round(i / k * 100) + '%');
          var box = await C.sealBytes(bytes.subarray(i * PART, Math.min(bytes.length, (i + 1) * PART)), key, c.id + '|' + fid + '|' + i);
          var ref = base.doc(); await ref.set({ from: S.uid, i: i, iv: box.iv, ct: box.ct, createdAt: SV() }); written.push(ref);
        }
      } catch (e) { for (var w = 0; w < written.length; w++) { try { await written[w].delete(); } catch (e2) { /* best effort */ } } throw e; }
      upStat(''); await post({ t: 'big', n: name, m: mime, s: bytes.length, f: fid, k: k });
    } catch (e) { upStat(''); S.msg = e.message || nice(e); render(); }
  }

  // ---------- video calls (one to one) ----------
  async function getIce() {
    if (S.ice && Date.now() - S.ice.at < 25 * 60000) return S.ice.list;
    var list = null;
    if (cfg.turnUrl) {
      try { var tok = await auth.currentUser.getIdToken(), r = await fetch(String(cfg.turnUrl).replace(/\/+$/, '') + '/ice', { method: 'POST', headers: { 'Authorization': 'Bearer ' + tok } }); if (r.ok) list = (await r.json()).iceServers; } catch (e) { /* STUN only */ }
    }
    S.ice = { at: Date.now(), list: list || window.VeilCall.STUN }; return S.ice.list;
  }
  function media(facing) { return navigator.mediaDevices.getUserMedia({ audio: { echoCancellation: true, noiseSuppression: true }, video: { facingMode: facing || 'user', width: { ideal: 640 }, height: { ideal: 480 } } }); }
  function ring(on) {
    clearInterval(S.ringT); if (!on) return;
    var buzz = function () { try { if (navigator.vibrate) navigator.vibrate([300, 150, 300]); } catch (e) { /* ignore */ } try { var AC = window.AudioContext || window.webkitAudioContext, cx = new AC(), o = cx.createOscillator(), g = cx.createGain(); o.frequency.value = 660; g.gain.value = 0.08; o.connect(g); g.connect(cx.destination); o.start(); o.stop(cx.currentTime + 0.25); setTimeout(function () { try { cx.close(); } catch (e) { /* ignore */ } }, 600); } catch (e) { /* silent */ } };
    buzz(); S.ringT = setInterval(buzz, 2200);
  }
  function callOverlay(title) {
    var rv = h('video', { class: 'rv', autoplay: true, playsinline: true }), lv = h('video', { class: 'lv', autoplay: true, muted: true, playsinline: true }), st = h('div', { class: 'cstat', role: 'status', text: '' });
    lv.muted = true; var bar = h('div', { class: 'cbar' });
    var ov = h('div', { class: 'callov', role: 'dialog', 'aria-label': 'Video call' }, rv, lv, h('div', { class: 'ctitle', text: title }), st, bar);
    document.body.appendChild(ov); return { ov: ov, rv: rv, lv: lv, st: st, bar: bar };
  }
  function setBar(ui, btns) { clear(ui.bar); btns.forEach(function (b) { ui.bar.appendChild(h('button', { class: b[2] || '', text: b[0], onclick: b[1] })); }); }
  function endUI(reason, name) {
    ring(false); var s = S.call; S.call = null; if (s && s.ui) s.ui.ov.remove(); if (s && s.wake) { try { s.wake.release(); } catch (e) { /* ignore */ } } if (s && s.tick) clearInterval(s.tick);
    document.title = (unreadCount() ? '(' + unreadCount() + ') ' : '') + 'Veil';
    var msg = { 'declined': name + ' declined the call.', 'missed': 'Missed call from ' + name + '.', 'remote-hangup': 'Call ended.', 'failed': 'The call could not connect. Both phones need a working internet connection.', 'lost': 'The connection was lost.', 'error': 'The call stopped because of an error.' }[reason];
    if (msg) { S.msg = msg; render(); }
  }
  function wireCall(ctrl, name, ui, extra) {
    var mic = true, cam = true, facing = 'user';
    var controls = function () {
      setBar(ui, [[mic ? 'Mute' : 'Unmute', function () { mic = !mic; ctrl.setMic(mic); controls(); }, 'ghost'], [cam ? 'Camera off' : 'Camera on', function () { cam = !cam; ctrl.setCam(cam); controls(); }, 'ghost'],
        ['Flip', async function () { try { facing = facing === 'user' ? 'environment' : 'user'; var s = await media(facing); var vt = s.getVideoTracks()[0]; s.getAudioTracks().forEach(function (t) { t.stop(); }); await ctrl.replaceVideo(vt); } catch (e) { S.msg = 'Could not switch the camera.'; } }, 'ghost'],
        ['Hang up', function () { ctrl.hangup(); }, 'bad']]);
    };
    return { controls: controls };
  }
  async function startCall(c) {
    if (S.call) return; S.msg = ''; S.call = { c: c };
    var other = c.members.filter(function (u) { return u !== S.uid; })[0], name = c.names[other] || 'them', stream;
    try { stream = await media('user'); } catch (e) { S.call = null; S.msg = (e && e.name === 'NotAllowedError') ? 'Allow the camera and microphone for this site to make calls.' : 'No camera or microphone was found.'; render(); return; }
    var ui = callOverlay('Call with ' + name); ui.lv.srcObject = stream; S.call.ui = ui;
    try { if (navigator.wakeLock) S.call.wake = await navigator.wakeLock.request('screen'); } catch (e) { /* optional */ }
    var ice = await getIce(), key = await chatKey(c), w;
    var ctrl = window.VeilCall.create({ C: C, db: db, SV: SV, uid: S.uid, chatId: c.id, keyRaw: key, iceServers: ice, role: 'caller',
      onRemote: function (st) { ui.rv.srcObject = st; ui.rv.play().catch(function () { /* user can tap */ }); },
      onState: function (st, info) {
        if (st === 'calling') ui.st.textContent = 'Calling ' + name + '… (they need Veil open)';
        else if (st === 'connecting') ui.st.textContent = 'Connecting…';
        else if (st === 'connected') { var t0 = Date.now(); ui.st.textContent = 'Connected'; S.call.tick = setInterval(function () { var s = Math.floor((Date.now() - t0) / 1000); ui.st.textContent = Math.floor(s / 60) + ':' + String(s % 60).padStart(2, '0'); }, 1000); }
        else if (st === 'ended') endUI(info.reason === 'hung-up' ? null : info.reason, name);
      } });
    S.call.ctrl = ctrl; w = wireCall(ctrl, name, ui); w.controls();
    try { await ctrl.start(stream); } catch (e) { stream.getTracks().forEach(function (t) { t.stop(); }); endUI('error', name); }
  }
  function watchCalls() {
    S.chats.forEach(function (c) {
      if (c.members.length !== 2 || S.cw[c.id] || !window.VeilCall) return;
      S.cw[c.id] = db.collection('chats').doc(c.id).collection('calls').orderBy('createdAt', 'desc').limit(1).onSnapshot(function (snap) {
        var d = snap.docs[0]; if (!d) return; var m = d.data();
        if (m.from === S.uid || !m.createdAt || S.seenCalls[d.id] || S.call) return;
        if (Date.now() - m.createdAt.toMillis() > 60000) return;
        S.seenCalls[d.id] = 1; incoming(c, d.id, m.from);
      }, function () { /* calls just will not ring */ });
    });
  }
  async function incoming(c, callId, from) {
    var name = c.names[from] || 'Someone', key; try { key = await chatKey(c); } catch (e) { return; }
    S.call = { c: c }; var ui = null;
    var ctrl = window.VeilCall.create({ C: C, db: db, SV: SV, uid: S.uid, chatId: c.id, keyRaw: key, callId: callId, role: 'callee',
      onRemote: function (st) { if (ui) { ui.rv.srcObject = st; ui.rv.play().catch(function () { /* user can tap */ }); } },
      onState: function (st, info) {
        if (st === 'ringing') {
          ui = callOverlay(name + ' is calling'); S.call.ui = ui; ring(true); document.title = 'Incoming call · Veil'; ui.st.textContent = 'Video call';
          setBar(ui, [['Accept', async function () {
            ring(false); var stream; try { stream = await media('user'); } catch (e) { ctrl.hangup(true); S.msg = 'Allow the camera and microphone to answer calls.'; return; }
            ui.lv.srcObject = stream; try { if (navigator.wakeLock) S.call.wake = await navigator.wakeLock.request('screen'); } catch (e) { /* optional */ }
            ctrl.setIce(await getIce()); setBar(ui, []); wireCall(ctrl, name, ui).controls(); await ctrl.accept(stream);
          }, ''], ['Decline', function () { ctrl.hangup(true); }, 'bad']]);
        } else if (st === 'connecting') { ring(false); if (ui) ui.st.textContent = 'Connecting…'; }
        else if (st === 'connected') { var t0 = Date.now(); ui.st.textContent = 'Connected'; S.call.tick = setInterval(function () { var s = Math.floor((Date.now() - t0) / 1000); ui.st.textContent = Math.floor(s / 60) + ':' + String(s % 60).padStart(2, '0'); }, 1000); }
        else if (st === 'ended') endUI(/hung-up|declined-by-me/.test(info.reason) ? null : info.reason, name);
      } });
    S.call.ctrl = ctrl; ctrl.watch();
    setTimeout(function () { if (S.call && S.call.ctrl === ctrl && !S.call.ui) ctrl.drop(); }, 4000);   // nothing ringing: it was already over
  }

  function viewSafety() {
    var c = S.cur, box = h('div', { class: 'pad' }, h('p', { class: 'mute', text: 'Compare each code below with the same code on that person\'s phone, in person or on a call. If they match, nobody has swapped keys in the middle. If one is different, do not trust this chat.' }));
    c.members.forEach(function (u) {
      var name = c.names[u], code = h('p', { class: 'code', text: '…' });
      box.appendChild(h('div', { class: 'card' }, h('b', { text: u === S.uid ? name + ' (you)' : name }), code));
      (u === S.uid ? Promise.resolve(S.pub) : db.collection('usernames').doc(name).get().then(function (d) { return d.exists ? d.data().pub : null; })).then(function (pub) { return pub ? C.fingerprint(pub) : 'not found'; }).then(function (f) { code.textContent = f; }).catch(function () { code.textContent = 'could not load'; });
    });
    return h('div', {}, h('div', { class: 'top' }, h('button', { class: 'small ghost', text: 'Back', onclick: function () { S.view = 'chat'; render(); } }), h('div', { class: 'grow', text: 'Safety codes' })), box);
  }

  // ---------- start ----------
  S.view = 'auth'; render();
  auth.onAuthStateChanged(async function (u) {
    if (!u || S.uid || S.signing) return;
    var saved = await idbGet();
    if (saved && saved.uid === u.uid && saved.priv) enter(saved.uid, saved.name, saved.pub, saved.priv); else auth.signOut();
  });
})();
