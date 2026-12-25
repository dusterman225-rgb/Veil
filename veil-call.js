// One-to-one video call between two phones (WebRTC). The video and sound go straight between the phones, locked by the browser.
// The "hello, here is how to reach me" messages are passed through the database, locked with the chat's own key, so only the
// two people in the chat can start or answer a call.
(function (root) {
  'use strict';
  var STUN = [{ urls: 'stun:stun.cloudflare.com:3478' }];

  function create(o) {
    var C = o.C, db = o.db, SV = o.SV, uid = o.uid, chatId = o.chatId, key = o.keyRaw, callId = o.callId, local = null;
    var ice = (o.iceServers && o.iceServers.length) ? o.iceServers : STUN;
    var pc = null, callRef = null, unsub = null, queue = [], pendingOffer = null, ended = false, seen = {}, chain = Promise.resolve(), timer = null, lostT = null, remote = new MediaStream(), role = o.role, ringed = false;

    function aad() { return chatId + '|call|' + callId; }
    function state(s, info) { if (ended && s !== 'ended') return; if (s === 'ended') { if (ended) return; ended = true; } if (o.onState) o.onState(s, info || {}); }
    async function send(obj) { var b = await C.encJSON(key, obj, aad()); await callRef.collection('sig').add({ from: uid, iv: b.iv, ct: b.ct, createdAt: SV() }); }
    function finish(reason) {
      if (ended) return; clearTimeout(timer); clearTimeout(lostT); if (unsub) { unsub(); unsub = null; }
      try { if (pc) pc.close(); } catch (e) { /* closed */ } pc = null;
      try { if (local) local.getTracks().forEach(function (t) { t.stop(); }); } catch (e) { /* stopped */ }
      state('ended', { reason: reason });
    }
    function mkPc() {
      pc = new RTCPeerConnection({ iceServers: ice });
      local.getTracks().forEach(function (t) { pc.addTrack(t, local); });
      pc.ontrack = function (e) { remote.addTrack(e.track); if (o.onRemote) o.onRemote(remote); };
      pc.onicecandidate = function (e) { if (e.candidate) send({ t: 'ice', c: e.candidate.toJSON() }).catch(function () { /* the next candidate may still work */ }); };
      pc.onconnectionstatechange = function () {
        var s = pc && pc.connectionState;
        if (s === 'connected') { clearTimeout(timer); clearTimeout(lostT); state('connected'); }
        else if (s === 'failed') finish('failed');
        else if (s === 'disconnected') { clearTimeout(lostT); lostT = setTimeout(function () { if (pc && pc.connectionState !== 'connected') finish('lost'); }, 8000); }
      };
    }
    async function drain() { var q = queue; queue = []; for (var i = 0; i < q.length; i++) { try { await pc.addIceCandidate(q[i]); } catch (e) { /* stale candidate */ } } }
    async function handle(d) {
      var m = d.data(); if (m.from === uid || seen[d.id] || ended) return; seen[d.id] = 1; var p;
      try { p = await C.decJSON(key, { iv: m.iv, ct: m.ct }, aad()); } catch (e) { return; }   // not locked with this chat's key: ignore it
      if (p.t === 'offer' && role === 'callee') {
        pendingOffer = p.sdp;
        if (pc) { await applyOffer(); } else if (!ringed) { ringed = true; state('ringing'); }
      } else if (p.t === 'answer' && role === 'caller' && pc) {
        await pc.setRemoteDescription({ type: 'answer', sdp: p.sdp }); await drain(); state('connecting');
      } else if (p.t === 'ice' && p.c) {
        if (pc && pc.remoteDescription) { try { await pc.addIceCandidate(p.c); } catch (e) { /* stale candidate */ } } else queue.push(p.c);
      } else if (p.t === 'hangup') finish(role === 'callee' && !pc ? 'missed' : 'remote-hangup');
      else if (p.t === 'decline') finish('declined');
    }
    async function applyOffer() {
      await pc.setRemoteDescription({ type: 'offer', sdp: pendingOffer }); await drain();
      var a = await pc.createAnswer(); await pc.setLocalDescription(a); await send({ t: 'answer', sdp: a.sdp }); state('connecting');
    }
    function listen() {
      unsub = callRef.collection('sig').orderBy('createdAt').onSnapshot(function (snap) {
        var docs = snap.docs;
        chain = chain.then(async function () {
          // Look at everything that arrived together first: a call that was cancelled before we looked must not ring.
          if (role === 'callee' && !pc && !ringed) {
            for (var i = 0; i < docs.length; i++) {
              var m = docs[i].data(); if (m.from === uid) continue;
              try { var q = await C.decJSON(key, { iv: m.iv, ct: m.ct }, aad()); if (q.t === 'hangup' || q.t === 'decline') { finish('missed'); return; } } catch (e) { /* not for us */ }
            }
          }
          for (var j = 0; j < docs.length; j++) { try { await handle(docs[j]); } catch (e) { /* keep going */ } }
        }).catch(function () { /* keep going */ });
      }, function () { finish('error'); });
    }
    var api = {
      get callId() { return callId; },
      drop: function () { finish('dropped'); },
      setIce: function (l) { if (l && l.length) ice = l; },
      // Caller: rings the other person.
      start: async function (stream) {
        local = stream; role = 'caller'; callId = db.collection('chats').doc(chatId).collection('calls').doc().id;
        callRef = db.collection('chats').doc(chatId).collection('calls').doc(callId);
        await callRef.set({ from: uid, k: 'video', createdAt: SV() });
        mkPc(); listen(); state('calling');
        var offer = await pc.createOffer(); await pc.setLocalDescription(offer); await send({ t: 'offer', sdp: offer.sdp });
        timer = setTimeout(function () { api.hangup(); }, 45000);
      },
      // Callee: starts watching a call so it can ring (or find out it was already cancelled).
      watch: function () { role = 'callee'; callRef = db.collection('chats').doc(chatId).collection('calls').doc(callId); listen(); },
      accept: async function (stream) {
        local = stream; mkPc(); state('connecting');
        timer = setTimeout(function () { finish('failed'); }, 30000);
        if (pendingOffer) await applyOffer();
      },
      hangup: function (declined) { if (ended) return; send({ t: declined ? 'decline' : 'hangup' }).catch(function () { /* leaving anyway */ }).then(function () { finish(declined ? 'declined-by-me' : 'hung-up'); }); setTimeout(function () { finish(declined ? 'declined-by-me' : 'hung-up'); }, 1500); },
      setMic: function (on) { if (local) local.getAudioTracks().forEach(function (t) { t.enabled = on; }); },
      setCam: function (on) { if (local) local.getVideoTracks().forEach(function (t) { t.enabled = on; }); },
      replaceVideo: async function (track) {
        if (!pc) return; var s = pc.getSenders().filter(function (x) { return x.track && x.track.kind === 'video'; })[0]; if (!s) return;
        var old = local.getVideoTracks()[0]; await s.replaceTrack(track); if (old) { local.removeTrack(old); old.stop(); } local.addTrack(track);
      }
    };
    return api;
  }
  root.VeilCall = { create: create, STUN: STUN };
})(window);
