/* =========================================================
   京町亭 パスワード保管庫
   - 一覧は合言葉から作った鍵（PBKDF2-SHA256 60万回）で AES-256-GCM 暗号化
   - 公開サイトには暗号化済みの vault.json だけを置く
   - 合言葉と復号した一覧は、この画面を開いている間だけメモリに保持
   ========================================================= */
(function () {
  'use strict';

  var VAULT_URL = 'vault.json';
  var UPLOAD_URL = 'https://github.com/kyon41chi10-wq/kyomachitei/upload/main';
  var PENDING_KEY = 'kyomachitei-vault-pending';
  var ITER = 600000;
  var MIN_LEN = 12;
  var AUTO_LOCK_MS = 5 * 60 * 1000;

  var enc = new TextEncoder();
  var dec = new TextDecoder();

  /* ---------- 暗号化まわり ---------- */
  function toB64(buf) {
    var bytes = new Uint8Array(buf), s = '';
    for (var i = 0; i < bytes.length; i += 0x8000) {
      s += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
    }
    return btoa(s);
  }
  function fromB64(s) {
    var bin = atob(s), out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }
  function deriveKey(pass, salt, iter) {
    return crypto.subtle.importKey('raw', enc.encode(pass), 'PBKDF2', false, ['deriveKey']).then(function (base) {
      return crypto.subtle.deriveKey(
        { name: 'PBKDF2', hash: 'SHA-256', salt: salt, iterations: iter },
        base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
    });
  }
  function sealEntries(entries, key, salt, iter) {
    var iv = crypto.getRandomValues(new Uint8Array(12));
    return crypto.subtle.encrypt({ name: 'AES-GCM', iv: iv }, key, enc.encode(JSON.stringify({ entries: entries })))
      .then(function (ct) {
        return { v: 1, kdf: 'PBKDF2-SHA256', iter: iter, cipher: 'AES-256-GCM',
                 salt: toB64(salt), iv: toB64(iv), data: toB64(ct), updated: new Date().toISOString() };
      });
  }
  function openVault(vault, pass) {
    var salt = fromB64(vault.salt);
    return deriveKey(pass, salt, vault.iter).then(function (key) {
      return crypto.subtle.decrypt({ name: 'AES-GCM', iv: fromB64(vault.iv) }, key, fromB64(vault.data))
        .then(function (pt) {
          return { key: key, salt: salt, iter: vault.iter, entries: JSON.parse(dec.decode(pt)).entries || [] };
        });
    });
  }
  window.KyoVaultCrypto = { deriveKey: deriveKey, sealEntries: sealEntries, openVault: openVault };

  /* ---------- 状態 ---------- */
  var dlg = document.getElementById('vault');
  if (!dlg) return;
  var $ = function (sel) { return dlg.querySelector(sel); };
  var vault = null;          // 暗号化済みデータ（公開版 or 未アップロード版）
  var vaultIsPending = false;
  var session = null;        // { key, salt, iter, entries } 開いている間だけ
  var dirty = false;
  var editingId = null;
  var failCount = 0;
  var lockTimer = null;

  function show(view) {
    dlg.querySelectorAll('[data-view]').forEach(function (el) { el.hidden = el.getAttribute('data-view') !== view; });
    var first = dlg.querySelector('[data-view="' + view + '"] [data-autofocus]');
    if (first) setTimeout(function () { first.focus(); }, 30);
  }
  function msg(sel, text) { var el = $(sel); el.textContent = text || ''; el.hidden = !text; }

  function readPending() {
    try { var p = JSON.parse(localStorage.getItem(PENDING_KEY)); return p && p.data ? p : null; } catch (e) { return null; }
  }

  function loadVault() {
    show('loading');
    return fetch(VAULT_URL + '?t=' + Date.now(), { cache: 'no-store' })
      .then(function (r) { return r.ok ? r.json() : null; })
      .catch(function () { return null; })
      .then(function (server) {
        var pending = readPending();
        if (pending && server && server.updated >= pending.updated) {
          localStorage.removeItem(PENDING_KEY); pending = null;   // 公開版に反映済み
        }
        vault = pending || server;
        vaultIsPending = !!pending;
        if (!vault) { show('setup'); return; }
        msg('.v-unlock-error', '');
        $('.v-pending-note').hidden = !vaultIsPending;
        show('unlock');
      });
  }

  /* ---------- 自動ロック ---------- */
  function touch() {
    clearTimeout(lockTimer);
    if (session) lockTimer = setTimeout(function () { lock(); if (dlg.open) loadVault(); }, AUTO_LOCK_MS);
  }
  function lock() {
    session = null; dirty = false; editingId = null;
    clearTimeout(lockTimer);
    $('.v-list').innerHTML = '';
    dlg.querySelectorAll('input, textarea').forEach(function (el) { el.value = ''; });
  }

  /* ---------- 一覧表示 ---------- */
  var EYE = '<svg viewBox="0 0 24 24"><path d="M2.5 12s3.5-6.5 9.5-6.5 9.5 6.5 9.5 6.5-3.5 6.5-9.5 6.5S2.5 12 2.5 12z"/><circle cx="12" cy="12" r="3"/></svg>';
  var COPY = '<svg viewBox="0 0 24 24"><rect x="8.5" y="8.5" width="11.5" height="11.5" rx="2"/><path d="M15.5 8.5V6a2 2 0 00-2-2H6a2 2 0 00-2 2v7.5a2 2 0 002 2h2.5"/></svg>';

  function el(tag, cls, text) {
    var e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text != null) e.textContent = text;
    return e;
  }
  function iconBtn(svg, label, onClick) {
    var b = el('button', 'v-icon-btn'); b.type = 'button'; b.innerHTML = svg;
    b.setAttribute('aria-label', label); b.title = label;
    b.addEventListener('click', onClick); return b;
  }
  function copyText(text, btn) {
    var done = function () { btn.classList.add('is-done'); setTimeout(function () { btn.classList.remove('is-done'); }, 1200); };
    if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(text).then(done, function () {});
  }

  function renderList() {
    var list = $('.v-list'); list.innerHTML = '';
    var q = ($('.v-search').value || '').trim().toLowerCase();
    var items = session.entries.slice().sort(function (a, b) { return a.service.localeCompare(b.service, 'ja'); })
      .filter(function (it) { return !q || (it.service + ' ' + (it.user || '') + ' ' + (it.note || '')).toLowerCase().indexOf(q) >= 0; });
    $('.v-count').textContent = session.entries.length + '件';
    $('.v-empty').hidden = items.length > 0;
    $('.v-empty').textContent = session.entries.length ? '該当するものがありません' : 'まだ登録がありません。「追加」から登録してください。';

    items.forEach(function (it) {
      var li = el('li', 'v-item');
      var head = el('div', 'v-item-head');
      head.appendChild(el('span', 'v-item-name', it.service));
      var edit = el('button', 'v-link-btn', '編集'); edit.type = 'button';
      edit.addEventListener('click', function () { openEditor(it.id); });
      head.appendChild(edit);
      li.appendChild(head);

      if (it.user) {
        var r1 = el('div', 'v-row');
        r1.appendChild(el('span', 'v-label', 'ID'));
        r1.appendChild(el('span', 'v-value', it.user));
        var c1 = iconBtn(COPY, 'IDをコピー', function () { copyText(it.user, c1); });
        r1.appendChild(c1);
        li.appendChild(r1);
      }
      var r2 = el('div', 'v-row');
      r2.appendChild(el('span', 'v-label', 'PW'));
      var pv = el('span', 'v-value v-secret', '••••••••');
      r2.appendChild(pv);
      var shown = false;
      var eye = iconBtn(EYE, 'パスワードを表示', function () {
        shown = !shown; pv.textContent = shown ? it.pass : '••••••••';
        eye.setAttribute('aria-label', shown ? 'パスワードを隠す' : 'パスワードを表示');
        eye.classList.toggle('is-on', shown);
      });
      r2.appendChild(eye);
      var c2 = iconBtn(COPY, 'パスワードをコピー', function () { copyText(it.pass, c2); });
      r2.appendChild(c2);
      li.appendChild(r2);

      if (it.url) {
        var r3 = el('div', 'v-row');
        r3.appendChild(el('span', 'v-label', 'URL'));
        var a = el('a', 'v-value v-url', it.url);
        if (/^https?:\/\//i.test(it.url)) { a.href = it.url; a.target = '_blank'; a.rel = 'noopener noreferrer'; }
        r3.appendChild(a);
        li.appendChild(r3);
      }
      if (it.note) li.appendChild(el('p', 'v-note', it.note));
      list.appendChild(li);
    });
    $('.v-dirty').hidden = !(dirty || vaultIsPending);
  }

  /* ---------- 追加・編集 ---------- */
  function openEditor(id) {
    editingId = id || null;
    var it = id ? session.entries.find(function (e) { return e.id === id; }) : {};
    $('.v-edit-title').textContent = id ? '編集' : '追加';
    $('#v-f-service').value = it.service || '';
    $('#v-f-user').value = it.user || '';
    $('#v-f-pass').value = it.pass || '';
    $('#v-f-pass').type = 'password';
    $('#v-f-url').value = it.url || '';
    $('#v-f-note').value = it.note || '';
    $('.v-delete').hidden = !id;
    msg('.v-edit-error', '');
    show('edit');
  }

  /* ---------- 保存（暗号化してファイルを作る） ---------- */
  function persistPending() {
    return sealEntries(session.entries, session.key, session.salt, session.iter).then(function (sealed) {
      vault = sealed; vaultIsPending = true;
      try { localStorage.setItem(PENDING_KEY, JSON.stringify(sealed)); } catch (e) {}
      return sealed;
    });
  }
  function downloadVault() {
    var blob = new Blob([JSON.stringify(vault, null, 2)], { type: 'application/json' });
    var a = document.createElement('a');
    a.href = URL.createObjectURL(blob); a.download = 'vault.json';
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(function () { URL.revokeObjectURL(a.href); }, 2000);
  }

  /* ---------- イベント ---------- */
  document.getElementById('vaultBtn').addEventListener('click', function () {
    lock();
    if (typeof dlg.showModal === 'function') dlg.showModal(); else dlg.setAttribute('open', '');
    loadVault();
  });
  dlg.addEventListener('close', lock);
  dlg.querySelectorAll('.v-close').forEach(function (b) { b.addEventListener('click', function () { dlg.close(); }); });
  dlg.addEventListener('click', function (e) { if (e.target === dlg) dlg.close(); });
  ['click', 'keydown', 'input'].forEach(function (t) { dlg.addEventListener(t, touch); });

  // 初回設定
  $('.v-setup-form').addEventListener('submit', function (e) {
    e.preventDefault();
    var p1 = $('#v-new1').value, p2 = $('#v-new2').value;
    if (p1.length < MIN_LEN) return msg('.v-setup-error', '合言葉は' + MIN_LEN + '文字以上にしてください。');
    if (p1 !== p2) return msg('.v-setup-error', '確認用の合言葉が一致しません。');
    msg('.v-setup-error', '');
    var btn = $('.v-setup-form button[type=submit]'); btn.disabled = true; btn.textContent = '作成中…';
    var salt = crypto.getRandomValues(new Uint8Array(16));
    deriveKey(p1, salt, ITER).then(function (key) {
      session = { key: key, salt: salt, iter: ITER, entries: [] };
      return persistPending();
    }).then(function () {
      dirty = true; $('#v-new1').value = ''; $('#v-new2').value = '';
      renderList(); show('list'); touch();
    }).finally(function () { btn.disabled = false; btn.textContent = '作成する'; });
  });

  // ロック解除
  $('.v-unlock-form').addEventListener('submit', function (e) {
    e.preventDefault();
    var input = $('#v-pass'), btn = $('.v-unlock-form button[type=submit]');
    if (!input.value) return;
    btn.disabled = true; btn.textContent = '確認中…'; msg('.v-unlock-error', '');
    openVault(vault, input.value).then(function (s) {
      session = s; failCount = 0; dirty = false; input.value = '';
      $('.v-search').value = '';
      renderList(); show('list'); touch();
      btn.disabled = false; btn.textContent = '開く';
    }, function () {
      failCount++; input.value = '';
      msg('.v-unlock-error', '合言葉が違います。');
      var wait = Math.min(30, failCount * 2) * 1000;
      btn.textContent = '少しお待ちください';
      setTimeout(function () { btn.disabled = false; btn.textContent = '開く'; input.focus(); }, wait);
    });
  });

  $('.v-search').addEventListener('input', renderList);
  $('.v-add').addEventListener('click', function () { openEditor(null); });
  $('.v-lock').addEventListener('click', function () { lock(); loadVault(); });
  $('.v-toggle-pass').addEventListener('click', function () {
    var f = $('#v-f-pass'); f.type = f.type === 'password' ? 'text' : 'password';
  });
  $('.v-cancel').addEventListener('click', function () { renderList(); show('list'); });

  $('.v-edit-form').addEventListener('submit', function (e) {
    e.preventDefault();
    var data = {
      service: $('#v-f-service').value.trim(),
      user: $('#v-f-user').value.trim(),
      pass: $('#v-f-pass').value,
      url: $('#v-f-url').value.trim(),
      note: $('#v-f-note').value.trim()
    };
    if (!data.service) return msg('.v-edit-error', 'サービス名を入力してください。');
    if (!data.pass) return msg('.v-edit-error', 'パスワードを入力してください。');
    if (editingId) {
      var it = session.entries.find(function (x) { return x.id === editingId; });
      Object.assign(it, data);
    } else {
      data.id = Date.now().toString(36) + Math.random().toString(36).slice(2, 7);
      session.entries.push(data);
    }
    dirty = true;
    persistPending().then(function () { renderList(); show('list'); });
  });

  $('.v-delete').addEventListener('click', function () {
    var it = session.entries.find(function (x) { return x.id === editingId; });
    if (!it || !confirm('「' + it.service + '」を削除しますか？')) return;
    session.entries = session.entries.filter(function (x) { return x.id !== editingId; });
    dirty = true;
    persistPending().then(function () { renderList(); show('list'); });
  });

  $('.v-publish').addEventListener('click', function () { downloadVault(); show('publish'); });
  $('.v-publish-back').addEventListener('click', function () { renderList(); show('list'); });
  $('.v-upload-link').href = UPLOAD_URL;
})();
