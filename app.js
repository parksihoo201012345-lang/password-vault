(function () {
  'use strict';

  /* =========================================================
     상수
     ========================================================= */
  var VAULT_API = '/api/vault';                  // 로컬 서버 파일 저장 (data/vault.enc.json)
  var SETTINGS_KEY = 'myPasswordVault.settings.v1'; // 자동 잠금 설정만 (민감 정보 아님)
  var APP_TAG = 'my-password-vault';
  var VAULT_VERSION = 1;
  var KDF_NAME = 'PBKDF2-SHA256';
  var KDF_ITERATIONS = 250000;                  // PBKDF2-SHA256 250,000회
  var SALT_BYTES = 16;                          // 저장할 때마다 랜덤 salt 16바이트
  var IV_BYTES = 12;                            // 저장할 때마다 랜덤 IV 12바이트
  var CIPHER_NAME = 'AES-GCM-256';
  var AAD_TEXT = 'my-password-vault:v1';
  var DEFAULT_CATEGORIES = [];
  var FALLBACK_CATEGORY = '';
  var MAX_CATEGORY_LENGTH = 16;
  var MAX_CATEGORIES = 24;
  var AUTO_LOCK_CHOICES = [1, 5, 10, 0];        // 0 = 끄기
  var CLIPBOARD_CLEAR_MS = 30000;               // 복사 후 30초 뒤 자동 비우기 시도
  var MAX_BACKUP_BYTES = 5 * 1024 * 1024;
  var GEN_SETS = {
    upper: 'ABCDEFGHIJKLMNOPQRSTUVWXYZ',
    lower: 'abcdefghijklmnopqrstuvwxyz',
    digits: '0123456789',
    symbols: '!@#$%^&*()-_=+[]{}?'
  };

  var encoder = new TextEncoder();
  var decoder = new TextDecoder();
  var AAD_BYTES = encoder.encode(AAD_TEXT);

  /* =========================================================
     상태 (메모리에서만 유지 — 잠금 시 전부 지움)
     ========================================================= */
  var state = {
    screen: 'setup',
    master: null,          // 마스터 비밀번호 (어디에도 저장하지 않음, 잠금 시 삭제)
    entries: [],           // 복호화된 계정 목록 (잠금 시 삭제)
    categories: DEFAULT_CATEGORIES.slice(), // 복호화된 카테고리 목록 (암호문 안에 함께 저장)
    currentBlob: null,
    search: '',
    category: '전체',
    visible: {},           // 카드별 비밀번호 보기 여부
    editingId: null,
    autoLockMinutes: 5,
    lastActivity: Date.now(),
    updateInfo: null,
    appVersion: '',
    updating: false
  };
  var confirmResolver = null;
  var clipboardTimer = null;
  var lastCopied = null;
  var entryPasswordVisible = false;
  var genState = { length: 16, upper: true, lower: true, digits: true, symbols: true };
  var toastTimer = null;
  var editingCategory = null;   // 카테고리 이름 변경 중인 원래 이름

  /* =========================================================
     작은 도우미
     ========================================================= */
  function $(id) { return document.getElementById(id); }

  function el(tag, props, children) {
    var node = document.createElement(tag);
    if (props) {
      Object.keys(props).forEach(function (key) {
        var value = props[key];
        if (value === undefined || value === null) return;
        if (key === 'class') { node.className = value; }
        else if (key === 'text') { node.textContent = value; }
        else if (key === 'dataset') {
          Object.keys(value).forEach(function (d) { node.dataset[d] = value[d]; });
        }
        else if (key === 'disabled' || key === 'checked' || key === 'value' || key === 'type') {
          node[key] = value;
        }
        else { node.setAttribute(key, value); }
      });
    }
    if (children) {
      (Array.isArray(children) ? children : [children]).forEach(function (child) {
        if (child === undefined || child === null) return;
        node.appendChild(typeof child === 'string' ? document.createTextNode(child) : child);
      });
    }
    return node;
  }

  function clamp(n, min, max) { return Math.min(max, Math.max(min, n)); }

  /* =========================================================
     Base64 / 바이트 변환
     ========================================================= */
  function bytesToB64(bytes) {
    var s = '';
    var chunk = 0x8000;
    for (var i = 0; i < bytes.length; i += chunk) {
      s += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
    }
    return btoa(s);
  }

  function b64ToBytes(b64) {
    var bin = atob(b64);
    var out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  function b64LooksValid(b64, expectedBytes) {
    if (typeof b64 !== 'string' || b64.length === 0) return false;
    var bytes;
    try { bytes = b64ToBytes(b64); } catch (e) { return false; }
    if (expectedBytes && bytes.length !== expectedBytes) return false;
    return true;
  }

  /* =========================================================
     암호화 (Web Crypto API)
     - 키 유도 : PBKDF2(SHA-256, 250,000회, 랜덤 salt 16바이트)
     - 암호화   : AES-GCM 256-bit (랜덤 IV 12바이트, 인증 태그 포함)
     - 저장/백업에는 암호문 + salt + iv + iterations 만 들어감
     - 평문(entries·categories)·마스터 비밀번호는 서버로 보내지 않음
     ========================================================= */
  function cryptoAvailable() {
    return !!(window.crypto && window.crypto.subtle && window.TextEncoder && window.TextDecoder);
  }

  function deriveKey(password, saltBytes, iterations) {
    return crypto.subtle.importKey(
      'raw', encoder.encode(password), { name: 'PBKDF2' }, false, ['deriveKey']
    ).then(function (baseKey) {
      return crypto.subtle.deriveKey(
        { name: 'PBKDF2', salt: saltBytes, iterations: iterations, hash: 'SHA-256' },
        baseKey,
        { name: 'AES-GCM', length: 256 },
        false,
        ['encrypt', 'decrypt']
      );
    });
  }

  function encryptVault(entries, categories, password) {
    var salt = crypto.getRandomValues(new Uint8Array(SALT_BYTES));
    var iv = crypto.getRandomValues(new Uint8Array(IV_BYTES));
    var plain = encoder.encode(JSON.stringify({ v: 1, entries: entries, categories: categories }));
    return deriveKey(password, salt, KDF_ITERATIONS).then(function (key) {
      return crypto.subtle.encrypt(
        { name: 'AES-GCM', iv: iv, additionalData: AAD_BYTES, tagLength: 128 },
        key,
        plain
      );
    }).then(function (ctBuf) {
      return {
        app: APP_TAG,
        version: VAULT_VERSION,
        kdf: KDF_NAME,
        iterations: KDF_ITERATIONS,
        salt: bytesToB64(salt),
        cipher: CIPHER_NAME,
        iv: bytesToB64(iv),
        ciphertext: bytesToB64(new Uint8Array(ctBuf))
      };
    });
  }

  function decryptVault(blob, password) {
    var salt = b64ToBytes(blob.salt);
    var iv = b64ToBytes(blob.iv);
    var ct = b64ToBytes(blob.ciphertext);
    return deriveKey(password, salt, blob.iterations).then(function (key) {
      return crypto.subtle.decrypt(
        { name: 'AES-GCM', iv: iv, additionalData: AAD_BYTES, tagLength: 128 },
        key,
        ct
      );
    }).then(function (ptBuf) {
      var data = JSON.parse(decoder.decode(ptBuf));
      if (!data || !Array.isArray(data.entries)) throw new Error('bad payload');
      var cats = sanitizeCategories(data.categories);
      return {
        entries: data.entries.map(function (e) { return sanitizeEntry(e, cats); }),
        categories: cats
      };
    });
  }

  function validateBlob(blob) {
    if (!blob || typeof blob !== 'object') return '백업 파일 내용이 비어 있어요.';
    if (blob.version !== VAULT_VERSION) return '지원하지 않는 백업 파일 버전이에요.';
    if (blob.kdf !== KDF_NAME || blob.cipher !== CIPHER_NAME) return '암호화 방식 정보가 올바르지 않아요.';
    if (!Number.isInteger(blob.iterations) || blob.iterations < 10000 || blob.iterations > 5000000) {
      return '키 설정(iterations) 값이 올바르지 않아요.';
    }
    if (!b64LooksValid(blob.salt, SALT_BYTES)) return 'salt 값이 손상됐어요.';
    if (!b64LooksValid(blob.iv, IV_BYTES)) return 'iv 값이 손상됐어요.';
    if (!b64LooksValid(blob.ciphertext, null)) return '암호문이 손상됐어요.';
    return null;
  }

  function pickCoreBlob(b) {
    return {
      app: APP_TAG,
      version: VAULT_VERSION,
      kdf: KDF_NAME,
      iterations: b.iterations,
      salt: b.salt,
      cipher: CIPHER_NAME,
      iv: b.iv,
      ciphertext: b.ciphertext
    };
  }

  /* =========================================================
     카테고리 · 항목 정리 (복호화된 payload 검증)
     ========================================================= */
  function sanitizeCategories(raw) {
    if (!Array.isArray(raw)) return DEFAULT_CATEGORIES.slice();
    var out = [];
    raw.forEach(function (c) {
      var name = typeof c === 'string' ? c.trim() : '';
      if (!name || name.length > MAX_CATEGORY_LENGTH) return;
      if (name === '전체') return;
      if (out.indexOf(name) !== -1) return;
      out.push(name);
    });
    if (out.length > MAX_CATEGORIES) out = out.slice(0, MAX_CATEGORIES);
    return out;
  }

  function sanitizeEntry(raw, cats) {
    var e = (raw && typeof raw === 'object') ? raw : {};
    var s = function (v) { return typeof v === 'string' ? v : (v === undefined || v === null ? '' : String(v)); };
    var list = Array.isArray(cats) ? cats : DEFAULT_CATEGORIES;
    var cat = list.indexOf(s(e.category)) !== -1 ? s(e.category) : FALLBACK_CATEGORY;
    return {
      id: s(e.id) || newId(),
      name: s(e.name),
      category: cat,
      username: s(e.username),
      password: s(e.password),
      url: s(e.url),
      memo: s(e.memo),
      createdAt: s(e.createdAt),
      updatedAt: s(e.updatedAt)
    };
  }

  /* =========================================================
     로컬 서버 저장소 API (암호문 blob만 주고받음)
     ========================================================= */
  function apiRequest(method, path, body) {
    var opts = { method: method, headers: { 'Accept': 'application/json' }, cache: 'no-store' };
    if (body !== undefined) {
      opts.headers['Content-Type'] = 'application/json';
      opts.body = JSON.stringify(body);
    }
    return fetch(path, opts).then(function (res) {
      return res.text().then(function (text) {
        var data = null;
        try { data = text ? JSON.parse(text) : null; } catch (e) { data = null; }
        return { status: res.status, ok: res.ok, data: data };
      });
    });
  }

  // 결과: null(저장된 저장소 없음) · {ok:true, blob} · {ok:false, error}
  function readStored() {
    return apiRequest('GET', VAULT_API).then(function (res) {
      if (res.status === 204 || res.status === 404) return null; // 아직 저장소 없음
      if (!res.ok) {
        if (res.data && res.data.code === 'corrupt') {
          return { ok: false, error: '저장된 데이터가 손상됐어요. "백업 파일로 열기"로 백업을 불러오거나 "전체 초기화"로 새로 시작해 주세요.' };
        }
        return { ok: false, error: '저장된 저장소 파일을 읽지 못했어요. 잠시 뒤 다시 시도해 주세요.' };
      }
      var blob = res.data;
      var problem = validateBlob(blob);
      if (problem) {
        return { ok: false, error: '저장된 데이터가 손상됐어요(' + problem + '). "백업 파일로 열기"로 백업을 불러오거나 "전체 초기화"로 새로 시작해 주세요.' };
      }
      return { ok: true, blob: blob };
    }, function () {
      return { ok: false, error: '로컬 서버와 연결하지 못했어요. 실행 창(서버)이 켜져 있는지 확인해 주세요.' };
    });
  }

  function writeStored(blob) {
    return apiRequest('PUT', VAULT_API, pickCoreBlob(blob)).then(function (res) {
      if (!res.ok || !res.data || !res.data.ok) {
        throw new Error((res.data && res.data.error) || 'save failed');
      }
      return res.data;
    });
  }

  function deleteStored() {
    return apiRequest('DELETE', VAULT_API).then(function (res) {
      if (!res.ok) throw new Error('delete failed');
      return res.data;
    });
  }

  function saveVault() {
    // 저장할 때마다 새 랜덤 salt(16B) + 새 랜덤 IV(12B)로 전체를 다시 암호화해서 저장
    return encryptVault(state.entries, state.categories, state.master).then(function (blob) {
      return writeStored(blob).then(function () {
        state.currentBlob = blob;
        return blob;
      });
    });
  }

  function loadSettings() {
    try {
      var raw = localStorage.getItem(SETTINGS_KEY);
      if (!raw) return;
      var obj = JSON.parse(raw);
      if (obj && AUTO_LOCK_CHOICES.indexOf(obj.autoLockMinutes) !== -1) {
        state.autoLockMinutes = obj.autoLockMinutes;
      }
    } catch (e) { /* 설정이 없거나 깨졌으면 기본값 사용 */ }
  }

  function saveSettings() {
    try { localStorage.setItem(SETTINGS_KEY, JSON.stringify({ autoLockMinutes: state.autoLockMinutes })); }
    catch (e) { /* 저장 실패는 조용히 무시 */ }
  }

  /* =========================================================
     기본 도구
     ========================================================= */
  function newId() {
    try { if (window.crypto && crypto.randomUUID) return crypto.randomUUID(); } catch (e) { /* 아래 대체 경로 */ }
    var b = crypto.getRandomValues(new Uint8Array(16));
    var out = '';
    for (var i = 0; i < b.length; i++) out += ('0' + b[i].toString(16)).slice(-2);
    return out;
  }

  // 주소 보정: 프로토콜이 없으면 https:// 를 붙이고, http/https 만 허용 (javascript: 등 차단)
  function normalizeUrl(raw) {
    var v = String(raw || '').trim();
    if (!v) return null;
    if (/\s/.test(v)) return null;
    if (!/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(v)) v = 'https://' + v;
    try {
      var u = new URL(v);
      if (u.protocol === 'http:' || u.protocol === 'https:') {
        if (!u.hostname) return null;
        return u.href;
      }
    } catch (e) { /* 잘못된 주소 */ }
    return null;
  }

  function findEntry(id) {
    for (var i = 0; i < state.entries.length; i++) {
      if (state.entries[i].id === id) return state.entries[i];
    }
    return null;
  }

  function dateStamp() {
    var d = new Date();
    function pad(n) { return (n < 10 ? '0' : '') + n; }
    return d.getFullYear() + '-' + pad(d.getMonth() + 1) + '-' + pad(d.getDate());
  }

  function readFileAsText(file) {
    return new Promise(function (resolve, reject) {
      var reader = new FileReader();
      reader.onload = function () { resolve(String(reader.result || '')); };
      reader.onerror = function () { reject(new Error('read error')); };
      reader.readAsText(file, 'utf-8');
    });
  }

  /* =========================================================
     비밀번호 강도
     ========================================================= */
  function passwordStrength(pw) {
    var labels = ['—', '약함', '보통', '강함', '아주 강함'];
    if (!pw) return { level: 0, label: labels[0] };
    var lower = /[a-z]/.test(pw);
    var upper = /[A-Z]/.test(pw);
    var digit = /[0-9]/.test(pw);
    var symbol = /[^a-zA-Z0-9]/.test(pw);
    var classes = (lower ? 1 : 0) + (upper ? 1 : 0) + (digit ? 1 : 0) + (symbol ? 1 : 0);
    var score = 0;
    if (pw.length >= 8) score++;
    if (pw.length >= 12) score++;
    if (pw.length >= 16) score++;
    if (classes >= 2) score++;
    if (classes >= 3) score++;
    if (classes >= 4) score++;
    var unique = {};
    for (var i = 0; i < pw.length; i++) unique[pw.charAt(i)] = true;
    if (Object.keys(unique).length / pw.length >= 0.6) score++;
    var lp = pw.toLowerCase();
    var commonWords = ['password', 'qwerty', 'admin', '123456', 'abc123', '111111', '000000', 'letmein', 'iloveyou', 'welcome'];
    var isCommon = false;
    for (var k = 0; k < commonWords.length; k++) {
      if (lp.indexOf(commonWords[k]) !== -1) isCommon = true;
    }
    if (/0123|1234|2345|3456|4567|5678|6789|abcd|bcde|cdef|qwer|asdf|zxcv/.test(lp)) isCommon = true;
    if (/^(.)\1+$/.test(pw)) isCommon = true;
    if (isCommon) score = Math.min(score, 1);
    var level;
    if (pw.length < 8) level = 1;
    else if (score <= 1) level = 1;
    else if (score <= 3) level = 2;
    else if (score <= 5) level = 3;
    else level = 4;
    return { level: level, label: labels[level] };
  }

  function renderStrength(container, pw) {
    var res = passwordStrength(pw);
    container.setAttribute('data-level', String(res.level));
    var textEl = container.querySelector('.strength-text');
    if (textEl) textEl.textContent = pw ? ('비밀번호 강도: ' + res.label) : '비밀번호 강도: —';
  }

  /* =========================================================
     비밀번호 자동 생성기 (crypto.getRandomValues, 편향 없음)
     ========================================================= */
  function randInt(max) {
    var limit = Math.floor(4294967296 / max) * max;
    var buf = new Uint32Array(1);
    var x;
    do { crypto.getRandomValues(buf); x = buf[0]; } while (x >= limit);
    return x % max;
  }

  function shuffle(arr) {
    for (var i = arr.length - 1; i > 0; i--) {
      var j = randInt(i + 1);
      var t = arr[i]; arr[i] = arr[j]; arr[j] = t;
    }
    return arr;
  }

  function generatePassword(opts) {
    var sets = [];
    if (opts.upper) sets.push(GEN_SETS.upper);
    if (opts.lower) sets.push(GEN_SETS.lower);
    if (opts.digits) sets.push(GEN_SETS.digits);
    if (opts.symbols) sets.push(GEN_SETS.symbols);
    if (sets.length === 0) sets.push(GEN_SETS.lower);
    var length = clamp(parseInt(opts.length, 10) || 16, 8, 32);
    if (length < sets.length) length = sets.length;
    var all = sets.join('');
    var chars = [];
    for (var s = 0; s < sets.length; s++) chars.push(sets[s].charAt(randInt(sets[s].length)));
    while (chars.length < length) chars.push(all.charAt(randInt(all.length)));
    return shuffle(chars).join('');
  }

  function applyGeneratedPassword() {
    var pw = generatePassword(genState);
    $('f-password').value = pw;
    setEntryPwVisible(true);
    clearFieldError($('f-pw-err'));
  }

  function resetGenerator() {
    genState = { length: 16, upper: true, lower: true, digits: true, symbols: true };
    $('gen-length').value = '16';
    $('gen-length-label').textContent = '16자';
    $('gen-upper').checked = true;
    $('gen-lower').checked = true;
    $('gen-digits').checked = true;
    $('gen-symbols').checked = true;
  }

  /* =========================================================
     토스트 / 오류 표시
     ========================================================= */
  function toast(message, type) {
    var t = $('toast');
    t.textContent = message;
    t.className = 'toast show' + (type ? ' ' + type : '');
    if (toastTimer) clearTimeout(toastTimer);
    toastTimer = setTimeout(function () {
      t.className = 'toast' + (type ? ' ' + type : '');
    }, 2800);
  }

  function setFieldError(node, message) {
    node.textContent = message;
    node.classList.remove('hidden');
  }

  function clearFieldError(node) {
    node.textContent = '';
    node.classList.add('hidden');
  }

  function setAlert(node, message, type) {
    if (!message) {
      node.className = 'alert hidden';
      node.textContent = '';
      return;
    }
    node.className = 'alert ' + (type || 'info');
    node.textContent = message;
  }

  function setButtonBusy(btn, busy, busyText, idleText) {
    btn.disabled = busy;
    btn.textContent = busy ? busyText : idleText;
  }

  /* =========================================================
     클립보드
     ========================================================= */
  function copyText(text) {
    if (!text) return Promise.resolve(false);
    return new Promise(function (resolve) {
      function fallbackCopy() {
        try {
          var ta = document.createElement('textarea');
          ta.value = text;
          ta.setAttribute('readonly', '');
          ta.style.position = 'fixed';
          ta.style.top = '-1000px';
          ta.style.left = '-1000px';
          ta.style.opacity = '0';
          document.body.appendChild(ta);
          ta.focus();
          ta.select();
          try { ta.setSelectionRange(0, text.length); } catch (e) { /* 무시 */ }
          var ok = false;
          try { ok = document.execCommand('copy'); } catch (e) { ok = false; }
          document.body.removeChild(ta);
          resolve(ok);
        } catch (e) { resolve(false); }
      }
      try {
        if (navigator.clipboard && navigator.clipboard.writeText && window.isSecureContext) {
          navigator.clipboard.writeText(text).then(function () { resolve(true); }, function () { fallbackCopy(); });
          return;
        }
      } catch (e) { /* 아래 대체 경로 */ }
      fallbackCopy();
    });
  }

  function scheduleClipboardClear(text) {
    lastCopied = text;
    if (clipboardTimer) clearTimeout(clipboardTimer);
    clipboardTimer = setTimeout(attemptClipboardClear, CLIPBOARD_CLEAR_MS);
  }

  function attemptClipboardClear() {
    clipboardTimer = null;
    var wasCopied = lastCopied;
    lastCopied = null;
    if (!wasCopied) return;
    try {
      if (!navigator.clipboard || !navigator.clipboard.writeText) return;
      if (navigator.permissions && navigator.permissions.query) {
        navigator.permissions.query({ name: 'clipboard-read' }).then(function (status) {
          if (status.state === 'granted' && navigator.clipboard.readText) {
            return navigator.clipboard.readText().then(function (cur) {
              if (cur === wasCopied) return navigator.clipboard.writeText('');
            });
          }
          if (document.hasFocus()) return navigator.clipboard.writeText('');
        }).catch(function () { /* 미지원 브라우저에서는 조용히 무시 */ });
      } else if (document.hasFocus()) {
        navigator.clipboard.writeText('').catch(function () { /* 조용히 무시 */ });
      }
    } catch (e) { /* 미지원 브라우저에서는 조용히 무시 */ }
  }

  function copyWithFeedback(btn, text, sensitive) {
    copyText(text).then(function (ok) {
      if (!ok) {
        toast('복사에 실패했어요. 값을 직접 선택해서 복사해 주세요.', 'error');
        return;
      }
      if (sensitive) scheduleClipboardClear(text);
      var oldText = btn.textContent;
      btn.textContent = '복사됨 ✓';
      btn.classList.add('copied');
      setTimeout(function () {
        if (btn.isConnected) {
          btn.textContent = oldText;
          btn.classList.remove('copied');
        }
      }, 1500);
      toast(sensitive ? '복사했어요 ✓ (30초 뒤 클립보드에서 지우려고 해요)' : '복사했어요 ✓');
    });
  }

  /* =========================================================
     모달 / 확인 창
     ========================================================= */
  function showModal(id) { $(id).classList.remove('hidden'); }
  function hideModal(id) { $(id).classList.add('hidden'); }
  function isOpen(id) { return !$(id).classList.contains('hidden'); }

  function askConfirm(opts) {
    return new Promise(function (resolve) {
      confirmResolver = resolve;
      $('confirm-title').textContent = opts.title || '확인';
      $('confirm-message').textContent = opts.message || '';
      $('confirm-ok').textContent = opts.confirmText || '확인';
      $('confirm-cancel').textContent = opts.cancelText || '취소';
      $('confirm-ok').className = 'btn ' + (opts.danger ? 'btn-danger' : 'btn-primary');
      showModal('modal-confirm');
      $('confirm-cancel').focus();
    });
  }

  function settleConfirm(result) {
    hideModal('modal-confirm');
    var resolver = confirmResolver;
    confirmResolver = null;
    if (resolver) resolver(result);
  }

  function closeAllModals() {
    ['modal-entry', 'modal-settings', 'modal-changepw', 'modal-category', 'modal-confirm'].forEach(hideModal);
    if (confirmResolver) {
      var resolver = confirmResolver;
      confirmResolver = null;
      resolver(false);
    }
    state.editingId = null;
    editingCategory = null;
    resetEntryForm();
    resetChangePwForm();
  }

  /* =========================================================
     화면 전환 / 잠금
     ========================================================= */
  function showScreen(name) {
    state.screen = name;
    ['setup', 'unlock', 'main'].forEach(function (n) {
      $('screen-' + n).classList.toggle('hidden', n !== name);
    });
    try { window.scrollTo(0, 0); } catch (e) { /* 무시 */ }
  }

  function setUnlockMessage(text, type) {
    setAlert($('unlock-msg'), text, type);
  }

  function lock(message) {
    // 메모리에 있던 민감 정보를 전부 지움
    state.master = null;
    state.entries = [];
    state.categories = DEFAULT_CATEGORIES.slice();
    state.visible = {};
    state.search = '';
    state.category = '전체';
    state.editingId = null;
    state.currentBlob = null;
    state.lastActivity = Date.now();
    closeAllModals();
    $('entry-list').textContent = '';
    $('chips').textContent = '';
    $('search-input').value = '';
    $('unlock-pw').value = '';
    setUnlockMessage(message || '', message ? 'info' : '');
    showScreen('unlock');
    $('unlock-pw').focus();
  }

  function enterMain() {
    state.search = '';
    state.category = '전체';
    state.visible = {};
    state.lastActivity = Date.now();
    $('search-input').value = '';
    showScreen('main');
    renderAll();
  }

  /* =========================================================
     메인 화면 렌더링
     ========================================================= */
  function renderAll() {
    renderChips();
    renderList();
  }

  function categoryColorClass(name) {
    if (!name) return 'cat-7';
    var i = state.categories.indexOf(name);
    if (i < 0) i = 0;
    return 'cat-' + (i % 8);   // v1.1.0: 북유럽 팔레트 8색 순환
  }

  // v1.1.0: 사이트명 첫 글자 컬러 뱃지 — 북유럽 팔레트 8색을 이름마다 안정적으로 배정
  var LETTER_PALETTE_SIZE = 8;
  function letterColorClass(name) {
    var s = String(name || '').trim();
    if (!s) return 'lb-0';
    var sum = 0;
    for (var i = 0; i < s.length; i++) sum = (sum * 31 + s.charCodeAt(i)) >>> 0;
    return 'lb-' + (sum % LETTER_PALETTE_SIZE);
  }
  function letterOf(name) {
    var s = String(name || '').trim();
    if (!s) return '?';
    var ch = s.charAt(0);
    return /[a-z]/i.test(ch) ? ch.toUpperCase() : ch;
  }

  function renderChips() {
    var wrap = $('chips');
    wrap.textContent = '';
    var cats = ['전체'].concat(state.categories);
    cats.forEach(function (cat) {
      var count = 0;
      for (var i = 0; i < state.entries.length; i++) {
        if (cat === '전체' || state.entries[i].category === cat) count++;
      }
      var btn = el('button', {
        class: 'chip' + (state.category === cat ? ' active' : ''),
        type: 'button',
        role: 'tab',
        'aria-selected': state.category === cat ? 'true' : 'false',
        dataset: { category: cat }
      });
      btn.appendChild(el('span', { text: cat }));
      btn.appendChild(el('span', { class: 'chip-count', text: String(count) }));
      wrap.appendChild(btn);
    });
    wrap.appendChild(el('button', {
      class: 'chip chip-add',
      id: 'btn-manage-cats',
      type: 'button',
      title: '카테고리 추가 · 이름 변경 · 삭제',
      text: '+ 카테고리'
    }));
  }

  function buildEmpty(emoji, title, sub) {
    var box = el('div', { class: 'empty' });
    box.appendChild(el('div', { class: 'empty-emoji', text: emoji }));
    box.appendChild(el('h2', { class: 'empty-title', text: title }));
    box.appendChild(el('p', { class: 'empty-sub', text: sub }));
    return box;
  }

  function buildCard(e) {
    var cat = state.categories.indexOf(e.category) !== -1 ? e.category : '';
    var card = el('article', { class: 'card', dataset: { id: e.id } });

    // 상단: 첫 글자 컬러 뱃지 + 서비스 이름 + 카테고리 배지
    var head = el('div', { class: 'card-head' });
    head.appendChild(el('span', {
      class: 'letter-badge ' + letterColorClass(e.name),
      'aria-hidden': 'true',
      title: e.name,
      text: letterOf(e.name)
    }));
    var titleWrap = el('div', { class: 'card-title-wrap' });
    titleWrap.appendChild(el('h3', { class: 'card-title', text: e.name }));
    if (cat) titleWrap.appendChild(el('span', { class: 'badge ' + categoryColorClass(cat), text: cat }));
    head.appendChild(titleWrap);
    card.appendChild(head);

    // 빠른 동작 줄: [사이트 열기 ↗] [아이디 복사] [비밀번호 복사]
    // 사이트는 사용자가 직접 로그인 (자동 로그인·아이디/비번 전송 없음)
    var bar = el('div', { class: 'card-bar' });
    var link = normalizeUrl(e.url);
    if (link) {
      bar.appendChild(el('a', {
        class: 'btn-site-open',
        href: link,
        target: '_blank',
        rel: 'noopener noreferrer',
        title: link,
        dataset: { act: 'open-site' },
        text: '사이트 열기 ↗'
      }));
    }
    var hasUser = !!e.username;
    var hasPw = !!e.password;
    bar.appendChild(el('button', {
      class: 'btn-quick',
      type: 'button',
      text: '아이디 복사',
      title: '아이디를 클립보드에 복사',
      dataset: { act: 'copy-user' },
      disabled: !hasUser
    }));
    bar.appendChild(el('button', {
      class: 'btn-quick',
      type: 'button',
      text: '비밀번호 복사',
      title: '비밀번호를 클립보드에 복사',
      dataset: { act: 'copy-pw' },
      disabled: !hasPw
    }));
    card.appendChild(bar);

    // 아이디 줄
    var idRow = el('div', { class: 'field-row' });
    idRow.appendChild(el('span', { class: 'field-label', text: '아이디' }));
    idRow.appendChild(el('span', {
      class: 'field-value mono' + (hasUser ? '' : ' empty'),
      text: hasUser ? e.username : '입력 안 함'
    }));
    card.appendChild(idRow);

    // 비밀번호 줄 (값 + 눈 토글)
    var pwRow = el('div', { class: 'field-row' });
    pwRow.appendChild(el('span', { class: 'field-label', text: '비밀번호' }));
    var shown = !!state.visible[e.id];
    pwRow.appendChild(el('span', {
      class: 'field-value mono pw-value' + (hasPw ? '' : ' empty'),
      text: !hasPw ? '입력 안 함' : (shown ? e.password : '••••••••')
    }));
    if (hasPw) {
      pwRow.appendChild(el('button', {
        class: 'icon-btn',
        type: 'button',
        text: shown ? '🙈' : '👁',
        'aria-label': shown ? '비밀번호 숨기기' : '비밀번호 보기',
        title: shown ? '비밀번호 숨기기' : '비밀번호 보기',
        dataset: { act: 'toggle-pw' }
      }));
    }
    card.appendChild(pwRow);

    // 메모 미리보기
    if (e.memo) {
      card.appendChild(el('p', { class: 'memo', text: '📝 ' + e.memo, title: e.memo }));
    }

    // 수정 / 삭제
    var foot = el('div', { class: 'card-actions' });
    foot.appendChild(el('button', { class: 'btn-mini', type: 'button', text: '✏️ 수정', dataset: { act: 'edit' } }));
    foot.appendChild(el('button', { class: 'btn-mini danger', type: 'button', text: '🗑️ 삭제', dataset: { act: 'delete' } }));
    card.appendChild(foot);

    return card;
  }

  function renderList() {
    var list = $('entry-list');
    list.textContent = '';

    if (state.entries.length === 0) {
      list.appendChild(buildEmpty('🗝️', '아직 저장한 계정이 없어요', '+ 추가 버튼을 눌러 첫 계정을 넣어 보세요.'));
      return;
    }

    var q = state.search.trim().toLowerCase();
    var filtered = state.entries.filter(function (e) {
      if (state.category !== '전체' && e.category !== state.category) return false;
      if (!q) return true;
      var hay = (e.name + '\n' + e.username + '\n' + e.memo + '\n' + e.category + '\n' + e.url).toLowerCase();
      return hay.indexOf(q) !== -1;
    });

    filtered = filtered.slice().sort(function (a, b) {
      return String(b.createdAt || '').localeCompare(String(a.createdAt || ''));
    });

    if (filtered.length === 0) {
      list.appendChild(buildEmpty('🔍', '검색 결과가 없어요', '다른 검색어를 입력하거나 카테고리를 ‘전체’로 바꿔 보세요.'));
      return;
    }

    filtered.forEach(function (e) { list.appendChild(buildCard(e)); });
  }

  /* =========================================================
     항목 추가 / 수정 모달
     ========================================================= */
  function setEntryPwVisible(flag) {
    entryPasswordVisible = flag;
    $('f-password').type = flag ? 'text' : 'password';
    var btn = $('f-pw-eye');
    btn.textContent = flag ? '🙈' : '👁';
    btn.setAttribute('aria-label', flag ? '비밀번호 숨기기' : '비밀번호 보기');
    btn.setAttribute('title', flag ? '비밀번호 숨기기' : '비밀번호 보기');
  }

  function fillCategorySelect(selected) {
    var sel = $('f-category');
    sel.textContent = '';
    sel.appendChild(el('option', { value: '', text: '선택 안 함 (미분류)' }));
    state.categories.forEach(function (cat) {
      sel.appendChild(el('option', { value: cat, text: cat }));
    });
    sel.value = state.categories.indexOf(selected) !== -1 ? selected : '';
  }

  function resetEntryForm() {
    var form = $('entry-form');
    if (form) form.reset();
    ['f-name', 'f-username', 'f-password', 'f-url', 'f-memo'].forEach(function (id) { $(id).value = ''; });
    fillCategorySelect(FALLBACK_CATEGORY);
    $('pw-generator').classList.add('hidden');
    setEntryPwVisible(false);
    clearFieldError($('f-name-err'));
    clearFieldError($('f-pw-err'));
    clearFieldError($('f-url-err'));
    resetGenerator();
  }

  function openEntryModal(id) {
    var entry = id ? findEntry(id) : null;
    resetEntryForm();
    state.editingId = entry ? entry.id : null;
    $('entry-modal-title').textContent = entry ? '✏️ 계정 수정' : '➕ 계정 추가';
    $('btn-entry-save').textContent = entry ? '수정 저장' : '저장하기';
    if (entry) {
      $('f-name').value = entry.name || '';
      fillCategorySelect(entry.category);
      $('f-username').value = entry.username || '';
      $('f-password').value = entry.password || '';
      $('f-url').value = entry.url || '';
      $('f-memo').value = entry.memo || '';
    }
    showModal('modal-entry');
    $('f-name').focus();
  }

  function closeEntryModal() {
    hideModal('modal-entry');
    state.editingId = null;
    resetEntryForm();
  }

  function handleEntrySubmit(ev) {
    ev.preventDefault();
    clearFieldError($('f-name-err'));
    clearFieldError($('f-url-err'));
    var name = $('f-name').value.trim();
    if (!name) {
      setFieldError($('f-name-err'), '서비스 이름을 꼭 입력해 주세요.');
      $('f-name').focus();
      return;
    }
    var urlRaw = $('f-url').value.trim();
    var urlNorm = '';
    if (urlRaw) {
      urlNorm = normalizeUrl(urlRaw);
      if (!urlNorm) {
        setFieldError($('f-url-err'), 'http:// 또는 https:// 주소만 넣을 수 있어요. (예: naver.com)');
        $('f-url').focus();
        return;
      }
    }
    var catValue = $('f-category').value;
    var raw = {
      name: name,
      category: state.categories.indexOf(catValue) !== -1 ? catValue : FALLBACK_CATEGORY,
      username: $('f-username').value.trim(),
      password: $('f-password').value,
      url: urlNorm,
      memo: $('f-memo').value.trim()
    };
    var snapshot = JSON.stringify(state.entries);
    var now = new Date().toISOString();
    var wasEditing = !!state.editingId;
    if (wasEditing) {
      var entry = findEntry(state.editingId);
      if (!entry) { closeEntryModal(); return; }
      entry.name = raw.name;
      entry.category = raw.category;
      entry.username = raw.username;
      entry.password = raw.password;
      entry.url = raw.url;
      entry.memo = raw.memo;
      entry.updatedAt = now;
    } else {
      state.entries.push({
        id: newId(),
        name: raw.name,
        category: raw.category,
        username: raw.username,
        password: raw.password,
        url: raw.url,
        memo: raw.memo,
        createdAt: now,
        updatedAt: now
      });
    }
    var saveBtn = $('btn-entry-save');
    var idleLabel = wasEditing ? '수정 저장' : '저장하기';
    setButtonBusy(saveBtn, true, wasEditing ? '수정 중…' : '저장 중…', idleLabel);
    saveVault().then(function () {
      setButtonBusy(saveBtn, false, '', idleLabel);
      closeEntryModal();
      renderAll();
      toast(wasEditing ? '수정했어요 ✓' : '새 계정을 저장했어요 ✓');
    }, function () {
      state.entries = JSON.parse(snapshot);
      setButtonBusy(saveBtn, false, '', idleLabel);
      toast('저장에 실패했어요. 실행 창(서버)이 켜져 있는지 확인해 주세요.', 'error');
    });
  }

  function deleteEntry(id) {
    var entry = findEntry(id);
    if (!entry) return;
    askConfirm({
      title: '계정을 삭제할까요?',
      message: '‘' + entry.name + '’ 계정을 삭제하면 되돌릴 수 없어요.',
      confirmText: '삭제',
      cancelText: '취소',
      danger: true
    }).then(function (ok) {
      if (!ok) return;
      var snapshot = JSON.stringify(state.entries);
      state.entries = state.entries.filter(function (e) { return e.id !== id; });
      delete state.visible[id];
      saveVault().then(function () {
        renderAll();
        toast('삭제했어요');
      }, function () {
        state.entries = JSON.parse(snapshot);
        renderAll();
        toast('삭제에 실패했어요. 다시 시도해 주세요.', 'error');
      });
    });
  }

  /* =========================================================
     커스텀 카테고리 관리
     ========================================================= */
  function categoryCount(name) {
    var n = 0;
    for (var i = 0; i < state.entries.length; i++) {
      if (state.entries[i].category === name) n++;
    }
    return n;
  }

  function openCategoryModal() {
    editingCategory = null;
    $('cat-new').value = '';
    clearFieldError($('cat-new-err'));
    renderCategoryList();
    showModal('modal-category');
    $('cat-new').focus();
  }

  function closeCategoryModal() {
    editingCategory = null;
    hideModal('modal-category');
  }

  function renderCategoryList() {
    var wrap = $('cat-list');
    wrap.textContent = '';
    if (state.categories.length === 0) {
      wrap.appendChild(el('p', {
        class: 'hint',
        text: '아직 만든 카테고리가 없어요. 위 입력창에서 직접 추가해 보세요.',
        style: 'padding:12px 4px;margin:0;text-align:center;'
      }));
      return;
    }
    state.categories.forEach(function (cat) {
      var row = el('div', { class: 'cat-item', dataset: { cat: cat } });
      if (editingCategory === cat) {
        row.appendChild(el('input', {
          class: 'input cat-rename-input',
          type: 'text',
          value: cat,
          maxlength: MAX_CATEGORY_LENGTH,
          'aria-label': '새 카테고리 이름'
        }));
        row.appendChild(el('button', { class: 'btn btn-primary btn-small', type: 'button', text: '저장', dataset: { catAct: 'rename-save' } }));
        row.appendChild(el('button', { class: 'btn btn-ghost btn-small', type: 'button', text: '취소', dataset: { catAct: 'rename-cancel' } }));
      } else {
        row.appendChild(el('span', { class: 'cat-item-name', text: cat }));
        row.appendChild(el('span', { class: 'cat-item-count', text: categoryCount(cat) + '개' }));
        row.appendChild(el('button', { class: 'btn-mini', type: 'button', text: '✏️ 이름 변경', dataset: { catAct: 'rename' } }));
        row.appendChild(el('button', { class: 'btn-mini danger', type: 'button', text: '🗑️ 삭제', dataset: { catAct: 'delete' } }));
      }
      wrap.appendChild(row);
    });
    var inp = wrap.querySelector('.cat-rename-input');
    if (inp) {
      inp.focus();
      try { inp.select(); } catch (e) { /* 무시 */ }
    }
  }

  function validateCategoryName(name, oldName) {
    var v = String(name || '').trim();
    if (!v) return { error: '카테고리 이름을 입력해 주세요.' };
    if (v.length > MAX_CATEGORY_LENGTH) return { error: '카테고리 이름은 ' + MAX_CATEGORY_LENGTH + '자까지 쓸 수 있어요.' };
    if (v === '전체') return { error: '‘전체’는 필터 이름이라 카테고리로 쓸 수 없어요.' };
    var others = state.categories.filter(function (c) { return c !== oldName; });
    if (others.indexOf(v) !== -1) return { error: '‘' + v + '’ 카테고리가 이미 있어요.' };
    return { name: v };
  }

  function addCategory(name) {
    var res = validateCategoryName(name, null);
    if (res.error) {
      setFieldError($('cat-new-err'), res.error);
      $('cat-new').focus();
      return;
    }
    if (state.categories.length >= MAX_CATEGORIES) {
      setFieldError($('cat-new-err'), '카테고리는 ' + MAX_CATEGORIES + '개까지 만들 수 있어요.');
      return;
    }
    var prevCats = state.categories;
    var next = prevCats.slice();
    next.push(res.name);
    state.categories = next;
    saveVault().then(function () {
      clearFieldError($('cat-new-err'));
      $('cat-new').value = '';
      renderAll();
      renderCategoryList();
      $('cat-new').focus();
      toast('‘' + res.name + '’ 카테고리를 추가했어요 ✓');
    }, function () {
      state.categories = prevCats;
      setFieldError($('cat-new-err'), '저장에 실패했어요. 실행 창(서버)이 켜져 있는지 확인해 주세요.');
    });
  }

  function renameCategory(oldName, newName) {
    if (!oldName) return;
    var res = validateCategoryName(newName, oldName);
    if (res.error) {
      toast(res.error, 'error');
      var inp = $('cat-list').querySelector('.cat-rename-input');
      if (inp) inp.focus();
      return;
    }
    if (res.name === oldName) {
      editingCategory = null;
      renderCategoryList();
      return;
    }
    var snapEntries = JSON.stringify(state.entries);
    var snapCats = state.categories.slice();
    var snapFilter = state.category;
    state.categories = state.categories.map(function (c) { return c === oldName ? res.name : c; });
    state.entries.forEach(function (e) { if (e.category === oldName) e.category = res.name; });
    if (state.category === oldName) state.category = res.name;
    editingCategory = null;
    saveVault().then(function () {
      renderAll();
      renderCategoryList();
      toast('‘' + oldName + '’ → ‘' + res.name + '’ 이름을 바꿨어요 ✓');
    }, function () {
      state.entries = JSON.parse(snapEntries);
      state.categories = snapCats;
      state.category = snapFilter;
      renderAll();
      renderCategoryList();
      toast('이름을 바꾸지 못했어요. 다시 시도해 주세요.', 'error');
    });
  }

  function deleteCategory(name) {
    if (!name) return;
    var count = categoryCount(name);
    askConfirm({
      title: '카테고리를 삭제할까요?',
      message: count
        ? '‘' + name + '’ 카테고리를 삭제하면 이 카테고리의 항목 ' + count + '개가 사라지지 않고 미분류로 옮겨져요.'
        : '‘' + name + '’ 카테고리를 삭제할까요?',
      confirmText: '삭제',
      cancelText: '취소',
      danger: true
    }).then(function (ok) {
      if (!ok) return;
      var snapEntries = JSON.stringify(state.entries);
      var snapCats = state.categories.slice();
      var snapFilter = state.category;
      state.categories = state.categories.filter(function (c) { return c !== name; });
      state.entries.forEach(function (e) { if (e.category === name) e.category = ''; });
      if (state.category === name) state.category = '전체';
      saveVault().then(function () {
        renderAll();
        renderCategoryList();
        toast(count ? '‘' + name + '’ 삭제 · 항목 ' + count + '개를 미분류로 옮겼어요' : '‘' + name + '’ 카테고리를 삭제했어요');
      }, function () {
        state.entries = JSON.parse(snapEntries);
        state.categories = snapCats;
        state.category = snapFilter;
        renderAll();
        renderCategoryList();
        toast('삭제에 실패했어요. 다시 시도해 주세요.', 'error');
      });
    });
  }

  function onCategoryListClick(ev) {
    var btn = ev.target.closest ? ev.target.closest('[data-cat-act]') : null;
    if (!btn) return;
    var row = btn.closest('.cat-item');
    if (!row) return;
    var cat = row.getAttribute('data-cat');
    var act = btn.getAttribute('data-cat-act');
    if (act === 'rename') {
      editingCategory = cat;
      renderCategoryList();
    } else if (act === 'rename-cancel') {
      editingCategory = null;
      renderCategoryList();
    } else if (act === 'rename-save') {
      var inp = row.querySelector('.cat-rename-input');
      renameCategory(cat, inp ? inp.value : '');
    } else if (act === 'delete') {
      deleteCategory(cat);
    }
  }

  function onCategoryListKeydown(ev) {
    if (!ev.target || !ev.target.classList || !ev.target.classList.contains('cat-rename-input')) return;
    var row = ev.target.closest('.cat-item');
    if (!row) return;
    var cat = row.getAttribute('data-cat');
    if (ev.key === 'Enter') {
      ev.preventDefault();
      renameCategory(cat, ev.target.value);
    } else if (ev.key === 'Escape') {
      ev.preventDefault();
      ev.stopPropagation();
      editingCategory = null;
      renderCategoryList();
    }
  }

  /* =========================================================
     처음 실행 — 저장소 만들기
     ========================================================= */
  function handleCreateVault(ev) {
    ev.preventDefault();
    clearFieldError($('setup-pw-err'));
    clearFieldError($('setup-pw2-err'));
    setAlert($('setup-error'), '', '');
    var pw = $('setup-pw').value;
    var pw2 = $('setup-pw2').value;
    if (pw.length < 8) {
      setFieldError($('setup-pw-err'), '마스터 비밀번호는 8자 이상으로 정해 주세요.');
      $('setup-pw').focus();
      return;
    }
    if (pw !== pw2) {
      setFieldError($('setup-pw2-err'), '두 비밀번호가 서로 달라요. 똑같이 한 번 더 입력해 주세요.');
      $('setup-pw2').focus();
      return;
    }
    var btn = $('btn-create');
    setButtonBusy(btn, true, '만드는 중…', '저장소 만들기');
    state.master = pw;
    state.entries = [];
    state.categories = DEFAULT_CATEGORIES.slice();
    saveVault().then(function () {
      setButtonBusy(btn, false, '', '저장소 만들기');
      $('setup-pw').value = '';
      $('setup-pw2').value = '';
      renderStrength($('setup-strength'), '');
      enterMain();
      toast('저장소를 만들었어요! + 추가 버튼으로 첫 계정을 넣어 보세요 🎉');
    }, function () {
      state.master = null;
      setButtonBusy(btn, false, '', '저장소 만들기');
      setAlert($('setup-error'), '저장소를 만들지 못했어요. 실행 창(서버)이 켜져 있는지 확인해 주세요.', 'error');
    });
  }

  /* =========================================================
     잠금 해제
     ========================================================= */
  function handleUnlock(ev) {
    ev.preventDefault();
    var pw = $('unlock-pw').value;
    if (!pw) {
      setUnlockMessage('마스터 비밀번호를 입력해 주세요.', 'error');
      $('unlock-pw').focus();
      return;
    }
    var btn = $('btn-unlock');
    setButtonBusy(btn, true, '여는 중…', '열기');
    readStored().then(function (stored) {
      if (stored === null) {
        setButtonBusy(btn, false, '', '열기');
        setUnlockMessage('저장된 저장소가 없어요. 새로 만들어 주세요.', 'error');
        return;
      }
      if (!stored.ok) {
        setButtonBusy(btn, false, '', '열기');
        setUnlockMessage(stored.error, 'error');
        return;
      }
      decryptVault(stored.blob, pw).then(function (payload) {
        setButtonBusy(btn, false, '', '열기');
        state.master = pw;
        state.entries = payload.entries;
        state.categories = payload.categories;
        state.currentBlob = stored.blob;
        $('unlock-pw').value = '';
        setUnlockMessage('', '');
        enterMain();
      }, function () {
        setButtonBusy(btn, false, '', '열기');
        setUnlockMessage('마스터 비밀번호가 맞지 않아요. 다시 확인해 주세요.', 'error');
        $('unlock-pw').select();
      });
    });
  }

  /* =========================================================
     전체 초기화 (2회 확인)
     ========================================================= */
  function handleResetAll() {
    askConfirm({
      title: '저장소를 전부 지울까요?',
      message: '지금 저장된 모든 계정과 마스터 비밀번호가 사라져요.\n백업 파일이 없다면 되돌릴 수 없어요.',
      confirmText: '계속',
      cancelText: '취소',
      danger: true
    }).then(function (first) {
      if (!first) return;
      return askConfirm({
        title: '마지막 확인!',
        message: '정말로 전부 지울까요? 되돌릴 수 없어요.',
        confirmText: '네, 전부 지울게요',
        cancelText: '취소',
        danger: true
      }).then(function (second) {
        if (!second) return;
        return deleteStored().then(function () {
          try { localStorage.removeItem(SETTINGS_KEY); } catch (e) { /* 무시 */ }
          state.master = null;
          state.entries = [];
          state.categories = DEFAULT_CATEGORIES.slice();
          state.currentBlob = null;
          state.autoLockMinutes = 5;
          $('setup-pw').value = '';
          $('setup-pw2').value = '';
          clearFieldError($('setup-pw-err'));
          clearFieldError($('setup-pw2-err'));
          setAlert($('setup-error'), '', '');
          renderStrength($('setup-strength'), '');
          showScreen('setup');
          toast('저장소를 비웠어요. 새로 시작해 보세요.');
        }, function () {
          toast('저장소를 지우지 못했어요. 잠시 뒤 다시 시도해 주세요.', 'error');
        });
      });
    });
  }

  /* =========================================================
     설정 모달 — 백업 / 자동 잠금 / 비밀번호 변경 / 업데이트
     ========================================================= */
  function renderAutoLockButtons() {
    var buttons = $('autolock-group').querySelectorAll('button[data-minutes]');
    for (var i = 0; i < buttons.length; i++) {
      var m = parseInt(buttons[i].getAttribute('data-minutes'), 10);
      buttons[i].classList.toggle('active', m === state.autoLockMinutes);
    }
  }

  function openSettingsModal() {
    $('settings-stats').textContent = '잠금 해제됨 · 지금 계정 ' + state.entries.length + '개 · 카테고리 ' + state.categories.length + '개';
    var cur = (state.updateInfo && state.updateInfo.current) ? state.updateInfo.current : state.appVersion;
    $('settings-version').textContent = '현재 ' + (cur ? 'v' + cur + ' · ' : '') + 'GitHub의 새 버전을 확인하고 한 번에 적용해요.';
    renderAutoLockButtons();
    showModal('modal-settings');
  }

  function exportBackup() {
    var source = Promise.resolve(state.currentBlob ? { ok: true, blob: state.currentBlob } : readStored());
    source.then(function (stored) {
      if (!stored || !stored.ok) {
        toast('내보낼 저장소가 없어요.', 'error');
        return;
      }
      var out = pickCoreBlob(stored.blob);
      out.exportedAt = new Date().toISOString();
      try {
        var json = JSON.stringify(out, null, 2);
        var file = new Blob([json], { type: 'application/json' });
        var url = URL.createObjectURL(file);
        var a = document.createElement('a');
        a.href = url;
        a.download = '내_비밀번호_저장소_백업_' + dateStamp() + '.vault.json';
        a.style.display = 'none';
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
        setTimeout(function () { URL.revokeObjectURL(url); }, 4000);
        toast('암호화 백업 파일을 받았어요 💾');
      } catch (e) {
        toast('백업 파일을 만들지 못했어요. 다시 시도해 주세요.', 'error');
      }
    });
  }

  function triggerImport() {
    var input = $('backup-file');
    try { input.value = ''; } catch (e) { /* 무시 */ }
    input.click();
  }

  function resetToUnlock(message) {
    state.master = null;
    state.entries = [];
    state.categories = DEFAULT_CATEGORIES.slice();
    state.visible = {};
    state.currentBlob = null;
    state.lastActivity = Date.now();
    closeAllModals();
    $('entry-list').textContent = '';
    $('chips').textContent = '';
    $('search-input').value = '';
    $('unlock-pw').value = '';
    showScreen('unlock');
    setUnlockMessage(message || '', message ? 'success' : '');
    $('unlock-pw').focus();
  }

  function handleBackupFile() {
    var input = $('backup-file');
    var file = input.files && input.files[0];
    if (!file) return;
    if (file.size > MAX_BACKUP_BYTES) {
      input.value = '';
      toast('파일이 너무 커요. 5MB 이하의 백업 파일만 불러올 수 있어요.', 'error');
      return;
    }
    readFileAsText(file).then(function (text) {
      input.value = '';
      var parsed;
      try { parsed = JSON.parse(text); }
      catch (e) { toast('백업 파일이 아니거나 파일 내용이 깨져 있어요.', 'error'); return; }
      var problem = validateBlob(parsed);
      if (problem) {
        toast('이 파일은 불러올 수 없어요. ' + problem, 'error');
        return;
      }
      var core = pickCoreBlob(parsed);
      return readStored().then(function (existing) {
        var proceed = (existing && existing.ok)
          ? askConfirm({
              title: '백업 파일로 덮어쓸까요?',
              message: '지금 저장된 저장소가 지워지고 이 백업 파일 내용으로 바뀌어요.\n백업을 만들 때 쓴 마스터 비밀번호로 다시 열어야 해요.',
              confirmText: '덮어쓰기',
              cancelText: '취소',
              danger: true
            })
          : Promise.resolve(true);
        return proceed.then(function (ok) {
          if (!ok) return;
          return writeStored(core).then(function () {
            resetToUnlock('백업 파일을 불러왔어요 ✅ 그 백업을 만들 때 쓴 마스터 비밀번호로 열어 주세요.');
          }, function () {
            toast('저장에 실패했어요. 실행 창(서버)이 켜져 있는지 확인해 주세요.', 'error');
          });
        });
      });
    }, function () {
      input.value = '';
      toast('파일을 읽지 못했어요. 다시 시도해 주세요.', 'error');
    });
  }

  function openChangePwModal() {
    resetChangePwForm();
    hideModal('modal-settings');
    showModal('modal-changepw');
    $('cp-current').focus();
  }

  function resetChangePwForm() {
    ['cp-current', 'cp-new', 'cp-new2'].forEach(function (id) { $(id).value = ''; });
    clearFieldError($('cp-current-err'));
    clearFieldError($('cp-new-err'));
    clearFieldError($('cp-new2-err'));
    setAlert($('cp-general-err'), '', '');
    renderStrength($('cp-new-strength'), '');
  }

  function closeChangePwModal() {
    hideModal('modal-changepw');
    resetChangePwForm();
    if (state.screen === 'main') showModal('modal-settings');
  }

  function handleChangePwSubmit(ev) {
    ev.preventDefault();
    clearFieldError($('cp-current-err'));
    clearFieldError($('cp-new-err'));
    clearFieldError($('cp-new2-err'));
    setAlert($('cp-general-err'), '', '');
    var cur = $('cp-current').value;
    var nw = $('cp-new').value;
    var nw2 = $('cp-new2').value;
    if (!cur) {
      setFieldError($('cp-current-err'), '현재 마스터 비밀번호를 입력해 주세요.');
      $('cp-current').focus();
      return;
    }
    if (nw.length < 8) {
      setFieldError($('cp-new-err'), '새 마스터 비밀번호는 8자 이상으로 정해 주세요.');
      $('cp-new').focus();
      return;
    }
    if (nw !== nw2) {
      setFieldError($('cp-new2-err'), '두 비밀번호가 서로 달라요.');
      $('cp-new2').focus();
      return;
    }
    if (nw === cur) {
      setFieldError($('cp-new-err'), '지금 쓰는 비밀번호와 다른 걸로 정해 주세요.');
      $('cp-new').focus();
      return;
    }
    var btn = $('btn-cp-save');
    setButtonBusy(btn, true, '바꾸는 중…', '변경하기');
    function fail(msg) {
      setButtonBusy(btn, false, '', '변경하기');
      setAlert($('cp-general-err'), msg, 'error');
    }
    readStored().then(function (stored) {
      if (!stored || !stored.ok) {
        fail(stored ? stored.error : '저장된 저장소가 없어요.');
        return;
      }
      decryptVault(stored.blob, cur).then(function () {
        // 새 비밀번호로 전체 재암호화 (새 salt + 새 iv), 카테고리도 그대로 함께 저장
        encryptVault(state.entries, state.categories, nw).then(function (newBlob) {
          writeStored(newBlob).then(function () {
            state.master = nw;
            state.currentBlob = newBlob;
            state.lastActivity = Date.now();
            setButtonBusy(btn, false, '', '변경하기');
            resetChangePwForm();
            hideModal('modal-changepw');
            hideModal('modal-settings');
            toast('마스터 비밀번호를 바꿨어요. 이제 새 비밀번호로 열려요 🔑');
          }, function () {
            fail('저장에 실패했어요. 실행 창(서버)이 켜져 있는지 확인해 주세요.');
          });
        }, function () {
          fail('다시 암호화하지 못했어요. 잠시 뒤 다시 시도해 주세요.');
        });
      }, function () {
        setButtonBusy(btn, false, '', '변경하기');
        setFieldError($('cp-current-err'), '현재 마스터 비밀번호가 맞지 않아요.');
        $('cp-current').select();
      });
    }, function () {
      fail('로컬 서버와 연결하지 못했어요. 실행 창(서버)이 켜져 있는지 확인해 주세요.');
    });
  }

  /* =========================================================
     자동 업데이트 (GitHub version.json)
     ========================================================= */
  function showUpdateBanner(info) {
    var btn = $('update-banner-btn');
    var repair = !!(info && info.repair);
    var text = repair ? '🧩 새 버전 파일 마저 받기 · 업데이트하기' : '🆕 새 버전 있어요 · 업데이트하기';
    if (info && info.remote && !(repair && info.current === info.remote)) text += ' (' + (info.current || '') + ' → ' + info.remote + ')';
    btn.textContent = text;
    btn.title = (info && info.notes) ? info.notes : '클릭하면 새 버전을 바로 적용해요';
    $('update-banner').classList.remove('hidden');
  }

  // v1.1.0: 구버전 서버가 건너뛴 파일(예: 배경 이미지)을 새 서버가 마저 받는 중이면, 끝난 뒤 새로고침
  var repairPollTimer = null;
  var repairPollCount = 0;
  function scheduleRepairReload() {
    if (repairPollTimer) return;
    if (repairPollCount >= 6) return;
    repairPollTimer = setTimeout(function () {
      repairPollTimer = null;
      repairPollCount += 1;
      apiRequest('GET', '/api/update/check').then(function (res) {
        var d = res.data;
        if (res.ok && d && d.ok && !d.updateAvailable) { location.reload(); return; }
        if (res.ok && d && d.ok && d.updateAvailable && d.repair) scheduleRepairReload();
      }, function () { /* 다음 확인 때 다시 */ });
    }, 1500);
  }

  function hideUpdateBanner() {
    $('update-banner').classList.add('hidden');
  }

  function checkUpdate(silent) {
    return apiRequest('GET', '/api/update/check').then(function (res) {
      var data = res.data;
      if (res.ok && data && data.ok) {
        state.updateInfo = data;
        if (data.updateAvailable) {
          showUpdateBanner(data);
          if (data.repair) scheduleRepairReload();
        } else {
          hideUpdateBanner();
        }
        if (!silent) {
          if (data.updateAvailable && data.repair) {
            toast('빠진 파일이 있어요 — 업데이트를 한 번 더 누르면 마저 받아요');
          } else {
            toast(data.updateAvailable
              ? '새 버전이 있어요! (' + data.current + ' → ' + data.remote + ')'
              : '지금이 최신 버전이에요 (v' + data.current + ')');
          }
        }
        return data;
      }
      hideUpdateBanner();
      if (data && data.current) state.updateInfo = data;
      if (!silent) toast((data && data.error) || '업데이트 확인에 실패했어요.', 'error');
      return data;
    }, function () {
      if (!silent) toast('업데이트 확인에 실패했어요.', 'error');
      return null;
    });
  }

  function applyUpdate() {
    if (state.updating) return;
    state.updating = true;
    var btn = $('btn-update');
    var bannerBtn = $('update-banner-btn');
    var oldBannerText = bannerBtn.textContent;
    var oldBtnText = btn.textContent;
    btn.disabled = true;
    btn.textContent = '업데이트 중…';
    bannerBtn.disabled = true;
    bannerBtn.textContent = '⏳ 업데이트 적용 중…';
    apiRequest('POST', '/api/update/apply', { force: false }).then(function (res) {
      state.updating = false;
      btn.disabled = false;
      btn.textContent = oldBtnText;
      bannerBtn.disabled = false;
      var d = res.data;
      if (!res.ok || !d || !d.ok) {
        bannerBtn.textContent = oldBannerText;
        toast((d && d.error) || '업데이트에 실패했어요. 잠시 뒤 다시 시도해 주세요.', 'error');
        return;
      }
      if (d.updated) {
        hideUpdateBanner();
        toast('v' + d.version + '으로 업데이트했어요 ✓ 새 화면을 불러오는 중…', 'success');
        setTimeout(function () { location.reload(); }, 1400);
      } else {
        bannerBtn.textContent = oldBannerText;
        hideUpdateBanner();
        toast('이미 최신 버전이에요 (v' + d.version + ')');
      }
    }, function () {
      state.updating = false;
      btn.disabled = false;
      btn.textContent = oldBtnText;
      bannerBtn.disabled = false;
      bannerBtn.textContent = oldBannerText;
      toast('업데이트 서버에 연결하지 못했어요. 잠시 뒤 다시 시도해 주세요.', 'error');
    });
  }

  function onUpdateButtonClick() {
    if (state.updateInfo && state.updateInfo.updateAvailable) {
      applyUpdate();
      return;
    }
    var btn = $('btn-update');
    setButtonBusy(btn, true, '확인 중…', '🔄 업데이트');
    apiRequest('GET', '/api/update/check').then(function (res) {
      setButtonBusy(btn, false, '', '🔄 업데이트');
      var data = res.data;
      if (res.ok && data && data.ok) {
        state.updateInfo = data;
        if (data.updateAvailable) {
          showUpdateBanner(data);
          applyUpdate();
        } else {
          hideUpdateBanner();
          toast('지금이 최신 버전이에요 (v' + data.current + ')');
        }
      } else {
        hideUpdateBanner();
        toast((data && data.error) || '업데이트 확인에 실패했어요.', 'error');
      }
    }, function () {
      setButtonBusy(btn, false, '', '🔄 업데이트');
      toast('업데이트 확인에 실패했어요.', 'error');
    });
  }

  /* =========================================================
     자동 잠금 (기본 5분, 비활성 시)
     ========================================================= */
  function markActivity() {
    state.lastActivity = Date.now();
  }

  function autoLockTick() {
    if (state.screen !== 'main') return;
    if (!state.autoLockMinutes) return;
    if (Date.now() - state.lastActivity >= state.autoLockMinutes * 60000) {
      lock('자리를 비운 사이 자동으로 잠겼어요 🔒');
    }
  }

  /* =========================================================
     이벤트 연결
     ========================================================= */
  function bindEyeToggle(btn, inputs) {
    btn.addEventListener('click', function () {
      var show = inputs[0].type === 'password';
      inputs.forEach(function (inp) { inp.type = show ? 'text' : 'password'; });
      btn.textContent = show ? '🙈' : '👁';
      btn.setAttribute('aria-label', show ? '비밀번호 숨기기' : '비밀번호 보기');
      btn.setAttribute('title', show ? '비밀번호 숨기기' : '비밀번호 보기');
    });
  }

  function onChipClick(ev) {
    if (ev.target.closest && ev.target.closest('#btn-manage-cats')) {
      openCategoryModal();
      return;
    }
    var chip = ev.target.closest ? ev.target.closest('[data-category]') : null;
    if (!chip) return;
    state.category = chip.getAttribute('data-category');
    renderChips();
    renderList();
  }

  function onListClick(ev) {
    var target = ev.target.closest ? ev.target.closest('[data-act]') : null;
    if (!target) return;
    var card = target.closest('.card');
    if (!card) return;
    var id = card.getAttribute('data-id');
    var entry = findEntry(id);
    if (!entry) return;
    var act = target.getAttribute('data-act');
    if (act === 'toggle-pw') {
      state.visible[id] = !state.visible[id];
      renderList();
    } else if (act === 'copy-user') {
      copyWithFeedback(target, entry.username, true);
    } else if (act === 'copy-pw') {
      copyWithFeedback(target, entry.password, true);
    } else if (act === 'edit') {
      openEntryModal(id);
    } else if (act === 'delete') {
      deleteEntry(id);
    }
    // act === 'open-site' 는 <a target="_blank" rel="noopener noreferrer"> 기본 동작(새 탭 이동)에 맡김
  }

  function onAutoLockClick(ev) {
    var btn = ev.target.closest ? ev.target.closest('[data-minutes]') : null;
    if (!btn) return;
    var m = parseInt(btn.getAttribute('data-minutes'), 10);
    if (AUTO_LOCK_CHOICES.indexOf(m) === -1) return;
    state.autoLockMinutes = m;
    saveSettings();
    renderAutoLockButtons();
    state.lastActivity = Date.now();
    toast(m === 0 ? '자동 잠금을 꺼 두었어요' : '자동 잠금: ' + m + '분 동안 가만히 있으면 잠겨요');
  }

  function onGlobalKeydown(ev) {
    if (ev.key !== 'Escape') return;
    var order = ['modal-confirm', 'modal-changepw', 'modal-settings', 'modal-category', 'modal-entry'];
    for (var i = 0; i < order.length; i++) {
      if (isOpen(order[i])) {
        if (order[i] === 'modal-confirm') settleConfirm(false);
        else if (order[i] === 'modal-changepw') closeChangePwModal();
        else if (order[i] === 'modal-settings') hideModal('modal-settings');
        else if (order[i] === 'modal-category') closeCategoryModal();
        else closeEntryModal();
        return;
      }
    }
  }

  function bindEvents() {
    // 1) 설정 화면
    $('setup-form').addEventListener('submit', handleCreateVault);
    $('setup-pw').addEventListener('input', function () {
      renderStrength($('setup-strength'), this.value);
      clearFieldError($('setup-pw-err'));
    });
    $('setup-pw2').addEventListener('input', function () {
      clearFieldError($('setup-pw2-err'));
    });
    bindEyeToggle($('setup-eye'), [$('setup-pw'), $('setup-pw2')]);
    $('btn-setup-import').addEventListener('click', triggerImport);

    // 2) 잠금 해제 화면
    $('unlock-form').addEventListener('submit', handleUnlock);
    $('unlock-pw').addEventListener('input', function () {
      var box = $('unlock-msg');
      if (!box.classList.contains('hidden') && box.classList.contains('error')) setUnlockMessage('', '');
    });
    bindEyeToggle($('unlock-eye'), [$('unlock-pw')]);
    $('btn-unlock-import').addEventListener('click', triggerImport);
    $('btn-unlock-reset').addEventListener('click', handleResetAll);

    // 3) 메인 화면
    $('search-input').addEventListener('input', function () {
      state.search = this.value;
      renderList();
    });
    $('btn-add').addEventListener('click', function () { openEntryModal(null); });
    $('btn-settings').addEventListener('click', openSettingsModal);
    $('btn-update').addEventListener('click', onUpdateButtonClick);
    $('btn-lock').addEventListener('click', function () { lock(''); });
    $('chips').addEventListener('click', onChipClick);
    $('entry-list').addEventListener('click', onListClick);

    // 4) 항목 모달
    $('entry-form').addEventListener('submit', handleEntrySubmit);
    $('btn-entry-close').addEventListener('click', closeEntryModal);
    $('btn-entry-cancel').addEventListener('click', closeEntryModal);
    $('modal-entry').addEventListener('mousedown', function (ev) { if (ev.target === this) closeEntryModal(); });
    $('f-pw-eye').addEventListener('click', function () {
      setEntryPwVisible($('f-password').type === 'password');
    });
    $('f-pw-gen').addEventListener('click', function () {
      $('pw-generator').classList.remove('hidden');
      applyGeneratedPassword();
    });
    $('btn-gen-again').addEventListener('click', function () {
      applyGeneratedPassword();
    });
    $('f-url').addEventListener('input', function () { clearFieldError($('f-url-err')); });
    $('gen-length').addEventListener('input', function () {
      var v = parseInt(this.value, 10);
      if (isNaN(v)) v = 16;
      v = clamp(v, 8, 32);
      genState.length = v;
      $('gen-length-label').textContent = v + '자';
      applyGeneratedPassword();
    });
    [['gen-upper', 'upper'], ['gen-lower', 'lower'], ['gen-digits', 'digits'], ['gen-symbols', 'symbols']].forEach(function (pair) {
      $(pair[0]).addEventListener('change', function () {
        if (!this.checked) {
          genState[pair[1]] = false;
          if (!genState.upper && !genState.lower && !genState.digits && !genState.symbols) {
            this.checked = true;
            genState[pair[1]] = true;
            toast('최소 한 종류는 켜 둬야 해요');
            return;
          }
        } else {
          genState[pair[1]] = true;
        }
        applyGeneratedPassword();
      });
    });

    // 5) 설정 모달
    $('btn-settings-close').addEventListener('click', function () { hideModal('modal-settings'); });
    $('modal-settings').addEventListener('mousedown', function (ev) { if (ev.target === this) hideModal('modal-settings'); });
    $('btn-export').addEventListener('click', exportBackup);
    $('btn-import').addEventListener('click', triggerImport);
    $('btn-change-pw').addEventListener('click', openChangePwModal);
    $('autolock-group').addEventListener('click', onAutoLockClick);
    $('btn-settings-update').addEventListener('click', function () { checkUpdate(false); });

    // 6) 마스터 비밀번호 변경 모달
    $('changepw-form').addEventListener('submit', handleChangePwSubmit);
    $('btn-cp-close').addEventListener('click', closeChangePwModal);
    $('btn-cp-cancel').addEventListener('click', closeChangePwModal);
    $('modal-changepw').addEventListener('mousedown', function (ev) { if (ev.target === this) closeChangePwModal(); });
    $('cp-current').addEventListener('input', function () { clearFieldError($('cp-current-err')); });
    $('cp-new').addEventListener('input', function () {
      renderStrength($('cp-new-strength'), this.value);
      clearFieldError($('cp-new-err'));
    });
    $('cp-new2').addEventListener('input', function () { clearFieldError($('cp-new2-err')); });

    // 7) 카테고리 관리 모달
    $('cat-add-form').addEventListener('submit', function (ev) {
      ev.preventDefault();
      addCategory($('cat-new').value);
    });
    $('cat-new').addEventListener('input', function () { clearFieldError($('cat-new-err')); });
    $('cat-list').addEventListener('click', onCategoryListClick);
    $('cat-list').addEventListener('keydown', onCategoryListKeydown);
    $('btn-cat-close').addEventListener('click', closeCategoryModal);
    $('btn-cat-done').addEventListener('click', closeCategoryModal);
    $('modal-category').addEventListener('mousedown', function (ev) { if (ev.target === this) closeCategoryModal(); });

    // 8) 확인 모달
    $('confirm-ok').addEventListener('click', function () { settleConfirm(true); });
    $('confirm-cancel').addEventListener('click', function () { settleConfirm(false); });
    $('modal-confirm').addEventListener('mousedown', function (ev) { if (ev.target === this) settleConfirm(false); });

    // 9) 백업 파일 선택
    $('backup-file').addEventListener('change', handleBackupFile);

    // 10) 업데이트 배너
    $('update-banner-btn').addEventListener('click', applyUpdate);
    $('update-banner-close').addEventListener('click', function (ev) {
      ev.stopPropagation();
      hideUpdateBanner();
    });

    // 11) 활동 감지(자동 잠금용) + ESC
    ['pointerdown', 'keydown', 'mousemove', 'wheel', 'touchstart', 'input'].forEach(function (evt) {
      document.addEventListener(evt, markActivity, { passive: true, capture: true });
    });
    document.addEventListener('keydown', onGlobalKeydown);
  }

  /* =========================================================
     시작
     ========================================================= */
  function init() {
    loadSettings();
    bindEvents();
    checkUpdate(true); // UI 로드 시 조용히 새 버전 확인 → 있으면 상단 배너 표시
    apiRequest('GET', '/api/status').then(function (res) {
      if (res.ok && res.data && res.data.version) state.appVersion = String(res.data.version);
    }, function () { /* 표시용이라 실패해도 조용히 넘어감 */ });

    if (!cryptoAvailable()) {
      showScreen('setup');
      setAlert($('setup-error'), '이 브라우저에서는 암호화 기능(Web Crypto)을 쓸 수 없어요. 최신 Chrome·Edge·Safari·Firefox에서 열어 주세요.', 'error');
      $('btn-create').disabled = true;
      $('btn-setup-import').disabled = true;
      return;
    }

    readStored().then(function (stored) {
      if (stored === null) {
        showScreen('setup');
      } else {
        showScreen('unlock');
        if (!stored.ok) setUnlockMessage(stored.error, 'error');
      }
    });
    setInterval(autoLockTick, 1000);
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})();
