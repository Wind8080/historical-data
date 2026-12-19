/* 日志管理 · 单机可视化交互脚本 | 作者：贾智宸
 * 数据来源：同目录 logs.js 中的 window.LOG_DATA（由 log_manager.py 生成）
 * 加密协议（与 log_manager.py 完全一致）：
 *   PBKDF2-HMAC-SHA256(密钥, salt, iter) 派生 32 字节密钥
 *   → HMAC-SHA256(key, "LOGMGR-KS" + salt + uint32_be(i)) 计数器 keystream
 *   → 与 "LOGMGR1|" + 明文 UTF-8 异或，密文 Base64 存入 content
 *   密钥仅存于内存，明文只缓存于内存，刷新页面即重新锁定。
 */
(function () {
  'use strict';

  var MAGIC = 'LOGMGR1|';
  var KS_PREFIX = 'LOGMGR-KS';
  var DEFAULT_ITER = 100000;

  var $ = function (id) { return document.getElementById(id); };
  var els = {
    q: $('q'), fTitle: $('fTitle'), fContent: $('fContent'),
    fVersion: $('fVersion'), sortBy: $('sortBy'), viewSwitch: $('viewSwitch'),
    logList: $('logList'), empty: $('empty'), emptyTitle: $('emptyTitle'), emptyDesc: $('emptyDesc'),
    countBadge: $('countBadge'), listTitle: $('listTitle'), chart: $('chart'),
    statTotal: $('statTotal'), statVersions: $('statVersions'),
    statShown: $('statShown'), statLatest: $('statLatest'), statLatestVer: $('statLatestVer'),
    keyHint: $('keyHint'), keyInput: $('keyInput'), unlockBtn: $('unlockBtn'), lockBtn: $('lockBtn'),
    resetBtn: $('resetBtn'), reloadBtn: $('reloadBtn'), themeBtn: $('themeBtn'),
    exportCsv: $('exportCsv'), exportJson: $('exportJson'),
    modal: $('modal'), modalTitle: $('modalTitle'), modalVer: $('modalVer'),
    modalMeta: $('modalMeta'), modalBody: $('modalBody'), modalClose: $('modalClose'),
    copyBtn: $('copyBtn'), toast: $('toast')
  };

  var state = { logs: [], view: 'card', current: null, key: '', decrypted: {} };
  var toastTimer = null;

  // ------------------------------------------------------------ 工具函数
  function escapeHtml(s) {
    return String(s == null ? '' : s)
      .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
  }

  function highlight(text, kw) {
    var safe = escapeHtml(text);
    if (!kw || /[<>&"']/.test(kw)) return safe;
    var k = kw.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    try {
      return safe.replace(new RegExp(k, 'gi'), function (m) { return '<mark>' + m + '</mark>'; });
    } catch (e) { return safe; }
  }

  function hueOf(v) {
    var h = 0;
    v = String(v || '');
    for (var i = 0; i < v.length; i++) h = (h * 31 + v.charCodeAt(i)) >>> 0;
    return (h * 47) % 360;
  }

  function debounce(fn, ms) {
    var t;
    return function () { clearTimeout(t); t = setTimeout(fn, ms); };
  }

  function toast(msg) {
    els.toast.textContent = msg;
    els.toast.hidden = false;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(function () { els.toast.hidden = true; }, 2300);
  }

  function getLogs() {
    return Array.isArray(window.LOG_DATA) ? window.LOG_DATA.slice() : [];
  }

  function versionCount(logs) {
    var m = {};
    logs.forEach(function (r) {
      var v = String(r.version == null ? '' : r.version);
      m[v] = (m[v] || 0) + 1;
    });
    return m;
  }

  /** 当前可展示的正文：加密且未解锁时返回空串，密文绝不进入筛选与渲染。 */
  function textOf(r) {
    if (!r.encrypted) return String(r.content == null ? '' : r.content);
    var id = String(r.id);
    return Object.prototype.hasOwnProperty.call(state.decrypted, id)
      ? state.decrypted[id] : '';
  }

  function isLocked(r) {
    return !!r.encrypted && !Object.prototype.hasOwnProperty.call(state.decrypted, String(r.id));
  }

  // ------------------------------------------------------------ 解密模块（Web Crypto）
  function cryptoReady() { return !!(window.crypto && window.crypto.subtle); }

  function hexToBytes(hex) {
    if (!/^[0-9a-fA-F]+$/.test(hex) || hex.length % 2) return new Uint8Array(0);
    var out = new Uint8Array(hex.length / 2);
    for (var i = 0; i < out.length; i++) out[i] = parseInt(hex.substr(i * 2, 2), 16);
    return out;
  }

  function b64ToBytes(b64) {
    try {
      var s = atob(String(b64 || ''));
      var out = new Uint8Array(s.length);
      for (var i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
      return out;
    } catch (e) { return new Uint8Array(0); }
  }

  async function deriveKey(password, salt, iterations) {
    var enc = new TextEncoder();
    var base = await crypto.subtle.importKey('raw', enc.encode(password),
      'PBKDF2', false, ['deriveBits']);
    var bits = await crypto.subtle.deriveBits(
      { name: 'PBKDF2', hash: 'SHA-256', salt: salt, iterations: iterations }, base, 256);
    return crypto.subtle.importKey('raw', bits,
      { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  }

  async function keystream(key, salt, length) {
    var out = new Uint8Array(length), off = 0, i = 0;
    var prefix = new TextEncoder().encode(KS_PREFIX);
    while (off < length) {
      var msg = new Uint8Array(prefix.length + salt.length + 4);
      msg.set(prefix, 0);
      msg.set(salt, prefix.length);
      new DataView(msg.buffer).setUint32(prefix.length + salt.length, i, false);
      var sig = new Uint8Array(await crypto.subtle.sign('HMAC', key, msg));
      var n = Math.min(sig.length, length - off);
      out.set(sig.subarray(0, n), off);
      off += n; i++;
    }
    return out;
  }

  /** 密钥错误 / 数据损坏时返回 null。 */
  async function decryptRecord(rec, password) {
    var salt = hexToBytes(String(rec.salt || ''));
    if (!salt.length) return null;
    var iterations = Number(rec.iter) || DEFAULT_ITER;
    try {
      var key = await deriveKey(password, salt, iterations);
      var cipher = b64ToBytes(rec.content);
      if (!cipher.length) return null;
      var ks = await keystream(key, salt, cipher.length);
      var plain = new Uint8Array(cipher.length);
      for (var i = 0; i < cipher.length; i++) plain[i] = cipher[i] ^ ks[i];
      var text = new TextDecoder('utf-8', { fatal: true }).decode(plain);
      if (text.indexOf(MAGIC) !== 0) return null;
      return text.slice(MAGIC.length);
    } catch (e) { return null; }
  }

  window.LogCrypto = {
    algo: 'PBKDF2-HMAC-SHA256/KDF-HMAC-CTR-XOR-v1',
    iterations: DEFAULT_ITER,
    isReady: cryptoReady,
    decryptRecord: decryptRecord
  };

  /** 用密钥尝试解密所有尚未解锁的条目，缓存明文到内存，返回新解锁条数。 */
  async function applyKey(password) {
    var targets = state.logs.filter(function (r) { return isLocked(r); });
    if (!targets.length) return 0;
    var results = await Promise.all(targets.map(async function (r) {
      return { id: String(r.id), text: await decryptRecord(r, password) };
    }));
    var ok = 0;
    results.forEach(function (x) {
      if (x.text !== null) { state.decrypted[x.id] = x.text; ok++; }
    });
    return ok;
  }

  async function unlock() {
    var pw = els.keyInput.value;
    if (!pw) { toast('请先输入密钥'); return; }
    if (!cryptoReady()) { toast('当前浏览器不支持 Web Crypto，请用 Chrome / Edge 打开'); return; }
    var total = state.logs.filter(function (r) { return r.encrypted; }).length;
    if (!total) { toast('当前没有加密日志'); return; }
    var label = els.unlockBtn.textContent;
    els.unlockBtn.disabled = true;
    els.unlockBtn.textContent = '解密中…';
    try {
      var ok = await applyKey(pw);
      if (ok) state.key = pw;
      render();
      toast(ok ? ('已解锁 ' + ok + ' 条加密日志，内容筛选已包含明文')
        : (Object.keys(state.decrypted).length ? '密钥已生效，加密日志均已解锁'
          : '密钥不正确，未能解密任何日志'));
    } catch (e) {
      toast('解密出错：' + (e && e.message ? e.message : e));
    } finally {
      els.unlockBtn.disabled = false;
      els.unlockBtn.textContent = label;
    }
  }

  function lock() {
    state.key = '';
    state.decrypted = {};
    els.keyInput.value = '';
    render();
    toast('已清除密钥，加密内容重新锁定');
  }

  function updateKeybox() {
    var total = state.logs.filter(function (r) { return r.encrypted; }).length;
    var done = state.logs.filter(function (r) {
      return r.encrypted && Object.prototype.hasOwnProperty.call(state.decrypted, String(r.id));
    }).length;
    if (!total) {
      els.keyHint.textContent = '当前没有加密日志。终端录入时可选择设置密钥。';
    } else if (done) {
      els.keyHint.textContent = '已解锁 ' + done + ' / ' + total + ' 条加密日志；明文已参与内容筛选，仅保存在本页内存中。';
    } else {
      els.keyHint.textContent = '有 ' + total + ' 条加密日志，输入密钥解锁后可查看明文并参与内容筛选。';
    }
    els.lockBtn.hidden = !done;
  }

  // ------------------------------------------------------------ 筛选与排序
  function filters() {
    return {
      q: els.q.value.trim().toLowerCase(),
      title: els.fTitle.value.trim().toLowerCase(),
      content: els.fContent.value.trim().toLowerCase(),
      version: els.fVersion.value,
      sort: els.sortBy.value
    };
  }

  function compareVersion(a, b) {
    return String(a.version || '').localeCompare(String(b.version || ''), undefined, { numeric: true, sensitivity: 'base' });
  }

  function getFiltered() {
    var f = filters();
    var list = state.logs.filter(function (r) {
      var version = String(r.version == null ? '' : r.version);
      var title = String(r.title == null ? '' : r.title);
      var content = textOf(r);
      var id = String(r.id == null ? '' : r.id);
      if (f.version && version !== f.version) return false;
      if (f.title && title.toLowerCase().indexOf(f.title) < 0) return false;
      if (f.content && content.toLowerCase().indexOf(f.content) < 0) return false;
      if (f.q && (version + ' ' + title + ' ' + content + ' ' + id).toLowerCase().indexOf(f.q) < 0) return false;
      return true;
    });

    var cmp = {
      'time-desc': function (a, b) { return String(b.created_at || '').localeCompare(String(a.created_at || '')); },
      'time-asc': function (a, b) { return String(a.created_at || '').localeCompare(String(b.created_at || '')); },
      'ver-desc': function (a, b) { return -compareVersion(a, b); },
      'ver-asc': compareVersion,
      'title': function (a, b) { return String(a.title || '').localeCompare(String(b.title || ''), 'zh-CN'); },
      'length': function (a, b) { return textOf(b).length - textOf(a).length; }
    }[f.sort];
    if (cmp) list.sort(cmp);
    return list;
  }

  // ------------------------------------------------------------ 渲染
  function renderOptions() {
    var keep = els.fVersion.value;
    var versions = Object.keys(versionCount(state.logs)).sort(compareVersionByName);
    var html = '<option value="">全部版本（' + versions.length + '）</option>';
    versions.forEach(function (v) {
      html += '<option value="' + escapeHtml(v) + '">' + escapeHtml(v || '(未标注)') + '</option>';
    });
    els.fVersion.innerHTML = html;
    els.fVersion.value = versions.indexOf(keep) >= 0 ? keep : '';
  }

  function compareVersionByName(a, b) {
    return a.localeCompare(b, undefined, { numeric: true, sensitivity: 'base' });
  }

  function renderChart() {
    var counts = versionCount(state.logs);
    var entries = Object.keys(counts).sort(function (a, b) { return counts[b] - counts[a] || compareVersionByName(a, b); });
    if (!entries.length) {
      els.chart.innerHTML = '<div class="chart-empty">暂无数据</div>';
      return;
    }
    var max = Math.max.apply(null, entries.map(function (v) { return counts[v]; }));
    els.chart.innerHTML = entries.map(function (v) {
      var hue = hueOf(v);
      var pct = Math.max(6, Math.round(counts[v] / max * 100));
      return '<div class="chart-row" data-version="' + escapeHtml(v) + '" style="--hue:' + hue + '" title="点击筛选该版本">' +
        '<div class="chart-top"><span class="chart-label">' + escapeHtml(v || '(未标注)') + '</span>' +
        '<span class="chart-num">' + counts[v] + ' 条</span></div>' +
        '<div class="chart-track"><div class="chart-bar" style="width:' + pct + '%"></div></div></div>';
    }).join('');
  }

  function renderStats(list) {
    var counts = versionCount(state.logs);
    els.statTotal.textContent = state.logs.length;
    els.statVersions.textContent = Object.keys(counts).length;
    els.statShown.textContent = list.length;
    var latest = state.logs.slice().sort(function (a, b) {
      return String(b.created_at || '').localeCompare(String(a.created_at || ''));
    })[0];
    els.statLatest.textContent = latest ? String(latest.created_at || '--').slice(0, 16) : '--';
    els.statLatestVer.textContent = latest
      ? String(latest.version || '-') + ' · ' + String(latest.title || '').slice(0, 14)
      : '暂无数据';
  }

  function cardHtml(r, i, kw) {
    var version = String(r.version == null ? '' : r.version);
    var hue = hueOf(version);
    var locked = isLocked(r);
    var content = textOf(r);
    var time = String(r.created_at == null ? '' : r.created_at);
    return '<article class="log-card" data-id="' + escapeHtml(r.id) + '" style="--hue:' + hue +
      ';animation-delay:' + Math.min(i * 25, 250) + 'ms">' +
      '<div class="card-top">' +
        '<span class="ver-chip" style="--hue:' + hue + '">' + highlight(version, kw) + '</span>' +
        (r.encrypted ? '<span class="enc-chip">◈ ' + (locked ? '加密' : '已解锁') + '</span>' : '') +
        '<span class="card-id">#' + escapeHtml(r.id) + '</span>' +
        '<span class="card-time">' + escapeHtml(time.slice(0, 16)) + '</span>' +
      '</div>' +
      '<h3>' + highlight(r.title, kw) + '</h3>' +
      (locked
        ? '<p class="card-content locked-content">◈ 内容已加密，输入密钥解锁后展示明文</p>'
        : '<p class="card-content">' + highlight(content, kw) + '</p>') +
      '<div class="card-foot"><span>' + (locked ? '密文存储' : content.length + ' 字') +
        '</span><span class="card-more">' + (locked ? '查看加密信息 →' : '查看详情 →') + '</span></div>' +
      '</article>';
  }

  function render() {
    var f = filters();
    var list = getFiltered();
    els.logList.classList.toggle('timeline', state.view === 'timeline');
    els.logList.innerHTML = list.map(function (r, i) { return cardHtml(r, i, f.q); }).join('');
    els.countBadge.textContent = list.length + ' / ' + state.logs.length + ' 条';
    els.listTitle.textContent = (f.q || f.title || f.content || f.version) ? '筛选结果' : '全部日志';
    els.empty.hidden = list.length > 0;
    if (!list.length) {
      if (!state.logs.length) {
        els.emptyTitle.textContent = '暂无日志数据';
        els.emptyDesc.textContent = '在终端运行 log_manager.py 录入日志，再点击右上角「读取最新」。';
      } else {
        els.emptyTitle.textContent = '没有符合条件的日志';
        els.emptyDesc.textContent = '试试调整筛选条件，或点击「清空条件」。';
      }
    }
    renderStats(list);
    updateKeybox();
  }

  function renderAll() {
    renderOptions();
    renderChart();
    render();
  }

  // ------------------------------------------------------------ 详情弹窗
  function openModal(rec) {
    state.current = rec;
    var hue = hueOf(rec.version);
    var locked = isLocked(rec);
    var content = textOf(rec);
    els.modalVer.textContent = String(rec.version || '(未标注)');
    els.modalVer.style.setProperty('--hue', hue);
    els.modalTitle.textContent = String(rec.title || '(无标题)');
    els.modalMeta.innerHTML = '<span>编号 ' + escapeHtml(rec.id) + '</span>' +
      '<span>录入时间 ' + escapeHtml(rec.created_at) + '</span>' +
      '<span>' + (locked ? '◈ 内容已加密' : '共 ' + content.length + ' 字') + '</span>';
    els.modalBody.classList.toggle('locked', locked);
    els.modalBody.textContent = locked
      ? '该日志内容已加密存储。请在左侧「加密日志密钥」输入密钥解锁后查看明文。'
      : content;
    els.copyBtn.disabled = locked;
    els.modal.hidden = false;
    document.body.style.overflow = 'hidden';
  }

  function closeModal() {
    els.modal.hidden = true;
    state.current = null;
    document.body.style.overflow = '';
  }

  // ------------------------------------------------------------ 导出
  function download(filename, text, mime) {
    var blob = new Blob([text], { type: mime + ';charset=utf-8' });
    var url = URL.createObjectURL(blob);
    var a = document.createElement('a');
    a.href = url; a.download = filename;
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(function () { URL.revokeObjectURL(url); }, 1500);
  }

  function stamp() {
    var d = new Date(), p = function (n) { return n < 10 ? '0' + n : '' + n; };
    return '' + d.getFullYear() + p(d.getMonth() + 1) + p(d.getDate()) + '-' + p(d.getHours()) + p(d.getMinutes());
  }

  function statusOf(r) {
    if (!r.encrypted) return '明文';
    return isLocked(r) ? '加密（未解锁）' : '已解锁';
  }

  function exportCsv() {
    var list = getFiltered();
    if (!list.length) { toast('当前没有可导出的日志'); return; }
    var q = function (v) { return '"' + String(v == null ? '' : v).replace(/"/g, '""') + '"'; };
    var rows = [['编号', '版本号', '标题', '录入时间', '内容（当前展示）', '字数', '状态'].map(q).join(',')];
    list.forEach(function (r) {
      var text = textOf(r);
      rows.push([r.id, r.version, r.title, r.created_at, text, text.length, statusOf(r)].map(q).join(','));
    });
    download('日志_' + stamp() + '.csv', '\ufeff' + rows.join('\r\n'), 'text/csv');
    toast('已导出 ' + list.length + ' 条日志为 CSV');
  }

  function exportJson() {
    var list = getFiltered();
    if (!list.length) { toast('当前没有可导出的日志'); return; }
    var logs = list.map(function (r) {
      var o = {};
      Object.keys(r).forEach(function (k) { o[k] = r[k]; });
      o.display_content = textOf(r);
      o.status = statusOf(r);
      return o;
    });
    var payload = {
      exported_at: new Date().toLocaleString('zh-CN'),
      filter: filters(), count: list.length,
      note: 'content 字段保持原始存储值（加密时为密文）；display_content 为当前展示的明文',
      logs: logs
    };
    download('日志_' + stamp() + '.json', JSON.stringify(payload, null, 2), 'application/json');
    toast('已导出 ' + list.length + ' 条日志为 JSON');
  }

  // ------------------------------------------------------------ 主题与数据重载
  function applyTheme(t) {
    document.documentElement.setAttribute('data-theme', t);
    els.themeBtn.textContent = t === 'dark' ? '☀ 浅色' : '◐ 深色';
    try { localStorage.setItem('log-theme', t); } catch (e) { /* file:// 下可能禁用 */ }
  }

  function reloadData() {
    var s = document.createElement('script');
    s.src = 'logs.js?v=' + Date.now();
    s.onload = async function () {
      state.logs = getLogs();
      // 清掉已删除条目的明文缓存
      var ids = {};
      state.logs.forEach(function (r) { ids[String(r.id)] = 1; });
      Object.keys(state.decrypted).forEach(function (k) { if (!ids[k]) delete state.decrypted[k]; });
      if (state.key && cryptoReady()) {
        try { await applyKey(state.key); } catch (e) { /* 静默保留已有明文 */ }
      }
      renderAll();
      toast('已读取最新数据，共 ' + state.logs.length + ' 条日志');
      s.remove();
    };
    s.onerror = function () {
      toast('未找到 logs.js，请确认它与网页在同一目录');
      s.remove();
    };
    document.head.appendChild(s);
  }

  // ------------------------------------------------------------ 事件绑定
  function bind() {
    var onInput = debounce(render, 140);
    [els.q, els.fTitle, els.fContent].forEach(function (el) { el.addEventListener('input', onInput); });
    els.fVersion.addEventListener('change', render);
    els.sortBy.addEventListener('change', render);

    els.unlockBtn.addEventListener('click', unlock);
    els.lockBtn.addEventListener('click', lock);
    els.keyInput.addEventListener('keydown', function (e) { if (e.key === 'Enter') unlock(); });

    els.viewSwitch.addEventListener('click', function (e) {
      var btn = e.target.closest('button[data-view]');
      if (!btn) return;
      state.view = btn.dataset.view;
      Array.prototype.forEach.call(els.viewSwitch.children, function (b) { b.classList.toggle('active', b === btn); });
      render();
    });

    els.resetBtn.addEventListener('click', function () {
      els.q.value = ''; els.fTitle.value = ''; els.fContent.value = '';
      els.fVersion.value = ''; els.sortBy.value = 'time-desc';
      render(); toast('已清空筛选条件');
    });

    els.reloadBtn.addEventListener('click', reloadData);
    els.themeBtn.addEventListener('click', function () {
      applyTheme(document.documentElement.getAttribute('data-theme') === 'dark' ? 'light' : 'dark');
    });
    els.exportCsv.addEventListener('click', exportCsv);
    els.exportJson.addEventListener('click', exportJson);

    els.chart.addEventListener('click', function (e) {
      var row = e.target.closest('.chart-row');
      if (!row) return;
      els.fVersion.value = row.dataset.version === els.fVersion.value ? '' : row.dataset.version;
      render();
    });

    els.logList.addEventListener('click', function (e) {
      var card = e.target.closest('.log-card');
      if (!card) return;
      var rec = state.logs.find(function (r) { return String(r.id) === card.dataset.id; });
      if (rec) openModal(rec);
    });

    els.modal.addEventListener('click', function (e) { if (e.target.dataset.close) closeModal(); });
    els.modalClose.addEventListener('click', closeModal);
    document.addEventListener('keydown', function (e) { if (e.key === 'Escape' && !els.modal.hidden) closeModal(); });

    els.copyBtn.addEventListener('click', function () {
      if (!state.current) return;
      var text = textOf(state.current);
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).then(function () { toast('已复制日志内容'); },
          function () { fallbackCopy(text); });
      } else { fallbackCopy(text); }
    });
  }

  function fallbackCopy(text) {
    var ta = document.createElement('textarea');
    ta.value = text; ta.style.position = 'fixed'; ta.style.opacity = '0';
    document.body.appendChild(ta); ta.select();
    try { document.execCommand('copy'); toast('已复制日志内容'); }
    catch (e) { toast('复制失败，请手动选中内容'); }
    ta.remove();
  }

  function init() {
    var theme = 'light';
    toast("The data has been undated");
    try { theme = localStorage.getItem('log-theme') || 'light'; } catch (e) { /* ignore */ }
    applyTheme(theme);
    state.logs = getLogs();
    bind();
    renderAll();
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
  else init();
})();
