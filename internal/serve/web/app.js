// Nöbetçi paneli. Kullanıcı/bulgu verisi YALNIZ textContent/DOM düğümleriyle basılır; HTML ayrıştıran hiçbir API kullanılmaz.
(function () {
  'use strict';
  var SEVS = ['critical', 'high', 'medium', 'low', 'info'];
  var RANK = { critical: 5, high: 4, medium: 3, low: 2, info: 1 };
  var S = { runs: [], sel: null, findings: [], sevOn: {}, tag: '', proto: '', q: '', sortKey: 'sev', sortDir: -1, openFP: null, tab: 'findings' };

  function $(id) { return document.getElementById(id); }
  // h: güvenli DOM üretici. Dizgeler textContent düğümü olur; "on*" yok, href yalnız http(s).
  function h(tag, attrs) {
    var e = document.createElement(tag);
    if (attrs) for (var k in attrs) {
      if (!Object.prototype.hasOwnProperty.call(attrs, k)) continue;
      var v = attrs[k];
      if (v == null || v === false) continue;
      if (k === 'class') e.className = v;
      else if (k === 'text') e.textContent = v;
      else if (k === 'href') { if (/^https?:\/\//i.test(v)) { e.setAttribute('href', v); e.setAttribute('rel', 'noopener noreferrer'); e.setAttribute('target', '_blank'); } }
      else if (k.slice(0, 2) === 'on') continue;
      else e.setAttribute(k, v === true ? '' : String(v));
    }
    for (var i = 2; i < arguments.length; i++) {
      var c = arguments[i];
      if (c == null || c === false) continue;
      e.appendChild(typeof c === 'string' || typeof c === 'number' ? document.createTextNode(String(c)) : c);
    }
    return e;
  }
  function clear(n) { while (n.firstChild) n.removeChild(n.firstChild); return n; }
  function api(path) {
    return fetch(path, { credentials: 'same-origin', headers: { Accept: 'application/json' } }).then(function (r) {
      if (!r.ok) throw new Error(path + ' → ' + r.status);
      return r.json();
    });
  }
  function fmt(iso) {
    var d = new Date(iso);
    return isNaN(d) ? String(iso) : d.toLocaleString('tr-TR', { dateStyle: 'short', timeStyle: 'short' });
  }
  function sevBadge(s) { return h('span', { class: 'badge s-' + s, text: String(s).toUpperCase() }); }
  function badgeEl(b) {
    var cls = 'bd ' + String(b.fw).toLowerCase();
    return b.href ? h('a', { class: cls, href: b.href, text: b.text }) : h('span', { class: cls, text: b.text });
  }
  function notice(msg) { var n = $('notice'); n.textContent = msg; n.hidden = !msg; }

  // ---- Üst kartlar ----
  function renderCards(run) {
    var box = clear($('cards'));
    if (!run) return;
    box.appendChild(h('div', { class: 'card total' }, h('div', { class: 'l', text: 'TOPLAM' }), h('div', { class: 'n', text: run.total }), h('div', { class: 'd', text: fmt(run.time) })));
    SEVS.forEach(function (s) {
      var c = h('div', { class: 'card btn ' + s, role: 'button', tabindex: 0, 'aria-pressed': String(!!S.sevOn[s]) },
        h('div', { class: 'l', text: s.toUpperCase() }), h('div', { class: 'n', text: run.counts[s] || 0 }), h('div', { class: 'd', text: 'filtrele' }));
      var tgl = function () { S.sevOn[s] = !S.sevOn[s]; showTab('findings'); renderCards(run); renderFilters(); renderTable(); };
      c.addEventListener('click', tgl);
      c.addEventListener('keydown', function (e) { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); tgl(); } });
      box.appendChild(c);
    });
    box.appendChild(h('div', { class: 'card new' }, h('div', { class: 'l', text: 'YENİ' }), h('div', { class: 'n', text: run.baseline ? '–' : run.new }), h('div', { class: 'd', text: run.baseline ? 'ilk çalıştırma' : 'önceki turdan' })));
    box.appendChild(h('div', { class: 'card resolved' }, h('div', { class: 'l', text: 'ÇÖZÜLEN' }), h('div', { class: 'n', text: run.baseline ? '–' : run.resolved }), h('div', { class: 'd', text: run.baseline ? '' : 'önceki turdan' })));
  }

  // ---- Zaman çizelgesi ----
  function renderTimeline() {
    var box = clear($('timeline'));
    S.runs.slice().reverse().forEach(function (r) {
      var total = Math.max(1, r.total);
      var mini = h('div', { class: 'mini' });
      SEVS.forEach(function (s) {
        var seg = h('i'); seg.style.width = ((r.counts[s] || 0) * 100 / total) + '%'; seg.style.background = NBChart.COL[s]; mini.appendChild(seg);
      });
      var b = h('button', { class: 'run', role: 'option', 'aria-selected': String(r.id === S.sel), type: 'button' },
        h('div', { class: 't', text: fmt(r.time) }),
        h('div', { class: 's', text: (r.source === 'watch' ? 'nöbet' : 'rapor') + (r.round ? ' #' + r.round : '') + ' · ' + r.total + ' bulgu' }),
        h('div', { class: 'pm' }, h('span', { class: 'n', text: r.baseline ? 'ilk' : '+' + r.new }), h('span', { class: 'r', text: r.baseline ? '' : '−' + r.resolved })),
        mini);
      b.addEventListener('click', function () { select(r.id); });
      box.appendChild(b);
    });
  }

  function drawChart() {
    var pts = S.runs.map(function (r) { return { id: r.id, time: r.time, counts: r.counts, total: r.total }; });
    NBChart.draw($('chartbox'), pts, { selected: S.sel, onSelect: select });
  }
  function renderLegend() {
    var l = clear($('legend'));
    SEVS.forEach(function (s) { var sp = h('span', { text: s }); sp.style.setProperty('--c', NBChart.COL[s]); l.appendChild(sp); });
  }

  // ---- Bulgu tablosu ----
  function uniq(arr) { var o = {}; arr.forEach(function (x) { if (x) o[x] = 1; }); return Object.keys(o).sort(); }
  function fillSelect(sel, label, values, cur) {
    clear(sel);
    sel.appendChild(h('option', { value: '', text: label }));
    values.forEach(function (v) { sel.appendChild(h('option', { value: v, text: v, selected: v === cur })); });
  }
  function renderFilters() {
    var chips = clear($('sevchips'));
    SEVS.forEach(function (s) {
      var n = S.findings.filter(function (f) { return f.severity === s; }).length;
      var c = h('button', { class: 'chip', type: 'button', 'aria-pressed': String(!!S.sevOn[s]), text: s + ' ' + n });
      c.addEventListener('click', function () { S.sevOn[s] = !S.sevOn[s]; renderCards(curRun()); renderFilters(); renderTable(); });
      chips.appendChild(c);
    });
    var tags = [], protos = [];
    S.findings.forEach(function (f) { tags = tags.concat(f.tags); protos.push(f.protocol); });
    fillSelect($('tagsel'), 'tümü', uniq(tags), S.tag);
    fillSelect($('protosel'), 'tümü', uniq(protos), S.proto);
  }
  function curRun() { return S.runs.filter(function (r) { return r.id === S.sel; })[0]; }
  function anySev() { return SEVS.some(function (s) { return S.sevOn[s]; }); }
  function visible() {
    var q = S.q.toLowerCase(), on = anySev();
    var out = S.findings.filter(function (f) {
      if (on && !S.sevOn[f.severity]) return false;
      if (S.tag && f.tags.indexOf(S.tag) < 0) return false;
      if (S.proto && f.protocol !== S.proto) return false;
      if (q) {
        var hay = (f.template_id + ' ' + f.name + ' ' + f.target + ' ' + f.location + ' ' + f.evidence + ' ' + f.tags.join(' ')).toLowerCase();
        if (hay.indexOf(q) < 0) return false;
      }
      return true;
    });
    var k = S.sortKey, d = S.sortDir;
    out.sort(function (a, b) {
      var x, y;
      if (k === 'sev') { x = RANK[a.severity]; y = RANK[b.severity]; } else { x = String(a[k] || '').toLowerCase(); y = String(b[k] || '').toLowerCase(); }
      if (x < y) return -d; if (x > y) return d;
      return a.template_id < b.template_id ? -1 : 1;
    });
    return out;
  }
  var COLS = [['sev', 'Seviye'], ['template_id', 'Kimlik'], ['name', 'Ad'], ['target', 'Hedef'], ['location', 'Konum']];
  function renderTable() {
    var thead = clear($('ftable').tHead), tr = h('tr');
    COLS.forEach(function (c) {
      var arrow = S.sortKey === c[0] ? (S.sortDir > 0 ? ' ▲' : ' ▼') : '';
      var th = h('th', { class: 'sortable', scope: 'col', text: c[1] + arrow, 'aria-sort': S.sortKey === c[0] ? (S.sortDir > 0 ? 'ascending' : 'descending') : 'none' });
      th.addEventListener('click', function () {
        if (S.sortKey === c[0]) S.sortDir = -S.sortDir; else { S.sortKey = c[0]; S.sortDir = c[0] === 'sev' ? -1 : 1; }
        renderTable();
      });
      tr.appendChild(th);
    });
    thead.appendChild(tr);
    var rows = visible(), body = clear($('ftable').tBodies[0]);
    $('count').textContent = rows.length + ' / ' + S.findings.length + ' bulgu';
    if (!rows.length) {
      body.appendChild(h('tr', { class: 'empty-row' }, h('td', { colspan: COLS.length, text: S.findings.length ? 'Filtrelerle eşleşen bulgu yok.' : 'Bu çalıştırmada bulgu yok.' })));
      return;
    }
    rows.forEach(function (f) {
      var r = h('tr', { class: f.fp === S.openFP ? 'sel' : '', tabindex: 0 },
        h('td', null, sevBadge(f.severity)), h('td', { class: 'mono id', text: f.template_id }), h('td', { text: f.name }),
        h('td', { class: 'mono', text: f.target }), h('td', { class: 'mono', text: f.location }));
      var open = function () { openDetail(f); renderTable(); };
      r.addEventListener('click', open);
      r.addEventListener('keydown', function (e) { if (e.key === 'Enter') open(); });
      body.appendChild(r);
    });
  }

  // ---- Ayrıntı paneli ----
  function section(title, node) { return [h('h4', { text: title }), node]; }
  function append(parent, arr) { arr.forEach(function (n) { parent.appendChild(n); }); }
  function openDetail(f) {
    S.openFP = f.fp;
    var d = $('d-sev'); d.className = 'badge s-' + f.severity; d.textContent = f.severity.toUpperCase();
    var b = clear($('d-body'));
    b.appendChild(h('h3', { text: f.name }));
    b.appendChild(h('div', { class: 'fid', text: f.template_id }));
    if (f.badges.length) { var bw = h('div', { class: 'mono' }); f.badges.forEach(function (x) { bw.appendChild(badgeEl(x)); }); append(b, section('Sınıflandırma', bw)); }
    append(b, section('Hedef / konum', h('div', { class: 'kv' }, h('div', null, h('b', { text: 'hedef ' }), f.target), h('div', null, h('b', { text: 'konum ' }), f.location), f.protocol ? h('div', null, h('b', { text: 'protokol ' }), f.protocol) : null)));
    if (f.description) append(b, section('Açıklama', h('p', { text: f.description })));
    if (f.evidence) append(b, section('Kanıt', h('pre', { class: 'ev', text: f.evidence })));
    if (f.extracted && Object.keys(f.extracted).length) {
      var kv = h('div', { class: 'kv' });
      Object.keys(f.extracted).sort().forEach(function (k) { kv.appendChild(h('div', null, h('b', { text: k + ' ' }), f.extracted[k].join(', '))); });
      append(b, section('Çıkarılan değerler', kv));
    }
    if (f.remediation) append(b, section('Çözüm', h('div', { class: 'fix' }, h('p', { text: f.remediation }))));
    if (f.tags.length) append(b, section('Etiketler', h('div', null, f.tags.map(function (t) { return h('span', { class: 'tag', text: '#' + t }); }))));
    if (f.references.length) {
      var ul = h('ul');
      f.references.forEach(function (r) { ul.appendChild(h('li', null, r.href ? h('a', { href: r.href, text: r.text }) : h('span', { class: 'mono', text: r.text }))); });
      append(b, section('Referanslar', ul));
    }
    $('drawer').hidden = false;
  }
  function closeDetail() { S.openFP = null; $('drawer').hidden = true; renderTable(); }

  // ---- Fark görünümü ----
  function renderDiffSelects() {
    var opts = S.runs.slice().reverse();
    ['diff-from', 'diff-to'].forEach(function (id) {
      var s = clear($(id));
      opts.forEach(function (r) { s.appendChild(h('option', { value: r.id, text: fmt(r.time) + ' · ' + r.total + ' bulgu · ' + r.source })); });
    });
    var i = S.runs.map(function (r) { return r.id; }).indexOf(S.sel);
    $('diff-to').value = S.sel;
    $('diff-from').value = i > 0 ? S.runs[i - 1].id : S.sel;
  }
  function diffGroup(title, cls, list) {
    var wrap = h('div');
    wrap.appendChild(h('div', { class: 'dgroup ' + cls, text: title + ' (' + list.length + ')' }));
    var tb = h('tbody');
    if (!list.length) tb.appendChild(h('tr', { class: 'empty-row' }, h('td', { colspan: 4, text: 'Yok.' })));
    list.forEach(function (f) {
      var tr = h('tr', null, h('td', null, sevBadge(f.severity)), h('td', { class: 'mono id', text: f.template_id }), h('td', { text: f.name }), h('td', { class: 'mono', text: f.location }));
      tr.addEventListener('click', function () { openDetail(f); });
      tb.appendChild(tr);
    });
    var t = h('table', { class: 'ft' }, h('thead', null, h('tr', null, h('th', { text: 'Seviye' }), h('th', { text: 'Kimlik' }), h('th', { text: 'Ad' }), h('th', { text: 'Konum' }))), tb);
    wrap.appendChild(h('div', { class: 'tablewrap' }, t));
    return wrap;
  }
  function loadDiff() {
    var a = $('diff-from').value, b = $('diff-to').value;
    if (!a || !b) return;
    api('/api/diff?from=' + encodeURIComponent(a) + '&to=' + encodeURIComponent(b)).then(function (d) {
      $('diff-count').textContent = d.new.length + ' yeni · ' + d.resolved.length + ' çözülen · ' + d.unchanged + ' değişmeyen';
      var body = clear($('diff-body'));
      body.appendChild(diffGroup('YENİ', 'new', d.new));
      body.appendChild(diffGroup('ÇÖZÜLEN', 'resolved', d.resolved));
    }).catch(fail);
  }

  // ---- Uyum ----
  function loadCompliance() {
    if (!S.sel) return;
    api('/api/compliance/' + encodeURIComponent(S.sel)).then(function (d) {
      var th = clear($('ctable').tHead);
      th.appendChild(h('tr', null, h('th', { text: 'Çerçeve' }), h('th', { text: 'Kontrol' }), h('th', { text: 'Bulgu' }), h('th', { text: 'Şablonlar' })));
      var tb = clear($('ctable').tBodies[0]);
      if (!d.rows.length) tb.appendChild(h('tr', { class: 'empty-row' }, h('td', { colspan: 4, text: 'İhlal edilen kontrol yok.' })));
      d.rows.forEach(function (r) {
        tb.appendChild(h('tr', null, h('td', null, h('span', { class: 'bd ' + r.framework.split(' ')[0].toLowerCase(), text: r.framework })), h('td', { class: 'mono', text: r.control }), h('td', { class: 'mono', text: r.findings }), h('td', { class: 'mono', text: r.templates.join(', ') })));
      });
    }).catch(fail);
  }

  // ---- Sekmeler / akış ----
  function showTab(t) {
    S.tab = t;
    ['findings', 'diff', 'compliance'].forEach(function (x) { $('view-' + x).hidden = x !== t; });
    Array.prototype.forEach.call(document.querySelectorAll('.tab'), function (b) { b.setAttribute('aria-selected', String(b.getAttribute('data-tab') === t)); });
    if (t === 'diff') { renderDiffSelects(); loadDiff(); }
    if (t === 'compliance') loadCompliance();
  }
  function fail(e) { notice('Hata: ' + (e && e.message ? e.message : e)); }

  function select(id) {
    S.sel = id;
    S.openFP = null; $('drawer').hidden = true;
    api('/api/runs/' + encodeURIComponent(id)).then(function (d) {
      S.findings = d.findings;
      renderCards(d.run); renderTimeline(); drawChart(); renderFilters(); renderTable();
      $('meta').textContent = '';
      $('meta').appendChild(h('div', null, h('b', { text: S.runs.length }), ' çalıştırma'));
      $('meta').appendChild(h('div', { text: 'seçili: ' + fmt(d.run.time) }));
      if (S.tab === 'diff') { renderDiffSelects(); loadDiff(); }
      if (S.tab === 'compliance') loadCompliance();
    }).catch(fail);
  }

  function init() {
    renderLegend();
    $('q').addEventListener('input', function (e) { S.q = e.target.value; renderTable(); });
    $('tagsel').addEventListener('change', function (e) { S.tag = e.target.value; renderTable(); });
    $('protosel').addEventListener('change', function (e) { S.proto = e.target.value; renderTable(); });
    $('diff-from').addEventListener('change', loadDiff);
    $('diff-to').addEventListener('change', loadDiff);
    $('d-close').addEventListener('click', closeDetail);
    document.addEventListener('keydown', function (e) { if (e.key === 'Escape' && !$('drawer').hidden) closeDetail(); });
    Array.prototype.forEach.call(document.querySelectorAll('.tab'), function (b) { b.addEventListener('click', function () { showTab(b.getAttribute('data-tab')); }); });
    var rt; window.addEventListener('resize', function () { clearTimeout(rt); rt = setTimeout(drawChart, 120); });
    api('/api/runs').then(function (d) {
      S.runs = d.runs;
      if (!S.runs.length) { notice('Henüz çalıştırma bulunamadı. `nobetci watch --state-dir …` ya da --reports ile *.json raporları verin.'); drawChart(); renderTable(); return; }
      renderTimeline(); drawChart();
      select(S.runs[S.runs.length - 1].id);
    }).catch(fail);
  }
  init();
})();
