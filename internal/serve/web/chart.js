// Severity trend grafiği: yığılmış alan, saf SVG (dış kütüphane yok). Tüm metin textContent/setAttribute ile basılır.
(function () {
  'use strict';
  var NS = 'http://www.w3.org/2000/svg';
  var SEV = ['info', 'low', 'medium', 'high', 'critical']; // alttan üste
  var COL = { critical: '#ff3b6b', high: '#ff8a3d', medium: '#f5c542', low: '#4ade80', info: '#60a5fa' };

  function el(name, attrs, parent) {
    var e = document.createElementNS(NS, name);
    for (var k in attrs) if (Object.prototype.hasOwnProperty.call(attrs, k)) e.setAttribute(k, String(attrs[k]));
    if (parent) parent.appendChild(e);
    return e;
  }
  function fmtTime(iso) {
    var d = new Date(iso);
    if (isNaN(d)) return iso;
    var p = function (n) { return (n < 10 ? '0' : '') + n; };
    return p(d.getDate()) + '.' + p(d.getMonth() + 1) + ' ' + p(d.getHours()) + ':' + p(d.getMinutes());
  }
  function niceMax(v) {
    if (v <= 5) return 5;
    var pow = Math.pow(10, Math.floor(Math.log10(v)));
    var f = v / pow;
    return (f <= 1 ? 1 : f <= 2 ? 2 : f <= 5 ? 5 : 10) * pow;
  }

  // draw(box, points, opts): points = [{id,time,counts{sev:n},total}], opts.onSelect(id), opts.selected
  function draw(box, points, opts) {
    while (box.firstChild) box.removeChild(box.firstChild);
    if (!points.length) {
      var em = document.createElement('div');
      em.className = 'empty';
      em.textContent = 'Henüz çalıştırma yok. `nobetci watch` ile geçmiş oluşturun.';
      box.appendChild(em);
      return;
    }
    var W = Math.max(480, box.clientWidth || 900), H = 260;
    var m = { l: 40, r: 16, t: 12, b: 28 };
    var iw = W - m.l - m.r, ih = H - m.t - m.b;
    var n = points.length;
    var max = niceMax(Math.max.apply(null, points.map(function (p) { return p.total; }).concat([1])));
    var xs = function (i) { return m.l + (n === 1 ? iw / 2 : (iw * i) / (n - 1)); };
    var ys = function (v) { return m.t + ih - (ih * v) / max; };

    var svg = el('svg', { viewBox: '0 0 ' + W + ' ' + H, role: 'img', 'aria-label': 'Severity trend grafiği' });
    var defs = el('defs', {}, svg);
    SEV.forEach(function (s) {
      var g = el('linearGradient', { id: 'g-' + s, x1: 0, y1: 0, x2: 0, y2: 1 }, defs);
      el('stop', { offset: '0%', 'stop-color': COL[s], 'stop-opacity': 0.85 }, g);
      el('stop', { offset: '100%', 'stop-color': COL[s], 'stop-opacity': 0.35 }, g);
    });
    // Izgara + y ekseni
    for (var t = 0; t <= 4; t++) {
      var v = (max * t) / 4, y = ys(v);
      el('line', { x1: m.l, x2: W - m.r, y1: y, y2: y, stroke: '#222e45', 'stroke-width': 1, 'stroke-dasharray': t ? '3 4' : '' }, svg);
      var tx = el('text', { x: m.l - 8, y: y + 4, 'text-anchor': 'end', fill: '#8493ad', 'font-size': 10, 'font-family': 'monospace' }, svg);
      tx.textContent = String(Math.round(v));
    }
    // x etiketleri (en çok ~7)
    var step = Math.max(1, Math.ceil(n / 7));
    points.forEach(function (p, i) {
      if (i % step && i !== n - 1) return;
      var tl = el('text', { x: xs(i), y: H - 8, 'text-anchor': 'middle', fill: '#8493ad', 'font-size': 10, 'font-family': 'monospace' }, svg);
      tl.textContent = fmtTime(p.time);
    });
    // Yığılmış alanlar
    var cum = points.map(function () { return 0; });
    SEV.forEach(function (s) {
      var low = cum.slice();
      points.forEach(function (p, i) { cum[i] += p.counts[s] || 0; });
      if (n === 1) {
        var x = xs(0), w = Math.min(46, iw / 2);
        el('rect', { x: x - w / 2, y: ys(cum[0]), width: w, height: Math.max(0, ys(low[0]) - ys(cum[0])), fill: 'url(#g-' + s + ')' }, svg);
        return;
      }
      var d = 'M' + xs(0) + ' ' + ys(cum[0]);
      for (var i = 1; i < n; i++) d += ' L' + xs(i) + ' ' + ys(cum[i]);
      for (var j = n - 1; j >= 0; j--) d += ' L' + xs(j) + ' ' + ys(low[j]);
      el('path', { d: d + ' Z', fill: 'url(#g-' + s + ')' }, svg);
      var top = 'M' + xs(0) + ' ' + ys(cum[0]);
      for (var k = 1; k < n; k++) top += ' L' + xs(k) + ' ' + ys(cum[k]);
      el('path', { d: top, fill: 'none', stroke: COL[s], 'stroke-width': 1.5 }, svg);
    });
    // Seçili çalıştırma işaretçisi
    points.forEach(function (p, i) {
      if (p.id !== opts.selected) return;
      el('line', { x1: xs(i), x2: xs(i), y1: m.t, y2: m.t + ih, stroke: '#5eead4', 'stroke-width': 1.5, 'stroke-dasharray': '4 3' }, svg);
      el('circle', { cx: xs(i), cy: ys(p.total), r: 4.5, fill: '#0b0f17', stroke: '#5eead4', 'stroke-width': 2 }, svg);
    });
    // Hover katmanı
    var hl = el('line', { x1: 0, x2: 0, y1: m.t, y2: m.t + ih, stroke: '#d7e0f0', 'stroke-width': 1, opacity: 0 }, svg);
    var hit = el('rect', { x: m.l, y: m.t, width: iw, height: ih, fill: 'transparent', cursor: 'pointer' }, svg);
    box.appendChild(svg);
    var tip = document.createElement('div');
    tip.className = 'tip';
    tip.hidden = true;
    box.appendChild(tip);

    function idxAt(ev) {
      var r = svg.getBoundingClientRect();
      var x = ((ev.clientX - r.left) / r.width) * W;
      var best = 0, bd = Infinity;
      for (var i = 0; i < n; i++) { var dd = Math.abs(xs(i) - x); if (dd < bd) { bd = dd; best = i; } }
      return best;
    }
    hit.addEventListener('mousemove', function (ev) {
      var i = idxAt(ev), p = points[i];
      hl.setAttribute('x1', xs(i)); hl.setAttribute('x2', xs(i)); hl.setAttribute('opacity', 0.35);
      while (tip.firstChild) tip.removeChild(tip.firstChild);
      var h = document.createElement('div');
      var b = document.createElement('b'); b.textContent = fmtTime(p.time);
      h.appendChild(b); h.appendChild(document.createTextNode('  toplam ' + p.total));
      tip.appendChild(h);
      SEV.slice().reverse().forEach(function (s) {
        var r = document.createElement('div'); r.className = 'r';
        r.style.setProperty('--c', COL[s]);
        var a = document.createElement('span'); a.textContent = s;
        var c = document.createElement('span'); c.textContent = String(p.counts[s] || 0);
        r.appendChild(a); r.appendChild(c); tip.appendChild(r);
      });
      tip.hidden = false;
      var br = box.getBoundingClientRect(), sr = svg.getBoundingClientRect();
      var px = (xs(i) / W) * sr.width + (sr.left - br.left);
      var left = px + 14;
      if (left + tip.offsetWidth > br.width) left = px - tip.offsetWidth - 14;
      tip.style.left = Math.max(0, left) + 'px';
      tip.style.top = '8px';
    });
    hit.addEventListener('mouseleave', function () { tip.hidden = true; hl.setAttribute('opacity', 0); });
    hit.addEventListener('click', function (ev) { if (opts.onSelect) opts.onSelect(points[idxAt(ev)].id); });
  }

  window.NBChart = { draw: draw, COL: COL, SEV: SEV, fmtTime: fmtTime };
})();
