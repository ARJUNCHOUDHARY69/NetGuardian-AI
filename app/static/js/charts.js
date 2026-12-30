/* NetGuardian AI — Calm Editorial HiDPI Canvas Charts (Warm Charcoal & Terracotta Palette) */

window.NGCharts = (function () {
  function setupCanvas(canvas, heightPx) {
    const dpr = window.devicePixelRatio || 1;
    const parentStyle = getComputedStyle(canvas.parentElement);
    const padX = (parseFloat(parentStyle.paddingLeft) || 0) + (parseFloat(parentStyle.paddingRight) || 0);
    const w = Math.max(200, Math.floor(canvas.parentElement.clientWidth - padX));
    const h = heightPx || parseInt(canvas.getAttribute('height'), 10) || 220;
    canvas.width = Math.round(w * dpr);
    canvas.height = Math.round(h * dpr);
    canvas.style.width = w + 'px';
    canvas.style.height = h + 'px';
    const ctx = canvas.getContext('2d');
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    return { ctx, w, h };
  }

  function drawRadialGauge(canvas, value, label, sublabel) {
    if (!canvas) return;
    const { ctx, w, h } = setupCanvas(canvas, 195);
    const cx = w / 2, cy = h * 0.56, r = Math.min(w, h) * 0.37;
    const pct = Math.max(0, Math.min(100, Number(value) || 0));
    const color = pct >= 80 ? '#6fa87a' : (pct >= 60 ? '#d4a259' : (pct >= 45 ? '#d98254' : '#cf6b63'));

    ctx.clearRect(0, 0, w, h);
    const startA = Math.PI * 0.78;
    const endA = Math.PI * 2.22;
    const sweep = endA - startA;

    ctx.beginPath();
    ctx.arc(cx, cy, r, startA, endA);
    ctx.strokeStyle = '#33312d';
    ctx.lineWidth = 11;
    ctx.lineCap = 'round';
    ctx.stroke();

    if (pct > 0) {
      ctx.beginPath();
      ctx.arc(cx, cy, r, startA, startA + sweep * (pct / 100));
      ctx.strokeStyle = color;
      ctx.lineWidth = 11;
      ctx.lineCap = 'round';
      ctx.stroke();
    }

    ctx.textAlign = 'center';
    ctx.fillStyle = '#eceae3';
    ctx.font = '500 36px Georgia, serif';
    ctx.fillText(Math.round(pct), cx, cy + 7);

    ctx.fillStyle = color;
    ctx.font = '600 11px Inter, Segoe UI, sans-serif';
    ctx.fillText(label || '/ 100', cx, cy + 28);

    if (sublabel) {
      ctx.fillStyle = '#9a958b';
      ctx.font = '500 11px Inter, Segoe UI, sans-serif';
      ctx.fillText(sublabel, cx, h - 10);
    }
  }

  function drawDonut(canvas, items) {
    if (!canvas) return;
    const { ctx, w, h } = setupCanvas(canvas, 210);
    ctx.clearRect(0, 0, w, h);
    const colorRemap = { '#ef4444': '#cf6b63', '#f97316': '#d98254', '#eab308': '#d4a259', '#10b981': '#6fa87a' };
    const mapped = items.map(it => Object.assign({}, it, { color: colorRemap[it.color] || it.color }));
    const total = mapped.reduce((acc, it) => acc + (Number(it.value) || 0), 0);
    const r = Math.min(w * 0.21, 56);
    const cx = Math.max(r + 18, Math.min(w * 0.30, 96));
    const cy = h / 2;

    if (total === 0) {
      ctx.beginPath();
      ctx.arc(cx, cy, r, 0, Math.PI * 2);
      ctx.strokeStyle = '#6fa87a';
      ctx.lineWidth = 15;
      ctx.stroke();
      ctx.textAlign = 'center';
      ctx.fillStyle = '#a2cca9';
      ctx.font = '600 13px Inter, sans-serif';
      ctx.fillText('Clean', cx, cy + 5);
    } else {
      let angle = -Math.PI / 2;
      mapped.forEach(it => {
        if (!it.value) return;
        const slice = (it.value / total) * Math.PI * 2;
        ctx.beginPath();
        ctx.arc(cx, cy, r, angle, angle + slice - 0.03);
        ctx.strokeStyle = it.color;
        ctx.lineWidth = 16;
        ctx.stroke();
        angle += slice;
      });
      ctx.textAlign = 'center';
      ctx.fillStyle = '#eceae3';
      ctx.font = '500 24px Georgia, serif';
      ctx.fillText(total, cx, cy + 5);
      ctx.fillStyle = '#9a958b';
      ctx.font = '500 9.5px Inter, sans-serif';
      ctx.fillText('FINDINGS', cx, cy + 20);
    }

    const lx = cx + r + 24;
    const rightX = w - 16;
    let ly = cy - (mapped.length * 26) / 2 + 13;
    mapped.forEach(it => {
      ctx.fillStyle = it.color;
      ctx.fillRect(lx, ly - 8, 9, 9);
      ctx.textAlign = 'left';
      ctx.fillStyle = '#cbc7bc';
      ctx.font = '500 12px Inter, sans-serif';
      ctx.fillText(it.label, lx + 16, ly);
      ctx.textAlign = 'right';
      ctx.fillStyle = '#eceae3';
      ctx.font = '600 12px JetBrains Mono, Consolas, monospace';
      ctx.fillText(String(it.value), rightX, ly);
      ly += 27;
    });
  }

  function drawAreaTrend(canvas, points) {
    if (!canvas) return;
    const { ctx, w, h } = setupCanvas(canvas, 210);
    ctx.clearRect(0, 0, w, h);
    if (!points || !points.length) return;

    const pad = { l: 34, r: 30, t: 18, b: 30 };
    const pw = w - pad.l - pad.r, ph = h - pad.t - pad.b;

    ctx.strokeStyle = '#2f2d29';
    ctx.lineWidth = 1;
    [0, 25, 50, 75, 100].forEach(val => {
      const y = pad.t + ph * (1 - val / 100);
      ctx.beginPath(); ctx.moveTo(pad.l, y); ctx.lineTo(w - pad.r, y); ctx.stroke();
      ctx.fillStyle = '#736e65'; ctx.font = '500 10px JetBrains Mono, monospace'; ctx.textAlign = 'right';
      ctx.fillText(val, pad.l - 8, y + 3);
    });

    const coords = points.map((p, i) => ({
      x: pad.l + (points.length === 1 ? pw / 2 : (i / (points.length - 1)) * pw),
      yHealth: pad.t + ph * (1 - Math.max(0, Math.min(100, p.health)) / 100),
      yRisk: pad.t + ph * (1 - Math.max(0, Math.min(100, p.risk)) / 100),
      label: p.label,
    }));

    if (coords.length > 1) {
      const grad = ctx.createLinearGradient(0, pad.t, 0, pad.t + ph);
      grad.addColorStop(0, 'rgba(217, 119, 87, 0.22)');
      grad.addColorStop(1, 'rgba(217, 119, 87, 0.01)');
      ctx.beginPath();
      ctx.moveTo(coords[0].x, pad.t + ph);
      coords.forEach(c => ctx.lineTo(c.x, c.yHealth));
      ctx.lineTo(coords[coords.length - 1].x, pad.t + ph);
      ctx.closePath();
      ctx.fillStyle = grad;
      ctx.fill();

      ctx.beginPath();
      coords.forEach((c, i) => (i === 0 ? ctx.moveTo(c.x, c.yHealth) : ctx.lineTo(c.x, c.yHealth)));
      ctx.strokeStyle = '#d97757'; ctx.lineWidth = 2.2; ctx.stroke();

      ctx.save(); ctx.setLineDash([4, 4]);
      ctx.beginPath();
      coords.forEach((c, i) => (i === 0 ? ctx.moveTo(c.x, c.yRisk) : ctx.lineTo(c.x, c.yRisk)));
      ctx.strokeStyle = '#cf6b63'; ctx.lineWidth = 1.6; ctx.stroke();
      ctx.restore();
    }

    coords.forEach(c => {
      ctx.beginPath(); ctx.arc(c.x, c.yHealth, 3.8, 0, Math.PI * 2);
      ctx.fillStyle = '#d97757'; ctx.fill();
      ctx.beginPath(); ctx.arc(c.x, c.yRisk, 3, 0, Math.PI * 2);
      ctx.fillStyle = '#cf6b63'; ctx.fill();
      ctx.fillStyle = '#9a958b'; ctx.font = '500 10px Inter, sans-serif'; ctx.textAlign = 'center';
      ctx.fillText(c.label, c.x, h - 10);
    });
  }

  function drawRadar(canvas, axes) {
    if (!canvas || !axes || !axes.length) return;
    const { ctx, w, h } = setupCanvas(canvas, 250);
    ctx.clearRect(0, 0, w, h);
    const cx = w / 2, cy = h / 2 + 4, r = Math.min(w, h) * 0.34;
    const n = axes.length;

    [0.25, 0.5, 0.75, 1].forEach(lvl => {
      ctx.beginPath();
      for (let i = 0; i <= n; i++) {
        const a = (i / n) * Math.PI * 2 - Math.PI / 2;
        const x = cx + Math.cos(a) * r * lvl, y = cy + Math.sin(a) * r * lvl;
        i === 0 ? ctx.moveTo(x, y) : ctx.lineTo(x, y);
      }
      ctx.strokeStyle = '#33312d';
      ctx.stroke();
    });

    axes.forEach((ax, i) => {
      const a = (i / n) * Math.PI * 2 - Math.PI / 2;
      const cosA = Math.cos(a), sinA = Math.sin(a);
      ctx.beginPath(); ctx.moveTo(cx, cy); ctx.lineTo(cx + cosA * r, cy + sinA * r);
      ctx.strokeStyle = '#33312d'; ctx.stroke();
      ctx.textAlign = Math.abs(cosA) < 0.2 ? 'center' : (cosA > 0 ? 'left' : 'right');
      ctx.fillStyle = '#cbc7bc';
      ctx.font = '600 11px Inter, sans-serif';
      ctx.fillText(`${ax.label} (${ax.value}%)`, cx + cosA * (r + 16), cy + sinA * (r + 16) + 4);
    });

    ctx.beginPath();
    axes.forEach((ax, i) => {
      const a = (i / n) * Math.PI * 2 - Math.PI / 2;
      const frac = Math.max(0.08, Math.min(1, ax.value / 100));
      const x = cx + Math.cos(a) * r * frac, y = cy + Math.sin(a) * r * frac;
      i === 0 ? ctx.moveTo(x, y) : ctx.lineTo(x, y);
    });
    ctx.closePath();
    ctx.fillStyle = 'rgba(217, 119, 87, 0.2)';
    ctx.fill();
    ctx.strokeStyle = '#d97757'; ctx.lineWidth = 2; ctx.stroke();
  }

  function drawLatencyWaterfall(canvas, latency) {
    if (!canvas || !latency) return;
    const { ctx, w, h } = setupCanvas(canvas, 200);
    ctx.clearRect(0, 0, w, h);

    const rows = [
      { label: 'Gateway ICMP', ms: latency.gateway?.avg_ms, color: '#d97757' },
      { label: 'Current DNS', ms: latency.dns_benchmarks?.[0]?.rtt_ms, color: '#a799c4' },
      { label: 'Fastest DNS', ms: latency.fastest_dns?.rtt_ms, color: '#6fa87a' },
      { label: 'TCP + TLS', ms: latency.tls_wan?.total_ms, color: '#d4a259' },
      { label: 'WAN RTT', ms: latency.wan?.avg_ms, color: '#e09172' },
    ];
    const maxMs = Math.max(50, ...rows.map(r => r.ms || 0)) * 1.18;
    const padL = 115, padR = 95, barH = 16;
    const usable = w - padL - padR;

    rows.forEach((row, i) => {
      const y = 22 + i * 34;
      ctx.fillStyle = '#cbc7bc'; ctx.font = '500 12px Inter, sans-serif'; ctx.textAlign = 'right';
      ctx.fillText(row.label, padL - 12, y + 12);
      ctx.fillStyle = '#2a2925';
      ctx.fillRect(padL, y, usable, barH);
      if (row.ms !== null && row.ms !== undefined) {
        ctx.fillStyle = row.color;
        ctx.fillRect(padL, y, Math.max(6, (row.ms / maxMs) * usable), barH);
        ctx.fillStyle = '#eceae3'; ctx.font = '600 11px JetBrains Mono, monospace'; ctx.textAlign = 'left';
        ctx.fillText(`${row.ms} ms`, padL + usable + 10, y + 12);
      } else {
        ctx.fillStyle = '#cf6b63'; ctx.font = '600 11px JetBrains Mono, monospace'; ctx.textAlign = 'left';
        ctx.fillText('Timeout', padL + usable + 10, y + 12);
      }
    });
  }

  return { drawRadialGauge, drawDonut, drawAreaTrend, drawRadar, drawLatencyWaterfall };
})();
