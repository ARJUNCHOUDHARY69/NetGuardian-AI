/* NetGuardian AI v2.0 — Wi-Fi Cloud Studio Visual Engines:
   1. 2.4 GHz & 5 GHz RF Spectrum Bell-Curve Overlap Analyzer
   2. Interactive Drag-and-Drop Spatial Floor-Plan RF Heatmap (Path-Loss + Wall Attenuation)
   3. Live Scan / Demo Lab / UX Latency Pipeline Controls */

window.NGWifi = (function () {
  const PALETTE = ['#d97757', '#a799c4', '#6fa87a', '#d4a259', '#cf6b63', '#8ca8b8', '#c98862', '#95b28c', '#c196a8'];

  function setupCanvas(canvas, heightPx) {
    const dpr = window.devicePixelRatio || 1;
    const ps = getComputedStyle(canvas.parentElement);
    const padX = (parseFloat(ps.paddingLeft) || 0) + (parseFloat(ps.paddingRight) || 0);
    const w = Math.max(280, Math.floor(canvas.parentElement.clientWidth - padX));
    const h = heightPx;
    canvas.width = Math.round(w * dpr);
    canvas.height = Math.round(h * dpr);
    canvas.style.width = w + 'px';
    canvas.style.height = h + 'px';
    const ctx = canvas.getContext('2d');
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    return { ctx, w, h };
  }

  function drawSpectrum(canvas, networks, band, recommendedCh) {
    if (!canvas) return;
    const { ctx, w, h } = setupCanvas(canvas, 250);
    ctx.clearRect(0, 0, w, h);

    const pad = { l: 46, r: 22, t: 28, b: 36 };
    const pw = w - pad.l - pad.r, ph = h - pad.t - pad.b;

    const minDbm = -95, maxDbm = -30;
    const is24 = band === '2.4 GHz';
    const channels = is24
      ? [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13]
      : [36, 48, 60, 100, 112, 149, 165];
    const minX = is24 ? -1 : 28;
    const maxX = is24 ? 15 : 175;
    const xOf = ch => pad.l + ((ch - minX) / (maxX - minX)) * pw;
    const yOf = dbm => pad.t + ph * (1 - (Math.max(minDbm, Math.min(maxDbm, dbm)) - minDbm) / (maxDbm - minDbm));

    // Optimal recommended channel highlight pillar
    if (recommendedCh) {
      const rx = xOf(recommendedCh);
      const rw = is24 ? (4.0 / (maxX - minX)) * pw : (8.0 / (maxX - minX)) * pw;
      ctx.fillStyle = 'rgba(111, 168, 122, 0.12)';
      ctx.fillRect(rx - rw / 2, pad.t, rw, ph);
      ctx.strokeStyle = 'rgba(111, 168, 122, 0.55)';
      ctx.setLineDash([4, 4]);
      ctx.strokeRect(rx - rw / 2, pad.t, rw, ph);
      ctx.setLineDash([]);
      ctx.fillStyle = '#a2cca9';
      ctx.font = '600 10.5px Inter, sans-serif';
      ctx.textAlign = 'center';
      ctx.fillText(`Optimal Ch ${recommendedCh}`, rx, pad.t - 9);
    }

    // Horizontal dBm grid
    [-40, -55, -70, -85].forEach(dbm => {
      const y = yOf(dbm);
      ctx.strokeStyle = 'rgba(148,163,184,0.12)';
      ctx.beginPath(); ctx.moveTo(pad.l, y); ctx.lineTo(w - pad.r, y); ctx.stroke();
      ctx.fillStyle = '#64748b'; ctx.font = '600 10px JetBrains Mono, monospace'; ctx.textAlign = 'right';
      ctx.fillText(`${dbm}`, pad.l - 6, y + 3);
    });
    ctx.fillStyle = '#94a3b8'; ctx.font = '600 9.5px Plus Jakarta Sans, sans-serif'; ctx.textAlign = 'left';
    ctx.fillText('dBm', 6, pad.t - 9);

    // Channel X ticks
    channels.forEach(ch => {
      const x = xOf(ch);
      const isNonOverlap = is24 ? (ch === 1 || ch === 6 || ch === 11) : true;
      ctx.fillStyle = isNonOverlap ? '#cbd5e1' : '#64748b';
      ctx.font = isNonOverlap ? '700 10.5px JetBrains Mono, monospace' : '500 9.5px JetBrains Mono, monospace';
      ctx.textAlign = 'center';
      ctx.fillText(String(ch), x, h - 12);
    });

    const filtered = (networks || []).filter(ap => (ap.band || '').includes(is24 ? '2.4' : '5') && ap.channel);
    if (!filtered.length) {
      ctx.fillStyle = '#64748b'; ctx.font = '600 13px Plus Jakarta Sans, sans-serif'; ctx.textAlign = 'center';
      ctx.fillText(`No APs detected on ${band} in this capture.`, w / 2, h / 2);
      return;
    }

    // Spectral curves (stagger label heights slightly so crowded channels stay readable)
    const usedLabels = [];
    filtered.forEach((ap, i) => {
      const col = (ap.authentication || '').toLowerCase().includes('open') ? '#ef4444' : PALETTE[i % PALETTE.length];
      const peakDbm = ap.rssi_dbm !== null && ap.rssi_dbm !== undefined ? ap.rssi_dbm : -72;
      const halfWidth = is24 ? ((ap.width_mhz || 20) >= 40 ? 4.2 : 2.3) : ((ap.width_mhz || 40) >= 80 ? 8.5 : 4.5);
      const yBase = pad.t + ph;
      const yPeak = yOf(peakDbm);

      ctx.beginPath();
      const steps = 60;
      for (let s = 0; s <= steps; s++) {
        const dx = -halfWidth + (s / steps) * halfWidth * 2;
        const shape = Math.cos((dx / halfWidth) * (Math.PI / 2));
        const y = yBase - Math.pow(Math.max(0, shape), 1.45) * (yBase - yPeak);
        const x = xOf(ap.channel + dx);
        s === 0 ? ctx.moveTo(x, y) : ctx.lineTo(x, y);
      }
      ctx.lineTo(xOf(ap.channel + halfWidth), yBase);
      ctx.lineTo(xOf(ap.channel - halfWidth), yBase);
      ctx.closePath();
      ctx.fillStyle = col + '26';
      ctx.fill();
      ctx.strokeStyle = col;
      ctx.lineWidth = ap.is_connected ? 2.6 : 1.7;
      ctx.stroke();

      // Anti-collision SSID peak label
      const lx = xOf(ap.channel);
      let ly = Math.max(pad.t + 12, yPeak - 7);
      for (const prev of usedLabels) {
        if (Math.abs(prev.x - lx) < 88 && Math.abs(prev.y - ly) < 13) {
          ly = Math.max(pad.t + 12, prev.y - 13);
        }
      }
      usedLabels.push({ x: lx, y: ly });
      ctx.fillStyle = col;
      ctx.font = '700 9.5px Plus Jakarta Sans, sans-serif';
      ctx.textAlign = 'center';
      ctx.fillText(`${(ap.ssid || 'AP').slice(0, 13)} (${peakDbm})`, lx, ly);
    });
  }

  // Interactive Predictive Floor-Plan RF Heatmap (Ekahau/NetSpot-inspired Log-Distance Path Loss)
  function mountHeatmap(canvasId, initialRssi) {
    const canvas = document.getElementById(canvasId);
    if (!canvas) return null;
    const h = 340;
    const { ctx, w } = setupCanvas(canvas, h);

    // Normalized floor plan APs & attenuating walls (coordinates in 0..1 space)
    const aps = [
      { id: 1, name: 'Primary AP', x: 0.25, y: 0.34, txPower: 18 },
      { id: 2, name: 'Mesh Node', x: 0.78, y: 0.64, txPower: 18, enabled: false },
    ];
    const walls = [
      { x1: 0.48, y1: 0.06, x2: 0.48, y2: 0.72, lossDb: 13, label: 'Concrete Wall (-13 dB)' },
      { x1: 0.06, y1: 0.62, x2: 0.48, y2: 0.62, lossDb: 6, label: 'Drywall (-6 dB)' },
      { x1: 0.66, y1: 0.06, x2: 0.66, y2: 0.48, lossDb: 7, label: 'Partition (-7 dB)' },
    ];

    function segmentsIntersect(ax, ay, bx, by, cx, cy, dx, dy) {
      const ccw = (p1x, p1y, p2x, p2y, p3x, p3y) => (p3y - p1y) * (p2x - p1x) > (p2y - p1y) * (p3x - p1x);
      return (ccw(ax, ay, cx, cy, dx, dy) !== ccw(bx, by, cx, cy, dx, dy)) &&
             (ccw(ax, ay, bx, by, cx, cy) !== ccw(ax, ay, bx, by, dx, dy));
    }

    function rssiColor(dbm) {
      // Warm calm perceptual ramp matching Claude theme: sage -> ochre -> terracotta -> brick -> charcoal
      if (dbm >= -48) return [111, 168, 122];
      if (dbm >= -58) return [134, 179, 130];
      if (dbm >= -67) return [212, 162, 89];
      if (dbm >= -75) return [217, 119, 87];
      if (dbm >= -83) return [168, 78, 72];
      return [48, 44, 40];
    }

    function render() {
      const boxW = Math.max(300, canvas.parentElement.clientWidth || 640);
      const dpr = window.devicePixelRatio || 1;
      canvas.width = Math.round(boxW * dpr);
      canvas.height = Math.round(h * dpr);
      canvas.style.width = boxW + 'px';
      canvas.style.height = h + 'px';
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      const cw = boxW;
      const cell = 10;
      const cols = Math.ceil(cw / cell), rows = Math.ceil(h / cell);
      ctx.clearRect(0, 0, cw, h);

      let deadCells = 0, totalCells = cols * rows;
      for (let r = 0; r < rows; r++) {
        for (let c = 0; c < cols; c++) {
          const px = (c + 0.5) / cols, py = (r + 0.5) / rows;
          let bestDbm = -98;
          for (const ap of aps) {
            if (ap.enabled === false) continue;
            const distMeters = Math.max(0.6, Math.hypot((px - ap.x) * 26, (py - ap.y) * 18));
            let wallLoss = 0;
            for (const wl of walls) {
              if (segmentsIntersect(ap.x, ap.y, px, py, wl.x1, wl.y1, wl.x2, wl.y2)) wallLoss += wl.lossDb;
            }
            // Log-distance path-loss model (n=3.0 indoor office/home)
            const rssi = ap.txPower - (42 + 30 * Math.log10(distMeters)) - wallLoss;
            if (rssi > bestDbm) bestDbm = rssi;
          }
          if (bestDbm < -75) deadCells++;
          const [rr, gg, bb] = rssiColor(bestDbm);
          ctx.fillStyle = `rgba(${rr},${gg},${bb},0.55)`;
          ctx.fillRect(c * cell, r * cell, cell, cell);
        }
      }

      // Draw room borders & labels
      ctx.strokeStyle = 'rgba(255,255,255,0.65)';
      ctx.lineWidth = 3;
      walls.forEach(wl => {
        ctx.beginPath();
        ctx.moveTo(wl.x1 * cw, wl.y1 * h);
        ctx.lineTo(wl.x2 * cw, wl.y2 * h);
        ctx.stroke();
      });
      ctx.fillStyle = 'rgba(255,255,255,0.75)';
      ctx.font = '700 10.5px Plus Jakarta Sans, sans-serif';
      ctx.fillText('LIVING / WORKSPACE', 16, 22);
      ctx.fillText('BEDROOM / OFFICE', 16, h - 14);
      ctx.fillText('FAR ZONE (DEAD-SPOT RISK)', cw * 0.52, 22);

      // Draw draggable AP nodes
      aps.forEach(ap => {
        if (ap.enabled === false) return;
        const ax = ap.x * cw, ay = ap.y * h;
        ctx.beginPath(); ctx.arc(ax, ay, 14, 0, Math.PI * 2);
        ctx.fillStyle = '#191816'; ctx.fill();
        ctx.lineWidth = 2.2; ctx.strokeStyle = '#d97757'; ctx.stroke();
        ctx.fillStyle = '#eceae3'; ctx.font = '600 9px JetBrains Mono, monospace'; ctx.textAlign = 'center';
        ctx.fillText('AP', ax, ay + 3.5);
        ctx.fillStyle = '#fff'; ctx.font = '700 10.5px Plus Jakarta Sans, sans-serif';
        ctx.fillText(ap.name, ax, ay + 27);
      });
      ctx.textAlign = 'left';

      const pctGood = Math.round(((totalCells - deadCells) / totalCells) * 100);
      const badge = document.getElementById('heatmapCoverageBadge');
      if (badge) {
        badge.textContent = `Healthy Coverage (>= -75 dBm): ${pctGood}%`;
        badge.className = 'badge ' + (pctGood >= 80 ? 'badge-low' : (pctGood >= 60 ? 'badge-medium' : 'badge-critical'));
      }
    }

    let dragAp = null;
    canvas.style.cursor = 'grab';
    canvas.addEventListener('mousedown', e => {
      const r = canvas.getBoundingClientRect();
      const nx = (e.clientX - r.left) / r.width, ny = (e.clientY - r.top) / r.height;
      for (const ap of aps) {
        if (ap.enabled === false) continue;
        if (Math.hypot(nx - ap.x, ny - ap.y) < 0.06) { dragAp = ap; canvas.style.cursor = 'grabbing'; break; }
      }
    });
    canvas.addEventListener('mousemove', e => {
      if (!dragAp) return;
      const r = canvas.getBoundingClientRect();
      dragAp.x = Math.max(0.05, Math.min(0.95, (e.clientX - r.left) / r.width));
      dragAp.y = Math.max(0.08, Math.min(0.92, (e.clientY - r.top) / r.height));
      render();
    });
    window.addEventListener('mouseup', () => { dragAp = null; canvas.style.cursor = 'grab'; });

    render();
    return {
      toggleMesh() { aps[1].enabled = !aps[1].enabled; render(); return aps[1].enabled; },
      reset() { aps[0].x = 0.28; aps[0].y = 0.36; aps[1].x = 0.78; aps[1].y = 0.66; render(); },
      render,
    };
  }

  return { drawSpectrum, mountHeatmap };
})();
