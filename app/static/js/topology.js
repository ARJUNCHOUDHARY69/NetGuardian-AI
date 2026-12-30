/* Custom Zero-Dependency Interactive Force-Directed Network Topology Engine (Canvas 2D) */

window.NGTopology = (function () {
  function mount(containerId, data, options = {}) {
    const container = document.getElementById(containerId);
    if (!container || !data || !data.nodes) return null;

    const canvas = document.createElement('canvas');
    canvas.style.display = 'block';
    canvas.style.width = '100%';
    canvas.style.height = (options.height || 430) + 'px';
    canvas.style.cursor = 'grab';
    container.innerHTML = '';
    container.appendChild(canvas);

    const ctx = canvas.getContext('2d');
    let dpr = window.devicePixelRatio || 1;
    let width = 800, height = options.height || 430;
    let showLateral = options.showLateral !== false;
    let physics = true;
    let hovered = null, selected = null, dragging = null;
    let panX = 0, panY = 0, zoom = 1;
    let isPanning = false, lastMX = 0, lastMY = 0;

    function resize() {
      dpr = window.devicePixelRatio || 1;
      width = container.clientWidth || 720;
      height = options.height || 430;
      canvas.width = Math.round(width * dpr);
      canvas.height = Math.round(height * dpr);
    }
    resize();

    // Clone nodes & place radially around center for instant aesthetic layout
    const nodeMap = {};
    const nodes = data.nodes.map((n, i) => {
      const isRoot = n.type === 'gateway' && i === 0;
      const angle = (i / Math.max(1, data.nodes.length - 1)) * Math.PI * 2;
      const ring = isRoot ? 0 : (n.type === 'router' ? 115 : Math.min(width, height) * 0.37);
      const copy = Object.assign({}, n, {
        x: width / 2 + Math.cos(angle) * ring,
        y: height / 2 + Math.sin(angle) * ring,
        vx: 0, vy: 0,
        radius: isRoot ? 24 : (n.type === 'router' ? 21 : (n.risk >= 60 ? 17 : 15)),
      });
      nodeMap[copy.id] = copy;
      return copy;
    });

    const edges = (data.edges || [])
      .map(e => ({ from: nodeMap[e.from], to: nodeMap[e.to], kind: e.kind || 'lan', label: e.label || '' }))
      .filter(e => e.from && e.to);

    function riskColor(n) {
      if (n.type === 'gateway') return '#d97757';
      if (n.risk >= 70) return '#cf6b63';
      if (n.risk >= 45) return '#d98254';
      if (n.risk >= 20) return '#d4a259';
      return '#6fa87a';
    }

    function glyph(n) {
      switch (n.type) {
        case 'gateway': return 'GW';
        case 'router': return 'RT';
        case 'ap': return 'AP';
        case 'server': return 'SV';
        case 'iot': return 'IoT';
        case 'printer': return 'PR';
        default: return 'PC';
      }
    }

    function stepPhysics() {
      if (!physics) return;
      const kRepel = 5600;
      for (let i = 0; i < nodes.length; i++) {
        for (let j = i + 1; j < nodes.length; j++) {
          const a = nodes[i], b = nodes[j];
          let dx = b.x - a.x, dy = b.y - a.y;
          const dist2 = Math.max(250, dx * dx + dy * dy);
          const dist = Math.sqrt(dist2);
          const f = kRepel / dist2;
          const fx = (dx / dist) * f, fy = (dy / dist) * f;
          if (a !== dragging) { a.vx -= fx; a.vy -= fy; }
          if (b !== dragging) { b.vx += fx; b.vy += fy; }
        }
      }
      edges.forEach(e => {
        if (e.kind === 'lateral' && !showLateral) return;
        const targetLen = e.kind === 'uplink' ? 120 : (e.kind === 'lateral' ? 175 : 140);
        const dx = e.to.x - e.from.x, dy = e.to.y - e.from.y;
        const dist = Math.max(1, Math.sqrt(dx * dx + dy * dy));
        const pull = (dist - targetLen) * (e.kind === 'lateral' ? 0.008 : 0.025);
        const fx = (dx / dist) * pull, fy = (dy / dist) * pull;
        if (e.from !== dragging) { e.from.vx += fx; e.from.vy += fy; }
        if (e.to !== dragging) { e.to.vx -= fx; e.to.vy -= fy; }
      });
      nodes.forEach((n, idx) => {
        if (n === dragging) return;
        const g = idx === 0 ? 0.08 : 0.012;
        n.vx += (width / 2 - n.x) * g;
        n.vy += (height / 2 - n.y) * g;
        n.vx *= 0.82; n.vy *= 0.82;
        n.x += n.vx; n.y += n.vy;
      });
    }

    let t = 0;
    let rafId = null;
    function draw() {
      stepPhysics();
      t += 0.012;
      ctx.save();
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      ctx.clearRect(0, 0, width, height);

      // Subtle warm editorial grid
      ctx.strokeStyle = 'rgba(236,234,227,0.035)';
      ctx.lineWidth = 1;
      for (let x = 0; x < width; x += 36) { ctx.beginPath(); ctx.moveTo(x, 0); ctx.lineTo(x, height); ctx.stroke(); }
      for (let y = 0; y < height; y += 36) { ctx.beginPath(); ctx.moveTo(0, y); ctx.lineTo(width, y); ctx.stroke(); }

      ctx.translate(width / 2 + panX, height / 2 + panY);
      ctx.scale(zoom, zoom);
      ctx.translate(-width / 2, -height / 2);

      // Edges
      edges.forEach((e, idx) => {
        if (e.kind === 'lateral' && !showLateral) return;
        ctx.save();
        ctx.beginPath();
        ctx.moveTo(e.from.x, e.from.y);
        ctx.lineTo(e.to.x, e.to.y);
        if (e.kind === 'lateral') {
          ctx.setLineDash([4, 4]);
          ctx.strokeStyle = 'rgba(207, 107, 99, 0.45)';
          ctx.lineWidth = 1.4;
        } else if (e.kind === 'uplink') {
          ctx.strokeStyle = 'rgba(217, 119, 87, 0.65)';
          ctx.lineWidth = 2.0;
        } else {
          ctx.strokeStyle = 'rgba(203, 199, 188, 0.22)';
          ctx.lineWidth = 1.3;
        }
        ctx.stroke();
        ctx.restore();

        const prog = (t + idx * 0.21) % 1;
        const px = e.from.x + (e.to.x - e.from.x) * prog;
        const py = e.from.y + (e.to.y - e.from.y) * prog;
        ctx.beginPath();
        ctx.arc(px, py, 2.0, 0, Math.PI * 2);
        ctx.fillStyle = e.kind === 'lateral' ? '#cf6b63' : '#d97757';
        ctx.fill();
      });

      // Nodes
      nodes.forEach(n => {
        const col = riskColor(n);
        const isHot = (n === hovered || n === selected);

        if (n.is_anomalous || n.risk >= 60 || isHot) {
          ctx.beginPath();
          ctx.arc(n.x, n.y, n.radius + 5, 0, Math.PI * 2);
          ctx.fillStyle = n.is_anomalous ? 'rgba(207, 107, 99, 0.14)' : (isHot ? 'rgba(217, 119, 87, 0.18)' : 'rgba(207, 107, 99, 0.10)');
          ctx.fill();
        }

        ctx.beginPath();
        ctx.arc(n.x, n.y, n.radius, 0, Math.PI * 2);
        ctx.fillStyle = '#22211e';
        ctx.fill();
        ctx.lineWidth = isHot ? 2.6 : 1.8;
        ctx.strokeStyle = col;
        ctx.stroke();

        ctx.fillStyle = '#eceae3';
        ctx.font = '600 9.5px JetBrains Mono, monospace';
        ctx.textAlign = 'center';
        ctx.fillText(glyph(n), n.x, n.y + 3.5);

        ctx.fillStyle = isHot ? '#ffffff' : '#cbc7bc';
        ctx.font = '500 10.5px JetBrains Mono, monospace';
        const shortLabel = (n.label || '').split('\n')[0];
        ctx.fillText(shortLabel, n.x, n.y + n.radius + 14);
        if (!options.compact && n.hostname && n.hostname !== 'Unknown' && n.type !== 'gateway') {
          ctx.fillStyle = '#8e897f';
          ctx.font = '400 9.5px Inter, sans-serif';
          ctx.fillText(n.hostname.slice(0, 20), n.x, n.y + n.radius + 26);
        }
      });
      ctx.restore();
      rafId = requestAnimationFrame(draw);
    }
    rafId = requestAnimationFrame(draw);

    function screenToWorld(cx, cy) {
      return {
        x: (cx - width / 2 - panX) / zoom + width / 2,
        y: (cy - height / 2 - panY) / zoom + height / 2,
      };
    }

    function hitNode(wx, wy) {
      for (let i = nodes.length - 1; i >= 0; i--) {
        const n = nodes[i];
        const dx = wx - n.x, dy = wy - n.y;
        if (dx * dx + dy * dy <= (n.radius + 6) ** 2) return n;
      }
      return null;
    }

    canvas.addEventListener('mousedown', e => {
      const r = canvas.getBoundingClientRect();
      const wpos = screenToWorld(e.clientX - r.left, e.clientY - r.top);
      const hit = hitNode(wpos.x, wpos.y);
      lastMX = e.clientX; lastMY = e.clientY;
      if (hit) { dragging = hit; selected = hit; if (options.onSelect) options.onSelect(hit); }
      else { isPanning = true; }
      canvas.style.cursor = 'grabbing';
    });

    canvas.addEventListener('mousemove', e => {
      const r = canvas.getBoundingClientRect();
      const wpos = screenToWorld(e.clientX - r.left, e.clientY - r.top);
      if (dragging) { dragging.x = wpos.x; dragging.y = wpos.y; dragging.vx = 0; dragging.vy = 0; }
      else if (isPanning) { panX += e.clientX - lastMX; panY += e.clientY - lastMY; lastMX = e.clientX; lastMY = e.clientY; }
      else { hovered = hitNode(wpos.x, wpos.y); canvas.style.cursor = hovered ? 'pointer' : 'grab'; }
    });

    window.addEventListener('mouseup', () => { dragging = null; isPanning = false; canvas.style.cursor = 'grab'; });
    canvas.addEventListener('wheel', e => {
      e.preventDefault();
      zoom = Math.max(0.45, Math.min(2.4, zoom * (e.deltaY > 0 ? 0.92 : 1.09)));
    }, { passive: false });
    window.addEventListener('resize', resize);

    return {
      setPhysics(v) { physics = !!v; },
      setLateral(v) { showLateral = !!v; },
      resetView() { panX = 0; panY = 0; zoom = 1; },
      destroy() { if (rafId) cancelAnimationFrame(rafId); },
    };
  }
  return { mount };
})();
