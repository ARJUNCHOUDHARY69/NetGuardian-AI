/* Real-Time SSE Scan Progress Streamer */

window.NGScanLive = (function () {
  function attach(scanId) {
    const bar = document.getElementById('liveProgressBar');
    const pctText = document.getElementById('liveProgressPct');
    const phaseText = document.getElementById('livePhaseText');
    const feed = document.getElementById('liveEventFeed');
    if (!bar || !window.EventSource) return;

    const es = new EventSource(`/api/stream/scan/${scanId}`);
    es.onmessage = function (ev) {
      try {
        const msg = JSON.parse(ev.data);
        const pct = Math.max(0, Math.min(100, Number(msg.progress) || 0));
        bar.style.width = pct + '%';
        if (pctText) pctText.textContent = pct + '%';
        if (phaseText && msg.phase) phaseText.textContent = msg.phase;
        if (feed && msg.phase) {
          const line = document.createElement('div');
          line.className = 'small mono text-muted';
          line.style.padding = '3px 0';
          line.textContent = `[${pct}%] ${msg.phase}`;
          feed.prepend(line);
          while (feed.children.length > 10) feed.lastChild.remove();
        }
        if (['Completed', 'Failed', 'Cancelled'].includes(msg.status)) {
          es.close();
          setTimeout(() => window.location.reload(), 650);
        }
      } catch (_) {}
    };
    es.onerror = function () {
      es.close();
      // Fallback status poll
      setTimeout(async () => {
        try {
          const st = await window.NG.apiFetch(`/api/scan/${scanId}/status`);
          if (['Completed', 'Failed', 'Cancelled'].includes(st.status)) window.location.reload();
        } catch (_) {}
      }, 2500);
    };
  }
  return { attach };
})();
