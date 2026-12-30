/* Hardened XSS-Safe AI Security Copilot Drawer (DeepSeek / Local Analyst) */

document.addEventListener('DOMContentLoaded', function () {
  const toggleBtn = document.getElementById('aiChatToggleBtn');
  const drawer = document.getElementById('aiChatDrawer');
  const closeBtn = document.getElementById('aiChatCloseBtn');
  const form = document.getElementById('aiChatForm');
  const input = document.getElementById('aiChatInput');
  const messagesBox = document.getElementById('aiChatMessages');
  const chips = document.querySelectorAll('.chat-chip-btn');

  if (!toggleBtn || !drawer) return;
  const history = [];

  toggleBtn.addEventListener('click', () => {
    drawer.classList.toggle('open');
    if (drawer.classList.contains('open')) input.focus();
  });
  closeBtn.addEventListener('click', () => drawer.classList.remove('open'));

  chips.forEach(btn => {
    btn.addEventListener('click', () => {
      const prompt = btn.getAttribute('data-prompt');
      if (prompt) send(prompt);
    });
  });

  form.addEventListener('submit', e => {
    e.preventDefault();
    const msg = input.value.trim();
    if (msg) send(msg);
  });

  function formatSafeMarkdown(rawText) {
    // 1. Escape ALL untrusted HTML FIRST to completely prevent XSS!
    let s = window.NG.escapeHtml(rawText || '');
    // 2. Apply strictly safe formatting tags on already-escaped text
    s = s.replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>');
    s = s.replace(/`([^`]+)`/g, '<code class="mono-chip">$1</code>');
    s = s.replace(/\n\n/g, '<br><br>');
    s = s.replace(/\n• /g, '<br>&bull; ');
    s = s.replace(/\n- /g, '<br>&bull; ');
    s = s.replace(/\n/g, '<br>');
    return s;
  }

  function appendMsg(role, text) {
    const row = document.createElement('div');
    row.className = `ai-msg ${role}`;
    const bubble = document.createElement('div');
    bubble.className = 'ai-bubble';
    if (role === 'user') {
      bubble.textContent = text;
    } else {
      bubble.innerHTML = formatSafeMarkdown(text);
    }
    row.appendChild(bubble);
    messagesBox.appendChild(row);
    messagesBox.scrollTop = messagesBox.scrollHeight;
  }

  function showTyping() {
    const row = document.createElement('div');
    row.id = 'aiTyping';
    row.className = 'ai-msg assistant';
    const b = document.createElement('div');
    b.className = 'ai-bubble text-muted';
    b.textContent = 'Analyzing live telemetry...';
    row.appendChild(b);
    messagesBox.appendChild(row);
    messagesBox.scrollTop = messagesBox.scrollHeight;
  }

  function removeTyping() {
    const el = document.getElementById('aiTyping');
    if (el) el.remove();
  }

  async function send(msg) {
    appendMsg('user', msg);
    history.push({ role: 'user', content: msg });
    input.value = '';
    showTyping();
    try {
      const data = await window.NG.apiFetch('/api/chat', {
        method: 'POST',
        body: { message: msg, history: history.slice(-6) },
      });
      removeTyping();
      const reply = data.reply || 'No response received.';
      appendMsg('assistant', reply);
      history.push({ role: 'assistant', content: reply });
    } catch (err) {
      removeTyping();
      appendMsg('assistant', 'Connection error: ' + err.message);
    }
  }
});
