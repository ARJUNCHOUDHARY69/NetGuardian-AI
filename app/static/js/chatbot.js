document.addEventListener('DOMContentLoaded', function() {
    const chatToggleBtn = document.getElementById('aiChatToggleBtn');
    const chatWindow = document.getElementById('aiChatWindow');
    const chatCloseBtn = document.getElementById('aiChatCloseBtn');
    const chatForm = document.getElementById('aiChatForm');
    const chatInput = document.getElementById('aiChatInput');
    const chatMessages = document.getElementById('aiChatMessages');
    const chipBtns = document.querySelectorAll('.chat-chip-btn');

    if (!chatToggleBtn || !chatWindow) return;

    // Toggle Chat Window
    chatToggleBtn.addEventListener('click', function() {
        chatWindow.classList.toggle('d-none');
        if (!chatWindow.classList.contains('d-none')) {
            chatInput.focus();
        }
    });

    chatCloseBtn.addEventListener('click', function() {
        chatWindow.classList.add('d-none');
    });

    // Chip Click handler
    chipBtns.forEach(function(btn) {
        btn.addEventListener('click', function() {
            const prompt = btn.getAttribute('data-prompt');
            if (prompt) {
                chatInput.value = prompt;
                submitChatMessage(prompt);
            }
        });
    });

    // Form submit handler
    chatForm.addEventListener('submit', function(e) {
        e.preventDefault();
        const msg = chatInput.value.strip ? chatInput.value.strip() : chatInput.value.trim();
        if (msg) {
            submitChatMessage(msg);
        }
    });

    function appendMessage(sender, text) {
        const msgDiv = document.createElement('div');
        msgDiv.className = `d-flex mb-3 ${sender === 'user' ? 'justify-content-end' : 'justify-content-start'}`;

        const bubble = document.createElement('div');
        bubble.className = `p-3 rounded-3 shadow-sm style-message-bubble ${
            sender === 'user'
                ? 'bg-primary text-white ms-4'
                : 'bg-dark border border-secondary text-light me-4'
        }`;
        
        // Simple Markdown bold and bullet parser for clean UI display
        let formattedText = text
            .replace(/\*\*(.*?)\*\*/g, '<strong>$1</strong>')
            .replace(/`([^`]+)`/g, '<code>$1</code>')
            .replace(/\n\n/g, '<br/><br/>')
            .replace(/\n• /g, '<br/>&bull; ');

        bubble.innerHTML = formattedText;
        msgDiv.appendChild(bubble);
        chatMessages.appendChild(msgDiv);
        chatMessages.scrollTop = chatMessages.scrollHeight;
    }

    function showTypingIndicator() {
        const typingDiv = document.createElement('div');
        typingDiv.id = 'chatTypingIndicator';
        typingDiv.className = 'd-flex mb-3 justify-content-start';
        typingDiv.innerHTML = `
            <div class="p-2 px-3 rounded-3 bg-dark border border-secondary text-muted small">
                <i class="bi bi-robot text-info me-1"></i> NetGuardian AI is thinking...
            </div>
        `;
        chatMessages.appendChild(typingDiv);
        chatMessages.scrollTop = chatMessages.scrollHeight;
    }

    function removeTypingIndicator() {
        const indicator = document.getElementById('chatTypingIndicator');
        if (indicator) {
            indicator.remove();
        }
    }

    function submitChatMessage(messageText) {
        appendMessage('user', messageText);
        chatInput.value = '';
        showTypingIndicator();

        fetch('/api/chat', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json'
            },
            body: JSON.stringify({ message: messageText })
        })
        .then(response => response.json())
        .then(data => {
            removeTypingIndicator();
            appendMessage('assistant', data.reply || 'Sorry, I encountered an error processing your query.');
        })
        .catch(err => {
            removeTypingIndicator();
            appendMessage('assistant', 'Network error connecting to NetGuardian AI Assistant.');
        });
    }
});
