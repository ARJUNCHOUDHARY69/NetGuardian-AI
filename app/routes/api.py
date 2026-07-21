from flask import Blueprint, request, jsonify
from flask_login import login_required
from app.services.ai_assistant import AIAssistantService

api_bp = Blueprint('api', __name__, url_prefix='/api')

@api_bp.route('/chat', methods=['POST'])
@login_required
def chat_assistant():
    data = request.get_json() or {}
    message = data.get('message', '').strip()

    if not message:
        return jsonify({'reply': 'Please enter a valid security question or prompt.'}), 400

    reply = AIAssistantService.generate_response(message)
    return jsonify({'reply': reply})
