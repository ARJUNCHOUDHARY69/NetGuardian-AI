"""NetGuardian AI v2.0 application entrypoint."""

from __future__ import annotations

import os

from app import create_app

app = create_app()

if __name__ == '__main__':
    host = os.getenv('NETGUARDIAN_HOST', '127.0.0.1')
    port = int(os.getenv('NETGUARDIAN_PORT', '5000'))
    debug = os.getenv('FLASK_ENV', 'development') == 'development'
    print(f'\n  NetGuardian AI v2.0 running on http://{host}:{port}\n')
    app.run(host=host, port=port, debug=debug, threaded=True)
