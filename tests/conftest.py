import pytest

from app import create_app
from app.extensions import db
from app.models.user import User


@pytest.fixture
def app(tmp_path):
    app = create_app('testing')
    app.config['REPORTS_DIR'] = tmp_path / 'reports'
    app.config['REPORTS_DIR'].mkdir(parents=True, exist_ok=True)

    with app.app_context():
        db.create_all()
        user = User(username='testauditor', email='auditor@test.com', organization='Test Lab')
        user.set_password('Secret123!')
        db.session.add(user)
        db.session.commit()

        yield app

        db.session.remove()
        db.drop_all()


@pytest.fixture
def client(app):
    return app.test_client()


@pytest.fixture
def auth_client(client):
    client.post('/auth/login', data={'username': 'testauditor', 'password': 'Secret123!'}, follow_redirects=True)
    return client


@pytest.fixture
def runner(app):
    return app.test_cli_runner()
