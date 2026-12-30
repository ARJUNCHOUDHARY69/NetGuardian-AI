def test_register_user_strong_password(client):
    # Weak password rejected
    bad = client.post('/auth/register', data={
        'username': 'weakuser',
        'email': 'weak@auditor.com',
        'password': 'abc',
        'confirm_password': 'abc',
    }, follow_redirects=True)
    assert b'at least 8 characters' in bad.data

    # Valid registration succeeds
    res = client.post('/auth/register', data={
        'username': 'newauditor',
        'email': 'new@auditor.com',
        'password': 'Password123',
        'confirm_password': 'Password123',
    }, follow_redirects=True)
    assert res.status_code == 200
    assert b'Registration successful' in res.data


def test_login_logout_and_open_redirect_blocked(client):
    # Open redirect attempt must stay internal
    res = client.post('/auth/login?next=https://evil.example.com', data={
        'username': 'testauditor',
        'password': 'Secret123!',
    }, follow_redirects=False)
    assert res.status_code == 302
    assert 'evil.example.com' not in res.headers.get('Location', '')
    assert '/dashboard' in res.headers.get('Location', '')

    dash = client.get('/dashboard')
    assert dash.status_code == 200
    assert b'Executive Security Command Center' in dash.data

    out = client.post('/auth/logout', follow_redirects=True)
    assert out.status_code == 200
    assert b'logged out' in out.data
