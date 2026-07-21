def test_register_user(client):
    response = client.post('/auth/register', data={
        'username': 'newauditor',
        'email': 'new@auditor.com',
        'password': 'Password123',
        'confirm_password': 'Password123'
    }, follow_redirects=True)
    assert response.status_code == 200
    assert b'Registration successful' in response.data

def test_login_logout(client):
    # Login
    response = client.post('/auth/login', data={
        'username': 'testauditor',
        'password': 'Secret123!'
    }, follow_redirects=True)
    assert response.status_code == 200
    assert b'Executive Security Dashboard' in response.data

    # Logout
    response = client.get('/auth/logout', follow_redirects=True)
    assert response.status_code == 200
    assert b'You have been logged out' in response.data
