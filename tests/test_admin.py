# tests/test_admin.py

import unittest
from app.models.admin import Admin
from app import create_app, db

class AdminTestCase(unittest.TestCase):
    def setUp(self):
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///test.db'
        self.client = self.app.test_client()
        db.create_all()

    def tearDown(self):
        db.session.remove()
        db.drop_all()

    def test_admin_creation(self):
        admin = Admin(username='testadmin', password='testpassword')
        admin.set_password('testpassword')
        db.session.add(admin)
        db.session.commit()
        self.assertIsNotNone(admin.id)

    def test_admin_login(self):
        admin = Admin(username='testadmin', password='testpassword')
        admin.set_password('testpassword')
        db.session.add(admin)
        db.session.commit()
        response = self.client.post('/admin/login', data=dict(
            username='testadmin',
            password='testpassword'
        ), follow_redirects=True)
        self.assertIn(b'Dashboard', response.data)

    def test_admin_logout(self):
        response = self.client.post('/admin/logout', follow_redirects=True)
        self.assertIn(b'Login', response.data)

if __name__ == '__main__':
    unittest.main()
