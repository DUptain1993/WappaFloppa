# tests/test_target.py

import unittest
from app.models.target import Target
from app import create_app, db

class TargetTestCase(unittest.TestCase):
    def setUp(self):
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///test.db'
        self.client = self.app.test_client()
        db.create_all()

    def tearDown(self):
        db.session.remove()
        db.drop_all()

    def test_target_creation(self):
        target = Target(
            id='testtarget123',
            ip_address='192.168.1.1',
            hostname='testhost',
            os_info='Test OS Info',
            open_ports='22,80,443',
            vulnerabilities='SQL Injection, XSS',
            services='SSH, HTTP, HTTPS'
        )
        db.session.add(target)
        db.session.commit()
        self.assertIsNotNone(target.id)

    def test_target_to_dict(self):
        target = Target(
            id='testtarget123',
            ip_address='192.168.1.1',
            hostname='testhost',
            os_info='Test OS Info',
            open_ports='22,80,443',
            vulnerabilities='SQL Injection, XSS',
            services='SSH, HTTP, HTTPS'
        )
        target_dict = target.to_dict()
        self.assertEqual(target_dict['id'], 'testtarget123')
        self.assertEqual(target_dict['ip_address'], '192.168.1.1')
        self.assertEqual(target_dict['hostname'], 'testhost')
        self.assertEqual(target_dict['os_info'], 'Test OS Info')
        self.assertEqual(target_dict['open_ports'], '22,80,443')
        self.assertEqual(target_dict['vulnerabilities'], 'SQL Injection, XSS')
        self.assertEqual(target_dict['services'], 'SSH, HTTP, HTTPS')

    def test_list_targets(self):
        target1 = Target(
            id='testtarget123',
            ip_address='192.168.1.1',
            hostname='testhost1',
            os_info='Test OS Info 1',
            open_ports='22,80,443',
            vulnerabilities='SQL Injection, XSS',
            services='SSH, HTTP, HTTPS'
        )
        target2 = Target(
            id='testtarget456',
            ip_address='192.168.1.2',
            hostname='testhost2',
            os_info='Test OS Info 2',
            open_ports='22,80,443',
            vulnerabilities='SQL Injection, XSS',
            services='SSH, HTTP, HTTPS'
        )
        db.session.add(target1)
        db.session.add(target2)
        db.session.commit()
        response = self.client.get('/api/targets')
        self.assertEqual(response.status_code, 200)
        self.assertEqual(len(response.json), 2)

    def test_get_target(self):
        target = Target(
            id='testtarget123',
            ip_address='192.168.1.1',
            hostname='testhost',
            os_info='Test OS Info',
            open_ports='22,80,443',
            vulnerabilities='SQL Injection, XSS',
            services='SSH, HTTP, HTTPS'
        )
        db.session.add(target)
        db.session.commit()
        response = self.client.get('/api/target/testtarget123')
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json['id'], 'testtarget123')

    def test_delete_target(self):
        target = Target(
            id='testtarget123',
            ip_address='192.168.1.1',
            hostname='testhost',
            os_info='Test OS Info',
            open_ports='22,80,443',
            vulnerabilities='SQL Injection, XSS',
            services='SSH, HTTP, HTTPS'
        )
        db.session.add(target)
        db.session.commit()
        response = self.client.post('/api/delete_target/testtarget123')
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json['success'], True)

if __name__ == '__main__':
    unittest.main()
