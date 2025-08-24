# tests/test_payloay.py

import unittest
from app.models.payload import Payload
from app import create_app, db

class PayloadTestCase(unittest.TestCase):
    def setUp(self):
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///test.db'
        self.client = self.app.test_client()
        db.create_all()

    def tearDown(self):
        db.session.remove()
        db.drop_all()

    def test_payload_creation(self):
        payload = Payload(
            id='testpayload123',
            name='testpayload',
            payload_type='executable',
            platform='windows',
            architecture='x86',
            payload_data=b'testdata',
            encryption_key='testkey'
        )
        db.session.add(payload)
        db.session.commit()
        self.assertIsNotNone(payload.id)

    def test_payload_to_dict(self):
        payload = Payload(
            id='testpayload123',
            name='testpayload',
            payload_type='executable',
            platform='windows',
            architecture='x86',
            payload_data=b'testdata',
            encryption_key='testkey'
        )
        payload_dict = payload.to_dict()
        self.assertEqual(payload_dict['id'], 'testpayload123')
        self.assertEqual(payload_dict['name'], 'testpayload')
        self.assertEqual(payload_dict['payload_type'], 'executable')
        self.assertEqual(payload_dict['platform'], 'windows')
        self.assertEqual(payload_dict['architecture'], 'x86')
        self.assertEqual(payload_dict['encryption_key'], 'testkey')

    def test_list_payloads(self):
        payload1 = Payload(
            id='testpayload123',
            name='testpayload1',
            payload_type='executable',
            platform='windows',
            architecture='x86',
            payload_data=b'testdata1',
            encryption_key='testkey1'
        )
        payload2 = Payload(
            id='testpayload456',
            name='testpayload2',
            payload_type='script',
            platform='linux',
            architecture='x64',
            payload_data=b'testdata2',
            encryption_key='testkey2'
        )
        db.session.add(payload1)
        db.session.add(payload2)
        db.session.commit()
        response = self.client.get('/api/payloads')
        self.assertEqual(response.status_code, 200)
        self.assertEqual(len(response.json), 2)

    def test_get_payload(self):
        payload = Payload(
            id='testpayload123',
            name='testpayload',
            payload_type='executable',
            platform='windows',
            architecture='x86',
            payload_data=b'testdata',
            encryption_key='testkey'
        )
        db.session.add(payload)
        db.session.commit()
        response = self.client.get('/api/payload/testpayload123')
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json['id'], 'testpayload123')

    def test_delete_payload(self):
        payload = Payload(
            id='testpayload123',
            name='testpayload',
            payload_type='executable',
            platform='windows',
            architecture='x86',
            payload_data=b'testdata',
            encryption_key='testkey'
        )
        db.session.add(payload)
        db.session.commit()
        response = self.client.post('/api/delete_payload/testpayload123')
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json['success'], True)

if __name__ == '__main__':
    unittest.main()
