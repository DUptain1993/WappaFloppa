# tests/test_bot.py

import unittest
from app.models.bot import Bot
from app import create_app, db

class BotTestCase(unittest.TestCase):
    def setUp(self):
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///test.db'
        self.client = self.app.test_client()
        db.create_all()

    def tearDown(self):
        db.session.remove()
        db.drop_all()

    def test_bot_creation(self):
        bot = Bot(
            id='testbot123',
            session_token='testtoken123',
            os_info='Test OS Info',
            ip_address='192.168.1.1',
            hostname='testhost'
        )
        db.session.add(bot)
        db.session.commit()
        self.assertIsNotNone(bot.id)

    def test_bot_to_dict(self):
        bot = Bot(
            id='testbot123',
            session_token='testtoken123',
            os_info='Test OS Info',
            ip_address='192.168.1.1',
            hostname='testhost'
        )
        bot_dict = bot.to_dict()
        self.assertEqual(bot_dict['id'], 'testbot123')
        self.assertEqual(bot_dict['session_token'], 'testtoken123')
        self.assertEqual(bot_dict['os_info'], 'Test OS Info')
        self.assertEqual(bot_dict['ip_address'], '192.168.1.1')
        self.assertEqual(bot_dict['hostname'], 'testhost')

    def test_list_bots(self):
        bot1 = Bot(
            id='testbot123',
            session_token='testtoken123',
            os_info='Test OS Info 1',
            ip_address='192.168.1.1',
            hostname='testhost1'
        )
        bot2 = Bot(
            id='testbot456',
            session_token='testtoken456',
            os_info='Test OS Info 2',
            ip_address='192.168.1.2',
            hostname='testhost2'
        )
        db.session.add(bot1)
        db.session.add(bot2)
        db.session.commit()
        response = self.client.get('/api/bots')
        self.assertEqual(response.status_code, 200)
        self.assertEqual(len(response.json), 2)

    def test_get_bot(self):
        bot = Bot(
            id='testbot123',
            session_token='testtoken123',
            os_info='Test OS Info',
            ip_address='192.168.1.1',
            hostname='testhost'
        )
        db.session.add(bot)
        db.session.commit()
        response = self.client.get('/api/bot/testbot123')
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json['id'], 'testbot123')

    def test_delete_bot(self):
        bot = Bot(
            id='testbot123',
            session_token='testtoken123',
            os_info='Test OS Info',
            ip_address='192.168.1.1',
            hostname='testhost'
        )
        db.session.add(bot)
        db.session.commit()
        response = self.client.post('/api/delete_bot/testbot123')
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json['success'], True)

if __name__ == '__main__':
    unittest.main()
