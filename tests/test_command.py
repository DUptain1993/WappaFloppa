# tests/test_command.py

import unittest
from app.models.command import Command
from app import create_app, db

class CommandTestCase(unittest.TestCase):
    def setUp(self):
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///test.db'
        self.client = self.app.test_client()
        db.create_all()

    def tearDown(self):
        db.session.remove()
        db.drop_all()

    def test_command_creation(self):
        command = Command(
            id='testcommand123',
            bot_id='testbot123',
            command='testcommand',
            args='testargs'
        )
        db.session.add(command)
        db.session.commit()
        self.assertIsNotNone(command.id)

    def test_command_to_dict(self):
        command = Command(
            id='testcommand123',
            bot_id='testbot123',
            command='testcommand',
            args='testargs'
        )
        command_dict = command.to_dict()
        self.assertEqual(command_dict['id'], 'testcommand123')
        self.assertEqual(command_dict['bot_id'], 'testbot123')
        self.assertEqual(command_dict['command'], 'testcommand')
        self.assertEqual(command_dict['args'], 'testargs')

    def test_list_commands(self):
        command1 = Command(
            id='testcommand123',
            bot_id='testbot123',
            command='testcommand1',
            args='testargs1'
        )
        command2 = Command(
            id='testcommand456',
            bot_id='testbot456',
            command='testcommand2',
            args='testargs2'
        )
        db.session.add(command1)
        db.session.add(command2)
        db.session.commit()
        response = self.client.get('/api/commands')
        self.assertEqual(response.status_code, 200)
        self.assertEqual(len(response.json), 2)

    def test_get_command(self):
        command = Command(
            id='testcommand123',
            bot_id='testbot123',
            command='testcommand',
            args='testargs'
        )
        db.session.add(command)
        db.session.commit()
        response = self.client.get('/api/command/testcommand123')
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json['id'], 'testcommand123')

    def test_delete_command(self):
        command = Command(
            id='testcommand123',
            bot_id='testbot123',
            command='testcommand',
            args='testargs'
        )
        db.session.add(command)
        db.session.commit()
        response = self.client.post('/api/delete_command/testcommand123')
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json['success'], True)

if __name__ == '__main__':
    unittest.main()
