# tests/test_task.py

import unittest
from app.models.task import Task
from app import create_app, db

class TaskTestCase(unittest.TestCase):
    def setUp(self):
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///test.db'
        self.client = self.app.test_client()
        db.create_all()

    def tearDown(self):
        db.session.remove()
        db.drop_all()

    def test_task_creation(self):
        task = Task(
            id='testtask123',
            bot_id='testbot123',
            task_type='command',
            command='testcommand',
            args='testargs',
            payload_id='testpayload123'
        )
        db.session.add(task)
        db.session.commit()
        self.assertIsNotNone(task.id)

    def test_task_to_dict(self):
        task = Task(
            id='testtask123',
            bot_id='testbot123',
            task_type='command',
            command='testcommand',
            args='testargs',
            payload_id='testpayload123'
        )
        task_dict = task.to_dict()
        self.assertEqual(task_dict['id'], 'testtask123')
        self.assertEqual(task_dict['bot_id'], 'testbot123')
        self.assertEqual(task_dict['task_type'], 'command')
        self.assertEqual(task_dict['command'], 'testcommand')
        self.assertEqual(task_dict['args'], 'testargs')
        self.assertEqual(task_dict['payload_id'], 'testpayload123')

    def test_list_tasks(self):
        task1 = Task(
            id='testtask123',
            bot_id='testbot123',
            task_type='command',
            command='testcommand1',
            args='testargs1',
            payload_id='testpayload123'
        )
        task2 = Task(
            id='testtask456',
            bot_id='testbot456',
            task_type='payload',
            command='testcommand2',
            args='testargs2',
            payload_id='testpayload456'
        )
        db.session.add(task1)
        db.session.add(task2)
        db.session.commit()
        response = self.client.get('/api/tasks')
        self.assertEqual(response.status_code, 200)
        self.assertEqual(len(response.json), 2)

    def test_get_task(self):
        task = Task(
            id='testtask123',
            bot_id='testbot123',
            task_type='command',
            command='testcommand',
            args='testargs',
            payload_id='testpayload123'
        )
        db.session.add(task)
        db.session.commit()
        response = self.client.get('/api/task/testtask123')
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json['id'], 'testtask123')

    def test_delete_task(self):
        task = Task(
            id='testtask123',
            bot_id='testbot123',
            task_type='command',
            command='testcommand',
            args='testargs',
            payload_id='testpayload123'
        )
        db.session.add(task)
        db.session.commit()
        response = self.client.post('/api/delete_task/testtask123')
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json['success'], True)

if __name__ == '__main__':
    unittest.main()
