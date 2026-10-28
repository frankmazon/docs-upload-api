import json
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

import function_app as f


class PasswordRecoveryTests(unittest.TestCase):
    def recover(self, *, email_error=None, recent_requests=0):
        connection = Mock()
        cursor = connection.cursor.return_value
        cursor.fetchall.return_value = [SimpleNamespace(
            Id=1, FirstName='Test', LastName='Client',
            Email='test@example.com', GHLContactId='contact-id',
        )]
        cursor.fetchone.return_value = (recent_requests,)
        request = Mock(method='POST', headers={})
        request.get_json.return_value = {'email': 'test@example.com'}
        events = []
        connection.commit.side_effect = lambda: events.append('commit')
        def send(*args):
            events.append('send')
            if email_error:
                raise email_error
        with patch.object(f, 'get_sql_connection', return_value=connection), \
             patch.object(f, 'ensure_password_reset_tokens_table'), \
             patch.object(f, 'hash_client_password', return_value='hashed'), \
             patch.object(f, 'send_ghl_password_reset_email', side_effect=send) as email:
            response = f.client_forgot_password(request)
        return response, connection, email, events

    def test_email_failure_rolls_back_password_and_reports_failure(self):
        response, connection, _, events = self.recover(email_error=RuntimeError('unavailable'))
        self.assertEqual(response.status_code, 502)
        self.assertFalse(json.loads(response.get_body())['success'])
        connection.rollback.assert_called_once()
        connection.commit.assert_not_called()
        self.assertEqual(events, ['send'])

    def test_password_is_committed_after_email_is_accepted(self):
        response, connection, email, events = self.recover()
        self.assertEqual(response.status_code, 200)
        self.assertTrue(json.loads(response.get_body())['success'])
        self.assertEqual(events, ['send', 'commit'])
        connection.rollback.assert_not_called()
        email.assert_called_once()

    def test_rate_limit_reports_retry_instead_of_success(self):
        response, _, email, _ = self.recover(recent_requests=3)
        self.assertEqual(response.status_code, 429)
        self.assertFalse(json.loads(response.get_body())['success'])
        email.assert_not_called()


if __name__ == '__main__':
    unittest.main()
