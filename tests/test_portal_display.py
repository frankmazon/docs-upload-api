import json
import unittest
from datetime import datetime
from types import SimpleNamespace
from unittest.mock import Mock, patch
import function_app as f


class PortalDisplayTests(unittest.TestCase):
    def test_lvr_uses_loan_and_security_values(self):
        self.assertEqual(f.calculate_loan_lvr('200000', '250000'), 80)
        self.assertEqual(f.calculate_loan_lvr('$200,000.00', '$250,000.00'), 80)
        self.assertEqual(f.calculate_loan_lvr(1, 3), 33.33)
        self.assertEqual(f.calculate_loan_lvr(0, 100), 0)
        for loan, security in [(1, 0), (None, 100), (-1, 100), ('NaN', 100), (1, 'Infinity')]:
            self.assertIsNone(f.calculate_loan_lvr(loan, security))

    def test_notifications_include_email_for_existing_records(self):
        connection = Mock()
        cursor = connection.cursor.return_value
        cursor.fetchall.return_value = [SimpleNamespace(
            Id=1, ClientId=10, UniqueId='CL-INTERNAL', ClientName='Test Client',
            ClientEmail='test@example.com', Title='New Client Submission',
            Message='Test Client submitted a new client application.',
            NotificationType='client', DocumentType='', Source='Client Portal',
            RedirectTo='/dashboard/client-search?clientId=10', IsRead=False,
            CreatedAt=datetime(2026, 10, 29),
        )]
        with patch.object(f, 'get_sql_connection', return_value=connection), \
             patch.object(f, 'refresh_notification_records'):
            response = f.get_admin_notifications(Mock(method='GET'))
        self.assertEqual(response.status_code, 200)
        notification = json.loads(response.get_body())['notifications'][0]
        self.assertEqual(notification['email'], 'test@example.com')
        self.assertEqual(notification['redirectTo'], '/dashboard/client-search?clientId=10')
        self.assertIn('LEFT JOIN Clients', cursor.execute.call_args.args[0])
