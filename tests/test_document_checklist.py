import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch
import function_app as f


class DocumentChecklistTests(unittest.TestCase):
    def test_simplified_requirements_follow_the_client_answers(self):
        for source in ('Direct Client', 'Referral'):
            with self.subTest(source=source):
                self.assertEqual(f.get_required_documents('alt_doc', dict(Source=source, IsSelfEmployed='No', HasProperty='No', HasTaxReturn='No')), ['id', 'passport', 'payslip'])
                self.assertEqual(f.get_required_documents('alt_doc', dict(Source=source, IsSelfEmployed='Yes', HasProperty='Yes', HasTaxReturn='Yes', BorrowerType='Business')), ['id', 'passport', 'last-6-months-mortgage-statements', 'council-rates-notice', 'bas-from-ato-portal', 'business-banking-statements', 'company-tax-returns'])
                self.assertEqual(f.get_required_documents('full_doc', dict(Source=source, IsSelfEmployed='No', HasProperty='No', HasTaxReturn='Yes', BorrowerType='Personal')), ['id', 'passport', 'payslip', 'management-reports-financial-statements', 'group-certificate-payment-summary', 'individual-tax-returns'])

    def test_broker_legacy_requirements_remain_available(self):
        self.assertEqual(f.get_required_documents('alt_doc'), ['bas-from-ato-portal', 'business-banking-statements', 'id', 'passport', 'last-6-months-mortgage-statements', 'council-rates-notice'])

    def test_outstanding_includes_pending_rejected_and_absent_but_not_approved_or_waived(self):
        client = SimpleNamespace(TransactionType='full_doc', Source='Broker')
        for approved in ('Verified', 'Approved', 'Complete', 'Completed'):
            with self.subTest(approved=approved):
                cursor = Mock()
                cursor.fetchone.return_value = client
                cursor.fetchall.return_value = [
                    SimpleNamespace(DocumentType='id', Status=approved),
                    SimpleNamespace(DocumentType='payslip', Status='Pending'),
                    SimpleNamespace(DocumentType='council-rates-notice', Status='Rejected'),
                    SimpleNamespace(DocumentType='id', Status='Rejected'),
                ]
                with patch.object(f, 'get_client_waived_documents', return_value=['passport']):
                    result = f.get_client_document_status(cursor, 1)
                self.assertNotIn('id', result['outstandingDocuments'])
                self.assertNotIn('passport', result['outstandingDocuments'])
                for document in ('payslip', 'council-rates-notice', 'company-tax-returns'):
                    self.assertIn(document, result['outstandingDocuments'])
                self.assertFalse(result['isComplete'])
