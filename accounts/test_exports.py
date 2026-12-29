"""Data copies are deleted once their download link has expired.

Storage is faked; nothing leaves the machine.
"""

from datetime import timedelta
from unittest import mock

from django.test import TestCase, override_settings
from django.utils import timezone

from accounts.models import Profile
from accounts.services import DataExportService
from accounts.tasks import delete_expired_exports


@override_settings(USE_SUPABASE_STORAGE=True)
class DeleteExpiredExportsTests(TestCase):
    def setUp(self):
        self.person = Profile.objects.create(email='person@example.com')

    def run_task(self, *pages, delete_error=None):
        """Each page is {key: age in days}. Returns the keys it asked to delete."""
        client = mock.Mock()
        client.get_paginator.return_value.paginate.return_value = [
            {'Contents': [{'Key': k, 'LastModified': timezone.now() - timedelta(days=d)} for k, d in page.items()]}
            if page else {} for page in pages]
        client.delete_object.side_effect = delete_error
        self.client_used = client
        with mock.patch.object(DataExportService, '_get_s3_client', return_value=client):
            self.result = delete_expired_exports()
        return self.asked()

    def asked(self):
        calls = self.client_used.delete_object.call_args_list
        self.assertTrue(all(call.kwargs['Bucket'] == 'exports' for call in calls))
        return [call.kwargs['Key'] for call in calls]

    def key(self, stamp='20260101_030000', profile=None):
        return f'{(profile or self.person).id}/{stamp}.json'

    def test_only_copies_past_their_link_are_deleted_on_every_page(self):
        old, fresh, later = self.key(), self.key('20260108_030000'), self.key('20260102_030000')
        self.assertEqual(self.run_task({old: 9, fresh: 7.5}, {later: 30}), [old, later])
        self.assertEqual(self.result, {'deleted': 2})

    def test_a_file_we_did_not_write_is_left_alone(self):
        self.assertEqual(self.run_task({
            'backup.json': 99, f'{self.person.id}/notes.txt': 99, f'old/{self.key()}': 99, f'{self.key()}.bak': 99}), [])

    def test_a_legal_hold_keeps_the_copy(self):
        held = Profile.objects.create(email='held@example.com', legal_hold=True)
        self.assertEqual(self.run_task({self.key(profile=held): 99, self.key(): 99}), [self.key()])

    def test_an_empty_bucket_is_fine(self):
        self.assertEqual(self.run_task({}), [])

    def test_one_failure_does_not_stop_the_rest_and_is_reported(self):
        first, second = self.key(), self.key('20260102_030000')
        with self.assertLogs('accounts.services', level='ERROR'), self.assertRaisesMessage(RuntimeError, '1 of 2'):
            self.run_task({first: 9, second: 9}, delete_error=[OSError('storage down'), None])
        self.assertEqual(self.asked(), [first, second])

    @override_settings(USE_SUPABASE_STORAGE=False)
    def test_without_storage_there_is_nothing_to_do(self):
        self.assertEqual(self.run_task({self.key(): 99}), [])
