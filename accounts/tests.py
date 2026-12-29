"""Avatar URL on /api/accounts/me/: never held hostage by storage latency.

Storage is mocked; nothing leaves the machine. Run against a throwaway
Postgres with an in-memory cache.
"""

from unittest import mock

from django.core.cache import cache
from django.test import TestCase

from accounts import serializers as account_serializers
from accounts.models import Profile

STORAGE = 'accounts.serializers.default_storage'


class AvatarUrlTests(TestCase):
    def setUp(self):
        cache.clear()
        self.profile = Profile.objects.create(email='a@example.com', avatar_url='https://sso.example/pic.png')
        self.profile.avatar.name = 'avatars/a.webp'

    def url(self):
        return account_serializers.ProfileSerializer().get_avatar_url(self.profile)

    def test_uploaded_avatar_is_signed_when_it_exists(self):
        with mock.patch(STORAGE) as storage:
            storage.exists.return_value = True
            storage.signed_url.return_value = 'https://signed/avatar'
            self.assertEqual(self.url(), 'https://signed/avatar')

    def test_existence_is_remembered_so_storage_is_not_asked_every_time(self):
        with mock.patch(STORAGE) as storage:
            storage.exists.return_value = True
            storage.signed_url.return_value = 'https://signed/avatar'
            self.url(); self.url(); self.url()
            self.assertEqual(storage.exists.call_count, 1)

    def test_missing_file_falls_back_to_the_sso_picture(self):
        with mock.patch(STORAGE) as storage:
            storage.exists.return_value = False
            self.assertEqual(self.url(), 'https://sso.example/pic.png')

    def test_storage_failure_falls_back_instead_of_failing_the_request(self):
        with mock.patch(STORAGE) as storage:
            storage.exists.side_effect = TimeoutError('storage slow')
            self.assertEqual(self.url(), 'https://sso.example/pic.png')
            self.url()
            self.assertEqual(storage.exists.call_count, 1)  # failure remembered briefly

    def test_no_uploaded_avatar_never_touches_storage(self):
        self.profile.avatar.name = ''
        with mock.patch(STORAGE) as storage:
            self.assertEqual(self.url(), 'https://sso.example/pic.png')
            storage.exists.assert_not_called()


class ProfileTriggerInsertTests(TestCase):
    """A database trigger writes this table, and it names a fixed column list.

    Supabase's `sync_user_to_profile` copies a new auth user into profiles. It
    was written once and lists its columns explicitly, so a column added later
    has to work without being named: NOT NULL with no database default makes
    every signup fail, and Supabase reports only "Database error saving new
    user".

    That happened for a month (auto_join_meetings, 2026-08-25 to 2026-09-24).
    This test fails instead, by inserting the way the trigger does.
    """

    # What sync_user_to_profile actually sets, as of 2026-09-24.
    TRIGGER_COLUMNS = {
        'id', 'email', 'first_name', 'last_name', 'avatar_url', 'company', 'company_notes',
        'position', 'audience', 'purpose', 'sso_provider', 'is_active', 'confirmed_at',
        'created_at', 'updated_at', 'first_login', 'show_tour', 'deletion_requested_at',
        'deletion_requested_by_ip', 'deletion_type', 'data_exported', 'data_export_completed_at',
        'deleted_at', 'deletion_completed_at', 'deletion_verified_at', 'legal_hold',
        'legal_hold_reason', 'legal_hold_reason_user_facing', 'legal_hold_case_number',
        'legal_hold_placed_at', 'legal_hold_placed_by_id', 'legal_hold_approved_by_id',
        'retention_basis', 'legal_hold_review_date', 'deletion_verification_token',
        'deletion_verification_sent_at', 'deletion_verification_confirmed_at',
        'excluded_from_backups', 'backup_exclusion_verified_at', 'user_country',
        'is_eu_resident', 'privacy_regulation', 'subscription_auto_renew',
        'subscription_status', 'subscription_plan',
    }

    def columns(self):
        from django.db import connection
        table = Profile._meta.db_table
        with connection.cursor() as cursor:
            cursor.execute("""
                SELECT column_name, data_type, is_nullable, column_default
                FROM information_schema.columns
                WHERE table_name = %s AND table_schema = current_schema()
            """, [table])
            return cursor.fetchall()

    def test_a_signup_insert_naming_only_the_triggers_columns_succeeds(self):
        import uuid
        from datetime import datetime, timezone as dt_timezone
        from django.db import connection, transaction

        def value(name, data_type, nullable):
            if name == 'id':
                return str(uuid.uuid4())
            if name == 'email':
                return 'trigger-probe@example.invalid'
            if nullable == 'YES':
                return None  # the trigger passes NULL for most of these
            if 'timestamp' in data_type:
                return datetime.now(dt_timezone.utc)
            if data_type == 'boolean':
                return False
            return ''

        present = [(n, t, nullable) for n, t, nullable, _ in self.columns() if n in self.TRIGGER_COLUMNS]
        names = ', '.join(n for n, _, _ in present)
        placeholders = ', '.join(['%s'] * len(present))
        with transaction.atomic():
            with connection.cursor() as cursor:
                cursor.execute(
                    f'INSERT INTO {Profile._meta.db_table} ({names}) VALUES ({placeholders})',
                    [value(n, t, nullable) for n, t, nullable in present],
                )
            transaction.set_rollback(True)

    def test_every_column_the_trigger_does_not_set_can_look_after_itself(self):
        unnamed = [
            (name, is_nullable, default) for name, _, is_nullable, default in self.columns()
            if name not in self.TRIGGER_COLUMNS
        ]
        stranded = [name for name, is_nullable, default in unnamed if is_nullable == 'NO' and default is None]
        self.assertEqual(stranded, [], msg=(
            'These columns are NOT NULL with no database default and are not set by '
            "Supabase's sync_user_to_profile trigger, so every signup will fail: "
            f'{stranded}. Give each a database default (see migration 0018).'
        ))


class BeatScheduleTests(TestCase):
    """Every scheduled job must point at a task that actually exists.

    A beat entry naming a task nobody registered does not fail loudly: beat
    logs and carries on, and the job simply never runs. That happened here
    before with a monthly job, and nothing noticed. This fails instead.
    """

    def test_every_scheduled_task_can_be_imported(self):
        import importlib

        from django.conf import settings

        for name, entry in settings.CELERY_BEAT_SCHEDULE.items():
            with self.subTest(job=name):
                module_path, _, attr = entry['task'].rpartition('.')
                module = importlib.import_module(module_path)
                self.assertTrue(
                    hasattr(module, attr),
                    f'{name} is scheduled to run {entry["task"]}, which does not exist',
                )

    def test_stranded_bots_are_scheduled_to_be_reconciled(self):
        """The reconciler sat unscheduled for ten days while a bot stayed
        stranded at "processing". Writing the command was not the fix."""
        from django.conf import settings

        tasks = {e['task'] for e in settings.CELERY_BEAT_SCHEDULE.values()}
        self.assertIn('accounts.tasks.reconcile_bot_outcomes', tasks)

    def test_the_reconciler_asks_recall_server_to_apply(self):
        """A dry run on a schedule changes nothing and reports success."""
        from accounts import tasks

        with mock.patch('requests.post') as post:
            post.return_value.json.return_value = {'open': 0}
            post.return_value.raise_for_status.return_value = None
            with self.settings(RECALL_SERVER_URL='https://recall.example',
                               INTERNAL_API_KEY='k'):
                tasks.reconcile_bot_outcomes()
        self.assertEqual(post.call_args.kwargs['json'], {'apply': True})
        self.assertTrue(post.call_args.args[0].endswith('/api/internal/reconcile-bots'))

    def test_the_reconciler_raises_when_it_cannot_be_configured(self):
        # Returning quietly is how a job stops running without anyone noticing.
        from accounts import tasks

        with self.settings(RECALL_SERVER_URL='', INTERNAL_API_KEY=''):
            with self.assertRaises(RuntimeError):
                tasks.reconcile_bot_outcomes()

    def test_recordings_are_scheduled_to_expire(self):
        """The privacy policy promises this happens; something has to do it."""
        from django.conf import settings

        tasks = {e['task'] for e in settings.CELERY_BEAT_SCHEDULE.values()}
        self.assertIn('accounts.tasks.expire_recordings', tasks)

    def test_the_expiry_job_asks_recall_server_to_apply(self):
        """A sweep that only ever dry-runs would delete nothing, for ever."""
        from unittest import mock

        from accounts.tasks import expire_recordings

        with mock.patch('accounts.tasks.settings') as fake_settings:
            fake_settings.RECALL_SERVER_URL = 'https://recall.example'
            fake_settings.INTERNAL_API_KEY = 'k'
            with mock.patch('requests.post') as post:
                post.return_value.json.return_value = {'expired': 0, 'failed': 0, 'due': 0}
                post.return_value.raise_for_status.return_value = None
                expire_recordings()
        self.assertEqual(post.call_args.kwargs['json'], {'apply': True})

    def test_a_failed_call_is_raised_not_swallowed(self):
        from unittest import mock

        from accounts.tasks import expire_recordings

        with mock.patch('accounts.tasks.settings') as fake_settings:
            fake_settings.RECALL_SERVER_URL = ''
            fake_settings.INTERNAL_API_KEY = ''
            with self.assertRaises(RuntimeError):
                expire_recordings()


class PlanGrantedByHandTests(TestCase):
    """Someone who paid outside the app gets their plan from the admin page."""

    def setUp(self):
        from datetime import timedelta
        from django.utils import timezone
        self.next_year = timezone.now() + timedelta(days=365)
        self.last_week = timezone.now() - timedelta(days=7)

    def reconcile(self):
        from io import StringIO
        from django.core.management import call_command
        out = StringIO()
        with mock.patch('accounts.management.commands.reconcile_subscriptions.stripe.Subscription') as subscription:
            subscription.list.return_value.data = []
            call_command('reconcile_subscriptions', '--apply', stdout=out, stderr=out)
        return out.getvalue()

    def customer(self, **fields):
        return Profile.objects.create(email='founder@example.com', stripe_customer_id='cus_1',
                                      subscription_plan='alignment', **fields)

    def test_the_admin_page_can_change_the_plan(self):
        from django.contrib.admin.sites import site
        from django.contrib.auth import get_user_model
        from django.forms.models import model_to_dict
        from django.test import RequestFactory
        profile = Profile.objects.create(email='founder@example.com')
        request = RequestFactory().get('/')
        request.user = get_user_model().objects.create_superuser('admin', 'admin@example.com', 'x')
        form_class = site._registry[Profile].get_form(request, profile, change=True)
        self.assertIn('subscription_plan', form_class.base_fields)
        data = {k: v for k, v in model_to_dict(profile, form_class.base_fields).items() if v is not None}
        form = form_class({**data, 'subscription_plan': 'alignment', 'subscription_status': 'active'}, instance=profile)
        self.assertTrue(form.is_valid(), form.errors)
        form.save()
        profile.refresh_from_db()
        self.assertEqual(profile.subscription_plan, 'alignment')

    def test_reconciling_with_stripe_keeps_it_until_its_end_date(self):
        profile = self.customer(subscription_status='active', subscription_end_date=self.next_year)
        self.assertIn('granted by hand', self.reconcile())
        profile.refresh_from_db()
        self.assertEqual(profile.subscription_plan, 'alignment')

    def test_reconciling_removes_it_after_its_end_date(self):
        profile = self.customer(subscription_status='active', subscription_end_date=self.last_week)
        self.reconcile()
        profile.refresh_from_db()
        self.assertEqual(profile.subscription_plan, 'free')

    def test_a_subscription_stripe_no_longer_has_is_not_a_grant(self):
        profile = self.customer(subscription_status='active', subscription_end_date=self.next_year,
                                stripe_subscription_id='sub_gone')
        with mock.patch('accounts.management.commands.reconcile_subscriptions.Command._live_subscription', return_value=None):
            self.reconcile()
        profile.refresh_from_db()
        self.assertEqual(profile.subscription_plan, 'free')


class NightlyStorageTests(TestCase):
    def test_it_counts_every_person(self):
        from accounts.models import ProfileStorage
        from workspaces.models import Workspace
        from workspaces.tasks import nightly_storage_maintenance
        owner, other = (Profile.objects.create(email=e) for e in ('owner@example.com', 'other@example.com'))
        Workspace.objects.create(owner=owner, name='Client A')
        with mock.patch('accounts.tasks.supabase') as supabase:
            supabase.storage.from_.return_value.list.return_value = []
            nightly_storage_maintenance()
        self.assertGreater(ProfileStorage.objects.get(user=owner).total_bytes, 0)
        self.assertEqual(ProfileStorage.objects.get(user=other).total_bytes, 0)
