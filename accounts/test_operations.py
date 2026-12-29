"""Behind the scenes: the admin page, the monthly check, and payment alerts."""

import uuid
from types import SimpleNamespace
from unittest import mock

from django.contrib.admin.sites import site
from django.contrib.auth import get_user_model
from django.test import RequestFactory, TestCase
from django.urls import NoReverseMatch, reverse

from accounts.models import Profile


class AdminPageForStaffTests(TestCase):
    def test_a_staff_visit_locks_one_field_and_leaves_the_page_intact(self):
        page = site._registry[Profile]
        request = RequestFactory().get('/')
        User = get_user_model()
        before = list(page.readonly_fields)
        request.user = User.objects.create_user('staff', password='x', is_staff=True)
        self.assertEqual(list(page.get_readonly_fields(request)), [*before, 'legal_hold_approved_by'])
        request.user = User.objects.create_superuser('admin', 'admin@example.com', 'x')
        self.assertEqual(list(page.get_readonly_fields(request)), before)


class BackgroundJobsAreNotPublicTests(TestCase):
    def test_no_address_starts_a_background_job(self):
        with self.assertRaises(NoReverseMatch):
            reverse('run-check-deletion-grace-periods')


class OrphanCheckTests(TestCase):
    def run_check(self, *pages):
        from workspaces.tasks import monthly_supabase_orphan_check
        with mock.patch('workspaces.tasks.create_client') as client:
            admin = client.return_value.auth.admin
            admin.list_users.side_effect = [[SimpleNamespace(id=str(i)) for i in page] for page in pages]
            return monthly_supabase_orphan_check()

    def test_people_on_later_pages_and_deleted_people_are_not_orphans(self):
        first, second = (Profile.objects.create(email=f'{n}@example.com') for n in 'ab')
        Profile.objects.create(email='deleted@example.com', is_active=False)
        orphan = Profile.objects.create(email='orphan@example.com')
        full_page = [first.id, *(uuid.uuid4() for _ in range(999))]
        result = self.run_check(full_page, [second.id])
        self.assertEqual(result['orphaned_profile_ids_sample'], [str(orphan.id)])

    def test_a_check_that_could_not_run_fails_instead_of_looking_fine(self):
        from workspaces.tasks import monthly_supabase_orphan_check
        with mock.patch('workspaces.tasks.create_client') as client:
            client.return_value.auth.admin.list_users.side_effect = OSError('unreachable')
            with self.assertRaises(OSError):
                monthly_supabase_orphan_check()


class PaymentFailedAlertTests(TestCase):
    def test_the_alert_names_the_person_in_both_stripe_shapes(self):
        from accounts.views import StripeWebhookView
        from rest_framework.test import APIRequestFactory
        Profile.objects.create(email='payer@example.com', stripe_customer_id='cus_1', stripe_subscription_id='sub_1')
        for invoice in ({'subscription': 'sub_1'}, {'customer': 'cus_1'}):
            event = {'type': 'invoice.payment_failed', 'data': {'object': invoice}}
            request = APIRequestFactory().post('/', {}, format='json')
            with self.subTest(invoice), mock.patch('accounts.views.stripe.Webhook.construct_event', return_value=event), \
                    self.assertLogs('accounts.views', level='ERROR') as logs:
                StripeWebhookView.as_view()(request)
            self.assertIn('payer@example.com', logs.output[0])
