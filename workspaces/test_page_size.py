"""?page_size= on lists: a menu of workspaces needs all of them, not ten."""

from django.test import TestCase
from rest_framework.test import APIRequestFactory

from accounts.models import Profile
from workspaces.models import Workspace, WorkspaceMembership
from workspaces.views import WorkspaceViewSet


class PageSizeTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.person = Profile.objects.create(email='agency@example.com')
        workspaces = Workspace.objects.bulk_create(
            Workspace(owner=cls.person, name=f'Client {i:03}') for i in range(101))
        WorkspaceMembership.objects.bulk_create(
            WorkspaceMembership(workspace=w, profile=cls.person, role='owner') for w in workspaces)

    def names(self, **params):
        request = APIRequestFactory().get('/api/workspaces/', {'ordering': 'name', **params})
        request.profile = self.person
        self.data = WorkspaceViewSet.as_view({'get': 'list'})(request).data
        return [row['name'] for row in self.data['results']]

    def test_the_app_gets_as_many_as_it_asks_for(self):
        self.assertEqual(self.names(page_size=50), [f'Client {i:03}' for i in range(50)])

    def test_pages_of_that_size_follow_on(self):
        self.names(page_size=100)
        self.assertIn('page_size=100', self.data['next'])
        self.assertEqual(self.names(page_size=100, page=2), ['Client 100'])
        self.assertIsNone(self.data['next'])

    def test_ten_unless_asked_and_never_more_than_a_hundred(self):
        self.assertEqual(len(self.names()), 10)
        self.assertEqual(len(self.names(page_size=100000)), 100)
        self.assertEqual(len(self.names(page_size='abc')), 10)
