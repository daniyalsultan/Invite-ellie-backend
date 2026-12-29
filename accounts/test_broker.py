from django.test import SimpleTestCase
from kombu import Connection
from kombu.exceptions import OperationalError


class BrokerPackagesTests(SimpleTestCase):
    def test_celery_can_use_the_installed_redis_package(self):
        """Kombu refuses a redis package it does not support before it connects.

        A rebuild once picked up such a pair and the worker stopped at startup.
        Nothing listens on this port, so a supported pair gets as far as a
        refused connection.
        """
        with self.assertRaises(OperationalError):
            Connection('redis://127.0.0.1:1/0', connect_timeout=1).ensure_connection(max_retries=1, timeout=1)
