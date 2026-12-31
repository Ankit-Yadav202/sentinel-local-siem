from django.http import HttpResponse
from django.test import RequestFactory, SimpleTestCase

from api.security_middleware import LocalOnlyMiddleware


class LocalOnlyMiddlewareTests(SimpleTestCase):
    def setUp(self):
        self.factory = RequestFactory()
        self.middleware = LocalOnlyMiddleware(lambda request: HttpResponse("ok"))

    def test_ipv4_loopback_is_allowed(self):
        response = self.middleware(self.factory.get("/", REMOTE_ADDR="127.0.0.1"))
        self.assertEqual(response.status_code, 200)
        self.assertIn("Content-Security-Policy", response)

    def test_ipv6_loopback_is_allowed(self):
        response = self.middleware(self.factory.get("/", REMOTE_ADDR="::1"))
        self.assertEqual(response.status_code, 200)

    def test_remote_client_is_rejected(self):
        response = self.middleware(self.factory.get("/", REMOTE_ADDR="203.0.113.10"))
        self.assertEqual(response.status_code, 403)

    def test_invalid_remote_address_is_rejected(self):
        response = self.middleware(self.factory.get("/", REMOTE_ADDR="not-an-ip"))
        self.assertEqual(response.status_code, 403)
