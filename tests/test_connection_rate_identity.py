import unittest
from helpers import RUNTIME
from starlette.requests import Request
from auth_http import client_ip


class ConnectionRateIdentityTests(unittest.TestCase):
    def request(self, peer, headers):
        return Request({"type": "http", "method": "GET", "path": "/", "client": (peer, 1000),
                        "headers": [(key.encode(), value.encode()) for key, value in headers.items()]})

    def test_loopback_proxy_hints_are_validated(self):
        self.assertEqual(client_ip(self.request("127.0.0.1", {"x-forwarded-for": "invalid"})), "127.0.0.1")
        self.assertEqual(client_ip(self.request("127.0.0.1", {"cf-connecting-ip": "203.0.113.1",
                         "x-forwarded-for": "203.0.113.2"})), "203.0.113.1")
        self.assertEqual(client_ip(self.request("203.0.113.3", {"cf-connecting-ip": "203.0.113.2"})),
                         "203.0.113.3")
