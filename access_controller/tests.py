"""REDIS_DB=15 python manage.py test access_controller  (RedisのDB 15の中身を消去する)
モジュールはRedis接続を起動時に作るため、DBの指定は環境変数で行う。"""
from django.contrib.auth.models import User
from django.core.cache import cache
from unittest import mock

from django.test import TestCase

from . import middleware

from .models import AccessControlConfig, SecurityAuditLog

import redis

class AccessControllerTest(TestCase):
    def setUp(self):
        middleware.redis_client.flushdb()
        cache.clear()
        c = AccessControlConfig.get_solo()
        c.instant_block_patterns = ".env\n.php\nboaform"
        c.rate_limit_max, c.rate_limit_window, c.block_duration = 5, 60, 600
        c.whitelist_ips = "127.0.0.1"
        c.save()

    def get(self, path, ip="203.0.113.5", **extra):
        return self.client.get(path, HTTP_X_REAL_IP=ip, **extra)

    def test_pattern_blocks_ip_and_logs_once(self):
        self.assertEqual(self.get("/").status_code, 200)
        self.assertEqual(self.get("/a/.ENV").status_code, 403)     # 大文字小文字を区別しない
        self.assertEqual(self.get("/").status_code, 403)
        self.assertEqual(self.get("/", ip="203.0.113.6").status_code, 200)
        self.assertEqual(SecurityAuditLog.objects.count(), 1)

    def test_rate_limit_allows_max_then_blocks(self):
        codes = [self.get("/").status_code for _ in range(5)]
        self.assertEqual(codes, [200] * 5)
        self.assertEqual(self.get("/").status_code, 429)
        self.assertEqual(self.get("/").status_code, 403)
        self.assertTrue(SecurityAuditLog.objects.get().reason.startswith("Rate Limit Exceeded"))

    def test_spoofed_headers_from_untrusted_peer_are_ignored(self):
        self.client.get("/.env", REMOTE_ADDR="198.51.100.9", HTTP_X_REAL_IP="203.0.113.77",
                        HTTP_X_FORWARDED_FOR="203.0.113.78")
        self.assertEqual(SecurityAuditLog.objects.get().ip_address, "198.51.100.9")

    def test_x_forwarded_for_is_not_used(self):
        self.client.get("/.env", REMOTE_ADDR="127.0.0.1", HTTP_X_FORWARDED_FOR="1.2.3.4")
        self.assertEqual(SecurityAuditLog.objects.count(), 0)      # 127.0.0.1はホワイトリスト

    def test_permanent_ban_logs_once(self):
        c = AccessControlConfig.get_solo(); c.permanent_ban_ips = "203.0.113.9"; c.save()
        for _ in range(3):
            self.assertEqual(self.get("/", ip="203.0.113.9").status_code, 403)
        self.assertEqual(SecurityAuditLog.objects.count(), 1)

    def test_unblock_clears_block_and_counter(self):
        for _ in range(7):
            self.get("/")
        log = SecurityAuditLog.objects.get()
        log.is_blocked = False
        log.save()
        self.assertEqual(self.get("/").status_code, 200)       # 解除後すぐに再ブロックされない

    def test_fail_open_when_redis_is_down(self):
        with mock.patch.object(middleware, "judge", side_effect=redis.ConnectionError("down")), \
                self.assertLogs("access_controller.middleware", "WARNING"):
            self.assertEqual(self.get("/").status_code, 200)

    def test_disabled(self):
        c = AccessControlConfig.get_solo(); c.is_enabled = False; c.save()
        self.assertEqual(self.get("/.env").status_code, 404)


class InvalidIpHeaderTests(TestCase):
    def test_invalid_real_ip_falls_back_to_remote(self):
        from django.test import RequestFactory
        from . import middleware as m
        mw = m.AccessControllerMiddleware(lambda r: None)
        for bad in ['unknown', 'abc', '1.2.3.4, 5.6.7.8', '', '999.1.1.1']:
            req = RequestFactory().get('/', HTTP_X_REAL_IP=bad, REMOTE_ADDR='127.0.0.1')
            self.assertEqual(mw.get_client_ip(req), '127.0.0.1')
        req = RequestFactory().get('/', HTTP_X_REAL_IP=' 203.0.113.5 ', REMOTE_ADDR='127.0.0.1')
        self.assertEqual(mw.get_client_ip(req), '203.0.113.5')
