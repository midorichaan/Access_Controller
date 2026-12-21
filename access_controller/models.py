import logging
from django.core.cache import cache
from django.conf import settings
from django.db import models

logger = logging.getLogger(__name__)

CONFIG_CACHE_KEY = "access_control_config_solo"


class AccessControlConfig(models.Model):
    """
    アクセスコントローラーの動的設定モデル（シングルトン）
    管理画面からリアルタイムに変更可能
    """
    is_enabled = models.BooleanField(
        default=True,
        verbose_name="アクセスコントローラー有効化",
        help_text="チェックを外すと、レート制限およびスキャン検知が一時停止します。"
    )
    rate_limit_max = models.PositiveIntegerField(
        default=100,
        verbose_name="最大リクエスト数",
        help_text="指定時間内に許容する最大リクエスト数"
    )
    rate_limit_window = models.PositiveIntegerField(
        default=60,
        verbose_name="レート制限の計測時間（秒）",
        help_text="リクエスト数をカウントするウィンドウ時間（例: 60秒）"
    )
    block_duration = models.PositiveIntegerField(
        default=600,
        verbose_name="ブロック継続時間（秒）",
        help_text="違反者を一時ブロックする秒数（例: 600秒 = 10分）"
    )
    instant_block_patterns = models.TextField(
        default=".env\nsetup.cgi\nboaform\n.gitconfig\n.pypirc\nwp-login\nphpmyadmin",
        verbose_name="即時ブロックURLパターン",
        help_text="アクセスされた瞬間に即時ブロックする悪意のあるURLパターン（改行区切り）"
    )
    whitelist_ips = models.TextField(
        blank=True,
        default="127.0.0.1",
        verbose_name="ホワイトリストIP",
        help_text="レート制限・ブロックの対象外とするIPアドレス（改行区切り）"
    )
    permanent_ban_ips = models.TextField(
        blank=True,
        default="",
        verbose_name="永久BAN IP",
        help_text="永久にアクセスを禁止するIPアドレス（改行区切り）"
    )
    manual_block_ips = models.TextField(
        blank=True,
        default="",
        verbose_name="手動ブロックIP",
        help_text="管理者が一時的に遮断したIPアドレス（改行区切り）"
    )
    exclude_paths = models.TextField(
        default="/static/\n/media/\n/favicon.ico\n/summary/",
        verbose_name="制限除外パスプレフィックス",
        help_text="レート制限のカウントから除外するURLパスプレフィックス（改行区切り）"
    )
    updated_at = models.DateTimeField(auto_now=True, verbose_name="最終更新日時")

    def __str__(self):
        return "アクセスコントローラー全体設定"

    def save(self, *args, **kwargs):
        # 常にID=1のシングルトンとして保存
        self.pk = 1
        super().save(*args, **kwargs)
        # 設定が変更されたらキャッシュをクリア
        cache.delete(CONFIG_CACHE_KEY)

    @classmethod
    def get_solo(cls):
        """
        キャッシュまたはDBからシングルトン設定オブジェクトを取得
        """
        config = cache.get(CONFIG_CACHE_KEY)
        if config is None:
            try:
                config, _ = cls.objects.get_or_create(pk=1)
                cache.set(CONFIG_CACHE_KEY, config, timeout=300)  # 5分間キャッシュ
            except Exception:
                # テーブルが未マイグレーションの場合などの安全なフォールバック
                return cls()
        return config

    def get_block_patterns_list(self):
        """改行区切りの即時ブロックパターンをリストで返す"""
        return [p.strip() for p in self.instant_block_patterns.splitlines() if p.strip()]

    def get_whitelist_ips_list(self):
        """改行区切りのホワイトリストIPをリストで返す"""
        return [ip.strip() for ip in self.whitelist_ips.splitlines() if ip.strip()]

    def get_exclude_paths_list(self):
        """改行区切りの除外パスをリストで返す"""
        return [path.strip() for path in self.exclude_paths.splitlines() if path.strip()]

    def get_permanent_ban_ips_list(self):
        """永久BAN IPをリストで返す"""
        return [ip.strip() for ip in self.permanent_ban_ips.splitlines() if ip.strip()]

    def get_manual_block_ips_list(self):
        """手動ブロックIPをリストで返す"""
        return [ip.strip() for ip in self.manual_block_ips.splitlines() if ip.strip()]

    class Meta:
        verbose_name = "アクセスコントロール設定"
        verbose_name_plural = "アクセスコントロール設定"


class SecurityAuditLog(models.Model):
    ip_address = models.GenericIPAddressField(verbose_name="IPアドレス")
    path = models.CharField(max_length=500, verbose_name="アクセス先URL")
    reason = models.CharField(max_length=200, verbose_name="ブロック理由")
    timestamp = models.DateTimeField(auto_now_add=True, verbose_name="検知日時")
    is_blocked = models.BooleanField(default=True, verbose_name="ブロック中")

    def __str__(self):
        return f"{self.timestamp} - {self.ip_address} ({self.reason})"

    def save(self, *args, **kwargs):
        super().save(*args, **kwargs)

        # ブロックが解除された場合（is_blocked=False）、Redis側のブロックキーも削除
        if not self.is_blocked and self.ip_address:
            try:
                import redis as red
                password = getattr(settings, 'REDIS_PASSWORD', None) or None
                r = red.Redis(
                    host=getattr(settings, 'REDIS_HOST', 'localhost'),
                    port=getattr(settings, 'REDIS_PORT', 6379),
                    db=getattr(settings, 'REDIS_DB', 0),
                    password=password,
                    decode_responses=True,
                    socket_timeout=1.0,
                )
                r.delete(f"block:{self.ip_address}")
            except Exception as e:
                logger.warning(f"Failed to clear Redis block key for {self.ip_address}: {e}")

    class Meta:
        verbose_name = "セキュリティ監査ログ"
        verbose_name_plural = "セキュリティ監査ログ一覧"
        ordering = ['-timestamp']
