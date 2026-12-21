import logging
import redis as red
from django.conf import settings
from django.shortcuts import render

from .models import SecurityAuditLog, AccessControlConfig

logger = logging.getLogger(__name__)

# Redis コネクションプール設定（タイムアウト付き）
redis_pool = red.ConnectionPool(
    host=getattr(settings, 'REDIS_HOST', 'localhost'),
    port=getattr(settings, 'REDIS_PORT', 6379),
    db=getattr(settings, 'REDIS_DB', 0),
    password=getattr(settings, 'REDIS_PASSWORD', None) or None,
    decode_responses=True,
    socket_timeout=1.0,
    socket_connect_timeout=1.0,
)
redis_client = red.Redis(connection_pool=redis_pool)


class AccessControllerMiddleware:
    """
    Redis を利用した IP ブロック・悪意あるスキャン検知・レートリミット用ミドルウェア
    設定は AccessControlConfig モデル（管理画面）から動的に取得
    """

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        config = AccessControlConfig.get_solo()

        # アクセスコントローラーが無効化されている場合はスキップ
        if not config.is_enabled:
            return self.get_response(request)

        path = request.path

        # 除外パス（静的ファイルなど）にマッチする場合はスキップ
        exclude_paths = config.get_exclude_paths_list()
        if any(path.startswith(prefix) for prefix in exclude_paths):
            return self.get_response(request)

        ip = self.get_client_ip(request)

        # ホワイトリストIPに該当する場合はスキップ
        whitelist_ips = config.get_whitelist_ips_list()
        if ip in whitelist_ips:
            return self.get_response(request)

        permanent_ban_ips = set(config.get_permanent_ban_ips_list())
        manual_block_ips = set(config.get_manual_block_ips_list())
        if ip in permanent_ban_ips or ip in manual_block_ips:
            reason = 'Permanent Ban' if ip in permanent_ban_ips else 'Manual Block'
            self._record_security_log(
                ip=ip,
                path=path,
                reason=reason
            )
            return render(
                request,
                '403.html',
                {'error_message': 'このIPアドレスは管理者によってアクセスが禁止されています。'},
                status=403
            )

        try:
            # --- 【ステップ1】ブロック中（ブラックリスト入り）のIPかチェック ---
            if redis_client.exists(f"block:{ip}"):
                return render(
                    request,
                    '403.html',
                    {'error_message': '不審なアクティビティが検出されたため、一時的にお使いのIPアドレスからのアクセスを制限しています。'},
                    status=403
                )

            # --- 【ステップ2】即死URLルール（悪意あるスキャン）の検知 ---
            block_patterns = config.get_block_patterns_list()
            for pattern in block_patterns:
                if pattern in path:
                    # 悪意あるアクセスと即座に判定し、IPをブロックリストに登録
                    redis_client.setex(f"block:{ip}", config.block_duration, "1")
                    self._record_security_log(
                        ip=ip,
                        path=path,
                        reason=f"Instant Block Pattern: {pattern}"
                    )
                    return render(
                        request,
                        '403.html',
                        {'error_message': '不正なアクセスパターンが検出されたため、アクセスを遮断しました。'},
                        status=403
                    )

            # --- 【ステップ3】レートリミット（アクセス頻度制限）のチェック ---
            rate_key = f"rate:{ip}"
            current_count = redis_client.get(rate_key)

            if current_count is None:
                # 初回アクセス時はキーを作成し、有効期限を設定
                redis_client.setex(rate_key, config.rate_limit_window, 1)
            else:
                count = int(current_count)
                if count >= config.rate_limit_max:
                    # 閾値を超えた場合、ボット・DoSとみなしてブロックリストに登録
                    redis_client.setex(f"block:{ip}", config.block_duration, "1")
                    self._record_security_log(
                        ip=ip,
                        path=path,
                        reason=f"Rate Limit Exceeded ({count}/{config.rate_limit_window}s)"
                    )
                    response = render(
                        request,
                        '429.html',
                        {
                            'retry_after': config.block_duration,
                            'error_message': f'短時間に多数のリクエストが送信されました。{config.block_duration} 秒ほど時間を空けてから再度お試しください。'
                        },
                        status=429
                    )
                    response['Retry-After'] = str(config.block_duration)
                    return response
                else:
                    # カウントを+1
                    redis_client.incr(rate_key)

        except (red.ConnectionError, red.TimeoutError, red.RedisError) as e:
            # Redis停止時でもシステム全体がダウンしないようフェイルオープン
            logger.warning(f"Redis unavailable in AccessControllerMiddleware: {e}")

        # 通常のDjango処理へ進む
        response = self.get_response(request)
        return response

    def _record_security_log(self, ip, path, reason):
        """
        検知・ブロックログをDBに保存
        """
        try:
            SecurityAuditLog.objects.create(
                ip_address=ip,
                path=path[:500],
                reason=reason[:200],
                is_blocked=True
            )
        except Exception as e:
            logger.error(f"Failed to record SecurityAuditLog: {e}")

    def get_client_ip(self, request):
        """
        リクエストからクライアントIPを取得するヘルパー関数
        """
        x_forwarded_for = request.META.get('HTTP_X_FORWARDED_FOR')
        if x_forwarded_for:
            ip = x_forwarded_for.split(',')[0].strip()
        else:
            ip = request.META.get('REMOTE_ADDR', '0.0.0.0')
        return ip
