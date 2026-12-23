import ipaddress
import logging
import redis as red
from django.conf import settings
from django.shortcuts import render

from .models import SecurityAuditLog, AccessControlConfig

logger = logging.getLogger(__name__)

# Redis コネクションプール設定
# 改良版: タイムアウトを短くし、Redis停止時の遅延を最大0.1秒に抑える
_TIMEOUT = getattr(settings, 'ACCESS_CONTROLLER_REDIS_TIMEOUT', 0.1)
redis_pool = red.ConnectionPool(
    host=getattr(settings, 'REDIS_HOST', 'localhost'),
    port=getattr(settings, 'REDIS_PORT', 6379),
    db=getattr(settings, 'REDIS_DB', 0),
    password=getattr(settings, 'REDIS_PASSWORD', None) or None,
    decode_responses=True,
    socket_timeout=_TIMEOUT,
    socket_connect_timeout=_TIMEOUT,
)
redis_client = red.Redis(connection_pool=redis_pool)

# 改良版: ブロック確認・パターン一致の登録・回数の加算を、Redisへの1回の問い合わせで不可分に行う
# 戻り値: {判定, 理由}  判定は blocked(ブロック中) / new_block(今回ブロック) / allow
JUDGE_LUA = """
if redis.call('EXISTS', KEYS[1]) == 1 then return {'blocked', ''} end
if ARGV[1] == '1' then
  redis.call('SET', KEYS[1], '1', 'EX', ARGV[4])
  return {'new_block', 'pattern'}
end
local n = redis.call('INCR', KEYS[2])
if n == 1 then redis.call('EXPIRE', KEYS[2], ARGV[3]) end
if n > tonumber(ARGV[2]) then
  redis.call('SET', KEYS[1], '1', 'EX', ARGV[4])
  return {'new_block', 'rate:' .. n}
end
return {'allow', ''}
"""
judge = redis_client.register_script(JUDGE_LUA)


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
            # 改良版: アクセスのたびにDBへ書き込まないよう、1時間に1回だけ記録する
            try:
                first = redis_client.set(f"banlog:{ip}", "1", nx=True, ex=3600)
            except red.RedisError:
                first = False
            if first:
                self._record_security_log(ip=ip, path=path, reason=reason)
            return render(
                request,
                '403.html',
                {'error_message': 'このIPアドレスは管理者によってアクセスが禁止されています。'},
                status=403
            )

        # 改良版: 大文字小文字を区別せずに、即時ブロックのパターンと照合する
        lowered = path.lower()
        matched = next((p for p in config.get_block_patterns_list() if p.lower() in lowered), None)

        try:
            verdict, reason = judge(
                keys=[f"block:{ip}", f"rate:{ip}"],
                args=[1 if matched else 0, config.rate_limit_max, config.rate_limit_window, config.block_duration],
            )
            if verdict == 'blocked':
                return render(
                    request,
                    '403.html',
                    {'error_message': '不審なアクティビティが検出されたため、一時的にお使いのIPアドレスからのアクセスを制限しています。'},
                    status=403
                )
            if verdict == 'new_block' and reason == 'pattern':
                self._record_security_log(ip=ip, path=path, reason=f"Instant Block Pattern: {matched}")
                return render(
                    request,
                    '403.html',
                    {'error_message': '不正なアクセスパターンが検出されたため、アクセスを遮断しました。'},
                    status=403
                )
            if verdict == 'new_block':
                count = reason.split(':')[1]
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
        改良版: 直前の接続元が信頼できるプロキシ(Nginx)の場合だけ、X-Real-IPを採用する。
        X-Forwarded-Forの先頭は利用者が書き換えられるため使わない。
        Cloudflare経由の場合は、Nginxのreal_ipモジュールで CF-Connecting-IP を復元して X-Real-IP に渡す。
        """
        remote = request.META.get('REMOTE_ADDR', '0.0.0.0')
        trusted = getattr(settings, 'ACCESS_CONTROLLER_TRUSTED_PROXIES', ['127.0.0.1', '::1'])
        header = getattr(settings, 'ACCESS_CONTROLLER_IP_HEADER', 'HTTP_X_REAL_IP')
        if remote in trusted:
            cand = (request.META.get(header) or '').strip()
            if cand:
                try:
                    # 不正な値(空・文字列・複数IPなど)で例外にならないよう検証する
                    return str(ipaddress.ip_address(cand))
                except ValueError:
                    logger.warning("Invalid client IP in %s: %r", header, cand[:64])
        return remote
