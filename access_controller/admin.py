from django.contrib import admin, messages
from django.shortcuts import redirect
from django.urls import reverse
from .models import SecurityAuditLog, AccessControlConfig


@admin.register(AccessControlConfig)
class AccessControlConfigAdmin(admin.ModelAdmin):
    list_display = ['__str__', 'is_enabled', 'rate_limit_max', 'rate_limit_window', 'block_duration', 'updated_at']
    readonly_fields = ['updated_at']

    fieldsets = (
        ('基本設定', {
            'fields': ('is_enabled', 'updated_at')
        }),
        ('レート制限（頻度制御）', {
            'fields': ('rate_limit_max', 'rate_limit_window', 'block_duration'),
            'description': '単位時間あたりのアクセス上限と、制限超過時のブロック時間を設定します。'
        }),
        ('URLスキャン検知 & ホワイトリスト', {
            'fields': ('instant_block_patterns', 'whitelist_ips', 'exclude_paths'),
            'description': '改行区切りで複数のパターンやIPアドレスを指定できます。'
        }),
        ('IPの永久BAN / 手動ブロック', {
            'fields': ('permanent_ban_ips', 'manual_block_ips'),
            'description': '永久BAN IPや手動遮断対象を改行区切りで登録できます。'
        }),
    )

    def has_add_permission(self, request):
        # 既に1件存在する場合は新規作成不可
        return not AccessControlConfig.objects.exists()

    def has_delete_permission(self, request, obj=None):
        # 設定の削除は不可
        return False

    def changelist_view(self, request, extra_context=None):
        # 一覧画面を開いた際、直接編集画面にリダイレクトして操作性を向上
        config = AccessControlConfig.get_solo()
        if config.pk:
            return redirect(reverse('admin:access_controller_accesscontrolconfig_change', args=[config.pk]))
        return super().changelist_view(request, extra_context=extra_context)


@admin.register(SecurityAuditLog)
class SecurityAuditLogAdmin(admin.ModelAdmin):
    list_display = ['id', 'ip_address', 'path', 'reason', 'timestamp', 'is_blocked']
    list_filter = ['is_blocked', 'timestamp']
    ordering = ['-timestamp']
    readonly_fields = ['id', 'ip_address', 'path', 'reason', 'timestamp']
    search_fields = ['ip_address', 'path', 'reason']
    actions = ['unblock_selected_ips', 'block_selected_ips']

    fieldsets = (
        ('検知情報', {
            'fields': ('id', 'ip_address', 'path', 'reason', 'timestamp')
        }),
        ('ブロック状態', {
            'fields': ('is_blocked',)
        }),
    )

    @admin.action(description='選択したログのIPブロックを解除する')
    def unblock_selected_ips(self, request, queryset):
        count = 0
        for log in queryset:
            if log.is_blocked:
                log.is_blocked = False
                log.save()
                count += 1
        self.message_user(request, f"{count} 件のIPブロックを解除しました。", messages.SUCCESS)

    @admin.action(description='選択したログを再度ブロック中に設定する')
    def block_selected_ips(self, request, queryset):
        count = queryset.update(is_blocked=True)
        self.message_user(request, f"{count} 件のログをブロック中に設定しました。", messages.INFO)
