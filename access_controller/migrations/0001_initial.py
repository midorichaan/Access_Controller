from django.db import migrations, models


class Migration(migrations.Migration):

    initial = True

    dependencies = []

    operations = [
        migrations.CreateModel(
            name='AccessControlConfig',
            fields=[
                ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
                ('is_enabled', models.BooleanField(default=True, help_text='チェックを外すと、レート制限およびスキャン検知が一時停止します。', verbose_name='アクセスコントローラー有効化')),
                ('rate_limit_max', models.PositiveIntegerField(default=100, help_text='指定時間内に許容する最大リクエスト数', verbose_name='最大リクエスト数')),
                ('rate_limit_window', models.PositiveIntegerField(default=60, help_text='リクエスト数をカウントするウィンドウ時間（例: 60秒）', verbose_name='レート制限の計測時間（秒）')),
                ('block_duration', models.PositiveIntegerField(default=600, help_text='違反者を一時ブロックする秒数（例: 600秒 = 10分）', verbose_name='ブロック継続時間（秒）')),
                ('instant_block_patterns', models.TextField(default='.env\nsetup.cgi\nboaform\n.gitconfig\n.pypirc\nwp-login\nphpmyadmin', help_text='アクセスされた瞬間に即時ブロックする悪意のあるURLパターン（改行区切り）', verbose_name='即時ブロックURLパターン')),
                ('whitelist_ips', models.TextField(blank=True, default='127.0.0.1', help_text='レート制限・ブロックの対象外とするIPアドレス（改行区切り）', verbose_name='ホワイトリストIP')),
                ('permanent_ban_ips', models.TextField(blank=True, default='', help_text='永久にアクセスを禁止するIPアドレス（改行区切り）', verbose_name='永久BAN IP')),
                ('manual_block_ips', models.TextField(blank=True, default='', help_text='管理者が一時的に遮断したIPアドレス（改行区切り）', verbose_name='手動ブロックIP')),
                ('exclude_paths', models.TextField(default='/static/\n/media/\n/favicon.ico\n/summary/', help_text='レート制限のカウントから除外するURLパスプレフィックス（改行区切り）', verbose_name='制限除外パスプレフィックス')),
                ('updated_at', models.DateTimeField(auto_now=True, verbose_name='最終更新日時')),
            ],
            options={
                'verbose_name': 'アクセスコントロール設定',
                'verbose_name_plural': 'アクセスコントロール設定',
            },
        ),
        migrations.CreateModel(
            name='SecurityAuditLog',
            fields=[
                ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
                ('ip_address', models.GenericIPAddressField(verbose_name='IPアドレス')),
                ('path', models.CharField(max_length=500, verbose_name='アクセス先URL')),
                ('reason', models.CharField(max_length=200, verbose_name='ブロック理由')),
                ('timestamp', models.DateTimeField(auto_now_add=True, verbose_name='検知日時')),
                ('is_blocked', models.BooleanField(default=True, verbose_name='ブロック中')),
            ],
            options={
                'verbose_name': 'セキュリティ監査ログ',
                'verbose_name_plural': 'セキュリティ監査ログ一覧',
                'ordering': ['-timestamp'],
            },
        ),
    ]
