<?php
/**
 * WordPressで明示的にアンインストールした場合にのみ、このプラグインが所有するデータを削除する。
 */

defined( 'WP_UNINSTALL_PLUGIN' ) || exit;
if ( is_multisite() ) {
	return;
}

require_once __DIR__ . '/includes/storage.php';
\PulltabWPSecurity\Storage\uninstall();
