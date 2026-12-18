<?php
/**
 * シングルサイト用の専用保存先。現在の専用テーブルだけを使用する。
 */
namespace PulltabWPSecurity\Storage;

defined( 'ABSPATH' ) || exit;

const PERMANENT = array(
	'pulltab_file_baseline', 'pulltab_file_report', 'pulltab_file_signatures',
	'pulltab_firewall', 'pulltab_waf_counts', 'pulltab_login_mode', 'pulltab_login_path', 'pulltab_author_privacy',
);
const LOGIN   = 'pulltab_login_state';
const OWNER   = 'pulltab_schema';
const PENDING = 'pulltab-wp-security:1:pending';
const VERSION = 'pulltab-wp-security:1';

/** SQL識別子はWordPressで検証済みの接頭辞と固定の接尾辞だけで構成する。 */
function table() {
	global $wpdb;
	$name = $wpdb->prefix . 'pulltab_data';
	return ! is_multisite() && preg_match( '/^[A-Za-z0-9_]{1,64}$/D', $name ) ? $name : '';
}

function valid_key( $key ) {
	return ( is_string( $key ) && preg_match( '/\Apulltab_login_slot_(?:[0-9]|[1-9][0-9]|1[01][0-9]|12[0-7])\z/', $key ) ) || LOGIN === $key || 'pulltab_xmlrpc_block' === $key || 'pulltab_rest_api_mode' === $key || in_array( $key, PERMANENT, true );
}

/** null は未登録、false はデータベースエラー。公開レスポンスにエラーの詳細は出さない。 */
function row( $key ) {
	global $wpdb;
	$name = table();
	if ( ! $name || ( OWNER !== $key && ! valid_key( $key ) ) ) {
		return false;
	}
	$before = $wpdb->suppress_errors( true );
	try {
		$sql = "SELECT payload, expires_at FROM `{$name}` WHERE pulltab_key = %s";
		$r   = $wpdb->get_row( $wpdb->prepare( $sql, $key ), ARRAY_A );
		return $wpdb->last_error ? false : $r;
	} finally {
		$wpdb->suppress_errors( $before );
	}
}

/** 保存先を利用できるかどうかはリクエスト内でのみ保持し、wp_options やトランジェントにはキャッシュしない。 */
function status( $set = null ) {
	static $states = array();
	$name = table();
	if ( ! $name ) {
		return false;
	}
	if ( null !== $set ) {
		$states[ $name ] = (bool) $set;
	}
	if ( ! isset( $states[ $name ] ) ) {
		$r = row( OWNER );
		$states[ $name ] = owner_is( $r, VERSION );
	}
	return $states[ $name ];
}

function ready() {
	return ! old_active() && status();
}

function get( $key, $default = false ) {
	if ( ! valid_key( $key ) || ! ready() ) {
		return $default;
	}
	$r = row( $key );
	if ( false === $r ) {
		status( false );
		return $default;
	}
	if ( ! $r || ( LOGIN === $key && (int) $r['expires_at'] <= time() ) ) {
		return $default;
	}
	$value = json_decode( $r['payload'], true, 64 );
	if ( JSON_ERROR_NONE !== json_last_error() ) {
		status( false );
		return $default;
	}
	return $value;
}

/** 不正なUTF-8を黙って置き換えたり、未対応のデータ型を変換したりしない。 */
function encode_value( $value ) {
	$json = json_encode( $value, JSON_UNESCAPED_SLASHES, 64 );
	return false !== $json && json_decode( $json, true, 64 ) === $value ? $json : false;
}

/** ログイン試行の固定行は期限切れとして扱って再利用し、新たな行を増やさない。 */
function put( $key, $value, $ttl = 0 ) {
	global $wpdb;
	if ( ! valid_key( $key ) || ! ready() || ( LOGIN === $key && ( ! is_int( $ttl ) || $ttl < 1 || $ttl > 300 ) ) ) {
		return false;
	}
	$json = encode_value( $value );
	if ( false === $json ) {
		return false;
	}
	$expires = LOGIN === $key ? time() + $ttl : 0;
	$before  = $wpdb->suppress_errors( true );
	try {
		$written = $wpdb->replace(
			table(),
			array( 'pulltab_key' => $key, 'payload' => $json, 'expires_at' => $expires ),
			array( '%s', '%s', '%d' )
		);
		$r = row( $key );
		if ( false === $written || false === $r ) {
			return status( false );
		}
		return is_array( $r ) && $json === $r['payload'] && $expires === (int) $r['expires_at'];
	} finally {
		$wpdb->suppress_errors( $before );
	}
}

/** 固定数の枠だけを使い、入力名や接続元の元データを保存しない。 */
function login_slot_key( $slot ) {
	return is_int( $slot ) && $slot >= 0 && $slot < 128 ? 'pulltab_login_slot_' . $slot : '';
}

function login_slot_count( $slot, $digest, $end ) {
	$key = login_slot_key( $slot );
	if ( ! $key || ! ready() ) {
		return 0;
	}
	$r = row( $key );
	if ( false === $r ) {
		status( false );
		return 0;
	}
	return is_array( $r ) && $end === (int) $r['expires_at']
		&& preg_match( '/\A([0-9a-f]{64}):([1-5])\z/', $r['payload'], $m ) && $m[1] === $digest
		? (int) $m[2] : 0;
}

/** 同時更新や遅いリクエストで件数が失われないよう、失敗を単一のSQL文で加算する。 */
function login_record_failure( $slot, $digest, $end ) {
	global $wpdb;
	$key = login_slot_key( $slot );
	$now = time();
	if ( ! $key || ! is_string( $digest ) || ! preg_match( '/\A[0-9a-f]{64}\z/', $digest )
		|| ! is_int( $end ) || $end <= $now || $end > $now + 300 || ! ready() ) {
		return false;
	}
	$name   = table();
	$before = $wpdb->suppress_errors( true );
	try {
		// 同じ時間枠を別の組み合わせが使用中なら、その記録を上書きしない。
		$sql = "INSERT INTO `{$name}` (pulltab_key, payload, expires_at) VALUES (%s, %s, %d)
			ON DUPLICATE KEY UPDATE
				payload = CASE
					WHEN expires_at < %d THEN %s
					WHEN expires_at = %d AND BINARY LEFT(payload, 65) = BINARY %s
						AND CHAR_LENGTH(payload) = 66 AND RIGHT(payload, 1) IN ('1','2','3','4','5')
					THEN CONCAT(%s, LEAST(5, CAST(RIGHT(payload, 1) AS UNSIGNED) + 1))
					ELSE payload
				END,
				expires_at = GREATEST(expires_at, %d)";
		$prefix = $digest . ':';
		$ok = false !== $wpdb->query( $wpdb->prepare( $sql, $key, $prefix . '1', $end, $end, $prefix . '1', $end, $prefix, $prefix, $end ) );
		return $ok ? true : status( false );
	} finally {
		$wpdb->suppress_errors( $before );
	}
}

function login_limited_count( $end ) {
	global $wpdb;
	if ( ! ready() ) {
		return 0;
	}
	$name = table();
	$before = $wpdb->suppress_errors( true );
	try {
		$sql = "SELECT COUNT(*) FROM `{$name}` WHERE pulltab_key LIKE %s AND expires_at = %d AND RIGHT(payload, 2) = ':5'";
		$n = $wpdb->get_var( $wpdb->prepare( $sql, $wpdb->esc_like( 'pulltab_login_slot_' ) . '%', $end ) );
		return $wpdb->last_error ? 0 : (int) $n;
	} finally {
		$wpdb->suppress_errors( $before );
	}
}

function clear_login_slots() {
	global $wpdb;
	if ( ! ready() ) {
		return false;
	}
	$name = table();
	$before = $wpdb->suppress_errors( true );
	try {
		$sql = "DELETE FROM `{$name}` WHERE pulltab_key = %s OR pulltab_key LIKE %s";
		$ok = false !== $wpdb->query( $wpdb->prepare( $sql, LOGIN, $wpdb->esc_like( 'pulltab_login_slot_' ) . '%' ) );
		return $ok ? true : status( false );
	} finally {
		$wpdb->suppress_errors( $before );
	}
}

function delete( $key ) {
	global $wpdb;
	if ( ! valid_key( $key ) || ! ready() ) {
		return false;
	}
	$before = $wpdb->suppress_errors( true );
	try {
		$result = $wpdb->delete( table(), array( 'pulltab_key' => $key ), array( '%s' ) );
		if ( false === $result || null !== row( $key ) ) {
			return status( false );
		}
		return true;
	} finally {
		$wpdb->suppress_errors( $before );
	}
}

/** 初期化中の印だけを登録し、既存行は上書きしない。 */
function insert_initial_owner() {
	global $wpdb;
	$wpdb->insert(
		table(),
		array( 'pulltab_key' => OWNER, 'payload' => PENDING, 'expires_at' => 0 ),
		array( '%s', '%s', '%d' )
	);
	$r = row( OWNER );
	return owner_is( $r, PENDING ) || owner_is( $r, VERSION );
}

/** 他の製品が所有するテーブルは使わず、dbDelta にも渡さない。 */
function prepare_table() {
	global $wpdb;
	$name = table();
	$found = $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $wpdb->esc_like( $name ) ) );
	if ( $wpdb->last_error || ( null !== $found && $found !== $name ) ) {
		return false;
	}
	if ( null === $found ) {
		require_once ABSPATH . 'wp-admin/includes/upgrade.php';
		$collate = $wpdb->get_charset_collate();
		dbDelta( "CREATE TABLE {$name} (
			pulltab_key varchar(64) NOT NULL,
			payload longtext NOT NULL,
			expires_at bigint(20) unsigned NOT NULL DEFAULT 0,
			PRIMARY KEY  (pulltab_key)
		) {$collate};" );
	}
	if ( ! valid_columns( $name ) ) {
		return false;
	}
	$r = row( OWNER );
	if ( null === $r ) {
		// スキーマが一致する空のテーブルに限る。所有者を書き込む前に作成が中断された場合も復旧できる。
		$count = $wpdb->get_var( "SELECT COUNT(*) FROM `{$name}`" );
		if ( $wpdb->last_error || '0' !== (string) $count ) {
			return false;
		}
		return insert_initial_owner();
	}
	return ( owner_is( $r, PENDING ) || owner_is( $r, VERSION ) );
}

/** 旧プラグインとの同時有効化は、本体の安全チェックに従う。 */
function old_active() {
	return function_exists( 'PulltabWPSecurity\previous_plugin_active' )
		&& \PulltabWPSecurity\previous_plugin_active();
}

function owner_is( $row, $marker ) {
	return is_array( $row ) && $marker === ( $row['payload'] ?? null )
		&& ( 0 === ( $row['expires_at'] ?? null ) || '0' === ( $row['expires_at'] ?? null ) );
}

/**
 * このプラグインが作成したテーブルの初期化中の印だけを書き換える。
 * MySQL/MariaDBの列照合順序で大文字と小文字が同一視されないよう、HEX で所有者の印を厳密に比較する。
 */
function finish_initialization() {
	global $wpdb;
	$name = table();
	if ( ! $name || old_active() ) {
		return status( false );
	}
	$sql = "UPDATE `{$name}` SET payload = %s WHERE pulltab_key = %s AND HEX(payload) = HEX(%s) AND expires_at = 0";
	$updated = $wpdb->query( $wpdb->prepare( $sql, VERSION, OWNER, PENDING ) );
	return status( false !== $updated && owner_is( row( OWNER ), VERSION ) );
}

function valid_columns( $name ) {
	global $wpdb;
	if ( ! preg_match( '/^[A-Za-z0-9_]{1,64}$/D', $name ) ) {
		return false;
	}
	$columns = $wpdb->get_results( "DESCRIBE `{$name}`", ARRAY_A );
	if ( $wpdb->last_error || ! is_array( $columns ) || 3 !== count( $columns ) ) {
		return false;
	}
	$by_name = array_column( $columns, null, 'Field' );
	return 'PRI' === ( $by_name['pulltab_key']['Key'] ?? null ) && 'varchar(64)' === strtolower( $by_name['pulltab_key']['Type'] ?? '' )
		&& '' === ( $by_name['payload']['Key'] ?? null ) && 'longtext' === strtolower( $by_name['payload']['Type'] ?? '' )
		&& '' === ( $by_name['expires_at']['Key'] ?? null ) && preg_match( '/^bigint(?:\(\d+\))? unsigned$/iD', $by_name['expires_at']['Type'] ?? '' );
}

/** 新規インストールに必要なテーブルを準備する。既存の設定は変更しない。 */
function install() {
	global $wpdb;
	if ( ! table() || old_active() ) {
		return status( false );
	}
	$before = $wpdb->suppress_errors( true );
	try {
		$r = row( OWNER );
		if ( owner_is( $r, VERSION ) ) {
			return status( true );
		}
		return prepare_table() ? finish_initialization() : status( false );
	} finally {
		$wpdb->suppress_errors( $before );
	}
}

function maybe_install() {
	if ( ! is_multisite() && current_user_can( 'manage_options' ) && ! ready() && ! old_active() ) {
		install();
	}
}

function notice() {
	if ( ! is_multisite() && current_user_can( 'manage_options' ) && ! ready() ) {
		$message = 'pulltab-wp-security：専用の保存先を利用できないため、設定の保存や一部の保護が停止しています。データベースの権限、空き容量、専用テーブルの状態を確認してください。';
		echo '<div class="notice notice-error"><p>' . esc_html( $message ) . '</p></div>';
	}
}

function uninstall() {
	global $wpdb;
	$name = table();
	if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) || ! WP_UNINSTALL_PLUGIN || ! $name ) {
		return;
	}
	$before = $wpdb->suppress_errors( true );
	try {
		$r = row( OWNER );
		if ( ( owner_is( $r, PENDING ) || owner_is( $r, VERSION ) ) && valid_columns( $name ) ) {
			$wpdb->query( "DROP TABLE IF EXISTS `{$name}`" );
		}
	} finally {
		$wpdb->suppress_errors( $before );
	}
}

