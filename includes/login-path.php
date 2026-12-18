<?php
/**
 * WordPress標準のログイン処理を変更せず、通常のサイト入口から別のURLで呼び出せるようにする。
 * URLの変更は不要なアクセスを減らすためのもので、認証の代わりにはならない。
 */
namespace PulltabWPSecurity\LoginPath;

use PulltabWPSecurity\Storage;

defined( 'ABSPATH' ) || exit;

const KEY    = 'pulltab_login_path';
const ACTION = 'pulltab_login_path_save';
const NONCE  = 'pulltab_login_path_nonce';

function register() {
	add_action( 'admin_post_' . ACTION, __NAMESPACE__ . '\save' );
	// 簡易リクエスト制限の後、通常のプラグイン初期化処理の前に実行する。
	add_action( 'plugins_loaded', __NAMESPACE__ . '\prepare', -900 );
}

function bypassed() {
	return ( defined( 'PULLTAB_LOGIN_URL_DISABLED' ) && PULLTAB_LOGIN_URL_DISABLED )
		|| ( defined( 'RELOCATE' ) && RELOCATE ) || wp_is_recovery_mode();
}

function valid_slug( $slug ) {
	return is_string( $slug ) && preg_match( '/\A[a-z0-9][a-z0-9-]{6,62}[a-z0-9]\z/', $slug )
		&& preg_match( '/[a-z]/', $slug ) && 0 !== strpos( $slug, 'wp-' )
		&& ! in_array( $slug, array(
			'admin', 'administrator', 'dashboard', 'login', 'logout', 'register', 'password',
			'lostpassword', 'resetpass', 'wordpress', 'wpadmin', 'wplogin', 'wpcontent', 'wpincludes',
			'xmlrpc', 'feed', 'comments', 'category', 'archives', 'attachment', 'trackback',
		), true );
}

/** リライトルールやサーバーのファイルは変更しない。新しいパスを使えない場合は標準URLに戻す。 */
function supported() {
	$structure = (string) get_option( 'permalink_structure', '' );
	$home      = wp_parse_url( get_option( 'home' ) );
	$site      = wp_parse_url( get_option( 'siteurl' ) );
	if ( '' === $structure || preg_match( '~^/*index\.php~i', $structure )
		|| empty( $home['host'] ) || empty( $site['host'] )
		|| 0 !== strcasecmp( $home['host'], $site['host'] )
		|| ( $home['port'] ?? null ) !== ( $site['port'] ?? null ) ) {
		return false;
	}
	foreach ( array( $home, $site ) as $parts ) {
		if ( ! in_array( $parts['scheme'] ?? '', array( 'http', 'https' ), true )
			|| array_intersect( array( 'query', 'fragment', 'user', 'pass' ), array_keys( $parts ) ) ) {
			return false;
		}
	}
	return true;
}

function address( $slug ) {
	$scheme = is_ssl() || force_ssl_admin() || 'https' === wp_parse_url( get_option( 'home' ), PHP_URL_SCHEME ) ? 'https' : 'http';
	return home_url( '/' . $slug . '/', $scheme );
}

function not_found() {
	status_header( 404 );
	nocache_headers();
	if ( ! headers_sent() ) {
		header( 'Content-Type: text/plain; charset=UTF-8' );
		header( 'X-Robots-Tag: noindex, nofollow' );
	}
	exit( 'Not Found' );
}

/** 標準のパスワード保護投稿も wp-login.php を使うが、ユーザーのログインは行わない。 */
function protected_post() {
	return 'POST' === ( $_SERVER['REQUEST_METHOD'] ?? '' )
		&& 'postpass' === ( $_GET['action'] ?? '' ) && ! isset( $_POST['action'] )
		&& isset( $_POST['post_password'] ) && is_string( $_POST['post_password'] )
		&& ! isset( $_GET['key'] ) && ! isset( $_GET['checkemail'] )
		&& ! isset( $_POST['log'] ) && ! isset( $_POST['pwd'] );
}

/** wp_magic_quotes() は plugins_loaded の後に $_REQUEST を組み立て直すため、実際に使われる操作も確認する。 */
function guard_legacy() {
	if ( ! protected_post() || 'postpass' !== ( $_REQUEST['action'] ?? '' ) ) {
		not_found();
	}
}

function prepare() {
	if ( is_multisite() || bypassed() ) {
		return;
	}
	$slug = Storage\get( KEY, '' );
	if ( ! valid_slug( $slug ) || ! supported() ) {
		return;
	}

	$page = $GLOBALS['pagenow'] ?? '';
	$path = explode( '?', $_SERVER['REQUEST_URI'] ?? '', 2 )[0];
	$url  = address( $slug );
	$base = wp_parse_url( $url, PHP_URL_PATH );
	if ( ! is_string( $base ) || '/' !== substr( $base, 0, 1 ) ) {
		return;
	}
	$legacy = 'wp-login.php' === $page
		|| 0 === strcasecmp( basename( $_SERVER['SCRIPT_NAME'] ?? '' ), 'wp-login.php' )
		|| in_array( $path, array( home_url( 'wp-login.php', 'relative' ), site_url( 'wp-login.php', 'relative' ) ), true );

	$custom = ! $legacy && ! is_admin() && 'index.php' === $page
		&& ( $base === $path || rtrim( $base, '/' ) === $path )
		&& ! ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST )
		&& ! ( defined( 'REST_REQUEST' ) && REST_REQUEST )
		&& ! ( defined( 'WP_CLI' ) && WP_CLI ) && ! wp_doing_cron() && ! wp_doing_ajax();

	if ( ! $custom ) {
		if ( $legacy && ! protected_post() ) {
			not_found();
		}
		add_action( 'login_init', __NAMESPACE__ . '\guard_legacy', PHP_INT_MIN );
	} else {
		// WordPress本体と既存のログイン試行制限は、どちらもこの画面識別子を前提とする。
		$GLOBALS['pagenow'] = 'wp-login.php';
		if ( ! defined( 'DONOTCACHEPAGE' ) ) {
			define( 'DONOTCACHEPAGE', true );
		}
		add_action( 'wp_loaded', __NAMESPACE__ . '\dispatch', PHP_INT_MAX );
	}

	// 未ログイン向けのテーマ内リンク、/login、管理画面の認証用リダイレクトから新URLを漏らさない。
	// 対応するシングルサイトでは network_site_url() が site_url() を呼び出す。
	add_filter( 'site_url', static function ( $original, $path, $scheme ) use ( $url, $custom ) {
		if ( ! is_string( $path ) || ! preg_match( '~^/?wp-login\.php([?#].*)?$~D', $path, $match )
			|| 'wp-login.php?action=postpass' === ltrim( $path, '/' )
			|| ( ! $custom && ( ! did_action( 'init' ) || ! is_user_logged_in() ) ) ) {
			return $original;
		}
		$target = 'relative' === $scheme ? wp_parse_url( $url, PHP_URL_PATH ) : $url;
		return $target . ( $match[1] ?? '' );
	}, 20, 3 );

	// WordPress本体は通常のプラグインを読み込む前にリカバリーモードのリンクを検証する。
	add_filter( 'recovery_mode_begin_url', static function ( $link ) use ( $url ) {
		if ( 0 === strpos( $link, $url . '?' ) ) {
			return set_url_scheme( rtrim( get_option( 'siteurl' ), '/' ) . '/wp-login.php', 'login' ) . substr( $link, strlen( $url ) );
		}
		return $link;
	} );

	add_filter( 'wp_redirect', static function ( $location ) use ( $custom, $url, $base ) {
		if ( ! is_string( $location ) ) {
			return $location;
		}
		// wp_safe_redirect() が標準の相対 checkemail URLを新しいログインパスの配下として解決する場合がある。
		if ( $custom ) {
			if ( preg_match( '~^(.*?wp-login\.php)(\?checkemail=(?:confirm|registered))$~D', $location, $parts )
				&& in_array( $parts[1], array( 'wp-login.php', $base . 'wp-login.php', home_url( 'wp-login.php', 'relative' ), site_url( 'wp-login.php', 'relative' ) ), true ) ) {
				return $url . $parts[2];
			}
			return $location;
		}
		if ( is_admin() && ! wp_doing_ajax() && ! is_user_logged_in()
			&& wp_parse_url( $location, PHP_URL_PATH ) === site_url( 'wp-login.php', 'relative' ) ) {
			not_found();
		}
		return $location;
	}, 20 );
}

/** WordPressの起動後、通常の投稿としてリクエストが解釈される前に、標準のログイン処理を呼び出す。 */
function dispatch() {
	global $action, $error, $errors, $interim_login, $user_login, $redirect_to;
	nocache_headers();
	if ( ! headers_sent() ) {
		header( 'Referrer-Policy: no-referrer' );
		header( 'X-Robots-Tag: noindex, nofollow' );
	}
	require ABSPATH . 'wp-login.php';
	exit;
}

function collision( $slug ) {
	if ( ! function_exists( 'get_home_path' ) ) {
		require_once ABSPATH . 'wp-admin/includes/file.php';
	}
	$types = array_values( get_post_types( array( 'public' => true ), 'names' ) );
	return file_exists( ABSPATH . $slug ) || file_exists( trailingslashit( get_home_path() ) . $slug )
		|| get_page_by_path( $slug, OBJECT, $types ) || rest_get_url_prefix() === $slug;
}

function posted( $name ) {
	return isset( $_POST[ $name ] ) && is_string( $_POST[ $name ] ) ? wp_unslash( $_POST[ $name ] ) : '';
}

function save() {
	if ( 'POST' !== ( $_SERVER['REQUEST_METHOD'] ?? '' ) || is_multisite() || ! current_user_can( 'manage_options' )
		|| ! wp_verify_nonce( posted( NONCE ), ACTION ) ) {
		wp_die( '管理者として設定画面を開き直してください。', '', array( 'response' => 403 ) );
		return;
	}
	$enable = array_key_exists( 'pulltab_login_path_enable', $_POST ) ? posted( 'pulltab_login_path_enable' ) : '0';
	if ( '1' !== posted( 'pulltab_login_path_form' ) || ! in_array( $enable, array( '0', '1' ), true ) ) {
		wp_die( 'ログインURLの設定を確認してください。', '', array( 'response' => 400 ) );
		return;
	}
	$slug = '1' === $enable ? posted( KEY ) : '';
	if ( '1' === $enable && ( ! valid_slug( $slug ) || bypassed() || ! supported() || collision( $slug ) ) ) {
		wp_die( 'このログインURLは使えません。入力形式、既存のページや予約語との重複、パーマリンク設定、緊急停止の状態を確認してください。', '', array( 'response' => 400 ) );
		return;
	}
	if ( ! Storage\ready() || ! Storage\put( KEY, $slug ) ) {
		wp_die( 'ログインURLを保存できませんでした。専用の保存先を確認してください。', '', array( 'response' => 500 ) );
		return;
	}
	wp_safe_redirect( \PulltabWPSecurity\settings_url( 'pulltab-login-path' ), 303 );
	exit;
}

function render() {
	if ( is_multisite() || ! current_user_can( 'manage_options' ) ) {
		return;
	}
	$value = Storage\get( KEY, '' );
	$slug  = valid_slug( $value ) ? $value : '';
	$ready = supported() && ! bypassed() && Storage\ready();
	?>
	<p>標準のログインURLを狙う自動アクセスを減らします。初期設定はオフです。オンにすると、元の <code>wp-login.php</code> からはログインできず、新しいURLにも転送しません。</p>
	<?php if ( ! $ready ) : ?>
		<p><strong>現在は標準URLを使用します。</strong> 同一ホスト・ポートで、基本形式と index.php 形式以外のパーマリンクが必要です。緊急停止中や保存先の障害時も標準URLに戻ります。</p>
	<?php elseif ( '' !== $slug ) : ?>
		<p><strong>現在のログインURL：</strong> <code><?php echo esc_html( address( $slug ) ); ?></code></p>
	<?php else : ?>
		<p><strong>現在：オフ（標準URL）</strong></p>
	<?php endif; ?>
	<form action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" method="post">
		<input type="hidden" name="action" value="<?php echo esc_attr( ACTION ); ?>">
		<input type="hidden" name="pulltab_login_path_form" value="1">
		<?php wp_nonce_field( ACTION, NONCE, false ); ?>
		<label class="pulltab-xmlrpc-switch">
			<input type="checkbox" role="switch" class="pulltab-xmlrpc-switch__control" name="pulltab_login_path_enable" value="1" <?php checked( '' !== $slug ); ?>>
			<span class="pulltab-xmlrpc-switch__track" aria-hidden="true">
				<span class="pulltab-xmlrpc-switch__thumb"></span>
				<span class="pulltab-xmlrpc-switch__off">オフ</span>
				<span class="pulltab-xmlrpc-switch__on">オン</span>
			</span>
			<span>ログインURLを変更する</span>
		</label>
		<p><label for="pulltab-login-path-name">新しいログインURLの末尾</label><br>
			<code><?php echo esc_html( trailingslashit( home_url() ) ); ?></code><input id="pulltab-login-path-name" type="text" name="<?php echo esc_attr( KEY ); ?>" value="<?php echo esc_attr( $slug ); ?>" maxlength="64" autocomplete="off" spellcheck="false" aria-describedby="pulltab-login-path-help"><code>/</code>
		</p>
		<p id="pulltab-login-path-help" class="description">半角英小文字・数字・ハイフンで8〜64文字。英字を含め、先頭・末尾のハイフン、wp- で始まる名前、予約語、使用中の名前は避けてください。オフで保存すると末尾の設定を消して標準URLに戻します。</p>
		<p><strong>保存後はこの画面を閉じず、新しいURLを控えてから、別のプライベートウィンドウでログインを確認してください。</strong> 新しいURLをキャッシュ対象から外してください。公開ページの旧ログイン・会員登録リンクは使えなくなり、新URLを公開すると自動アクセスを減らす効果は下がります。会員機能・外部認証は検証環境で先に確認してください。</p>
		<?php submit_button( 'ログインURLの設定を保存' ); ?>
	</form>
	<details>
		<summary>ログインできないときの戻し方</summary>
		<p>管理画面を開ける場合はオフにして保存します。入れない場合は、サーバー管理者が <code>wp-config.php</code> のWordPress起動前に <code>define( 'PULLTAB_LOGIN_URL_DISABLED', true );</code> を追加すると標準URLに戻ります。ログインしてこの設定をオフで保存した後、定数を外してください。</p>
	</details>
	<p class="description">URLの変更だけですべての攻撃は防げません。ログイン防御や2段階認証も併用してください。XML-RPC、REST API、独自の認証画面は対象外です。</p>
	<?php
}
