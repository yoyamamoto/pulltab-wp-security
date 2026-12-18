<?php
/**
 * ブラウザーから使うWordPress標準のパスワード入力フォームに、任意で試行制限を適用する。
 */
namespace PulltabWPSecurity\Login;

use PulltabWPSecurity\Storage;

defined( 'ABSPATH' ) || exit;

const OPTION    = 'pulltab_login_mode';
const PERIOD    = 300;
const LIMIT     = 5;
const BUCKETS   = 128;
const MODES     = array( 'off' => '停止', 'observe' => '監視のみ', 'block' => '一時制限' );
const BAD_CODES = array( 'invalid_username', 'invalid_email', 'incorrect_password' );
const DENIAL    = 'ログインできませんでした。入力内容を確認し、時間をおいて再度お試しください。';

function register() {
	if ( is_multisite() ) {
		return;
	}
	add_action( 'login_form_login', __NAMESPACE__ . '\begin_browser_login', PHP_INT_MIN );
	add_filter( 'authenticate', __NAMESPACE__ . '\prepare_attempt', PHP_INT_MIN, 2 );
	add_filter( 'wp_authenticate_user', __NAMESPACE__ . '\guard_before_password', PHP_INT_MIN );
	add_filter( 'authenticate', __NAMESPACE__ . '\check', PHP_INT_MAX, 2 );
	add_filter( 'login_errors', __NAMESPACE__ . '\login_errors', PHP_INT_MAX );
	add_action( 'admin_post_pulltab_login', __NAMESPACE__ . '\save' );
}

function bypassed() {
	// パッケージの名称変更後も、旧版の緊急停止設定を引き続き使えるようにする。
	return ( defined( 'PULLTAB_LOGIN_DISABLED' ) && PULLTAB_LOGIN_DISABLED )
		|| ( defined( 'YOWPSC_LOGIN_DISABLED' ) && YOWPSC_LOGIN_DISABLED );
}

function mode() {
	$value = Storage\get( OPTION, 'off' );
	return is_string( $value ) && isset( MODES[ $value ] ) ? $value : 'off';
}

function post_value( $name ) {
	return isset( $_POST[ $name ] ) && is_string( $_POST[ $name ] ) ? wp_unslash( $_POST[ $name ] ) : '';
}

function browser_request() {
	return 'wp-login.php' === ( $GLOBALS['pagenow'] ?? '' )
		&& 'POST' === ( $_SERVER['REQUEST_METHOD'] ?? '' )
		&& ! ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST )
		&& ! ( defined( 'REST_REQUEST' ) && REST_REQUEST )
		&& ! ( defined( 'WP_CLI' ) && WP_CLI )
		&& ! wp_doing_cron()
		&& isset( $_POST['log'], $_POST['pwd'] )
		&& is_string( $_POST['log'] ) && is_string( $_POST['pwd'] );
}

/** この機能による制限と通常の認証情報の誤りに限り、共通のエラーメッセージを表示する。 */
function generic_message( $set = false ) {
	static $replace = false;
	$replace = $set || $replace;
	return $replace;
}

function login_errors( $message ) {
	return generic_message() ? esc_html( DENIAL ) : $message;
}

function is_bad_credentials( $result ) {
	if ( ! is_wp_error( $result ) ) {
		return false;
	}
	$codes = $result->get_error_codes();
	return ! empty( $codes ) && ! array_diff( $codes, BAD_CODES );
}

function make_key( $username, $peer ) {
	if ( ! is_string( $username ) || '' === $username || strlen( $username ) > 254
		|| ! is_string( $peer ) || ! filter_var( $peer, FILTER_VALIDATE_IP ) ) {
		return '';
	}
	$packed = inet_pton( $peer );
	if ( false === $packed ) {
		return '';
	}
	return hash_hmac( 'sha256', "pulltab-login\0" . strtolower( $username ) . "\0" . $packed, wp_salt( 'auth' ) );
}

function bucket( $digest ) {
	return hexdec( substr( $digest, 0, 2 ) ) % BUCKETS;
}

function window_end() {
	return ( intdiv( time(), PERIOD ) + 1 ) * PERIOD;
}

function attempt( $set = null ) {
	static $value = array();
	if ( is_array( $set ) ) {
		$value = $set;
	}
	return $value;
}

/** WordPressが標準ログインを選択した後で、パスワードフォームの送信を対象にする。 */
function begin_browser_login() {
	if ( bypassed() || is_multisite() || ! browser_request() ) {
		return;
	}
	$current_mode = mode();
	if ( 'off' !== $current_mode ) {
		attempt( array( 'mode' => $current_mode ) );
	}
}

function prepare_attempt( $result, $username ) {
	$a = attempt();
	if ( ! isset( $a['mode'] ) || isset( $a['username'] ) ) {
		return $result;
	}
	// 転送ヘッダーは使わず、入力名と接続元は元の値のまま保存しない。
	$key = make_key( $username, $_SERVER['REMOTE_ADDR'] ?? '' );
	$a['username'] = $username;
	$a['key']      = $key;
	$a['end']      = window_end();
	$a['slot']     = '' === $key ? null : bucket( $key );
	$a['block']    = '' !== $key && 'block' === $a['mode'] && Storage\login_slot_count( $a['slot'], $key, $a['end'] ) >= LIMIT;
	attempt( $a );
	return $result;
}

/** WordPress本体はユーザー名・メールアドレスの両方で、この段階のエラーをパスワード照合前に扱う。 */
function guard_before_password( $user ) {
	return empty( attempt()['block'] ) ? $user : new \WP_Error( 'pulltab_login_throttled', DENIAL );
}

function check( $result, $username ) {
	$a = attempt();
	if ( ! array_key_exists( 'username', $a ) || $a['username'] !== $username ) {
		return $result;
	}
	// 同じリクエスト内では一度だけ記録し、その後の別の認証処理には適用しない。
	attempt( array() );
	if ( $a['block'] ) {
		generic_message( true );
		return new \WP_Error( 'pulltab_login_throttled', DENIAL );
	}
	if ( is_bad_credentials( $result ) ) {
		generic_message( true );
		if ( '' !== $a['key'] ) {
			Storage\login_record_failure( $a['slot'], $a['key'], $a['end'] );
		}
	}
	return $result;
}

function save() {
	if ( 'POST' !== ( $_SERVER['REQUEST_METHOD'] ?? '' ) || is_multisite() || ! current_user_can( 'manage_options' )
		|| ! wp_verify_nonce( post_value( 'pulltab_login_token' ), 'pulltab_login' ) ) {
		wp_die( '設定を変更できません。管理者として設定画面を開き直し、もう一度お試しください。', '', array( 'response' => 403 ) );
		return;
	}
	if ( ! Storage\ready() ) {
		wp_die( '設定の保存先を利用できません。管理画面の案内に従って、データベースを確認してください。', '', array( 'response' => 503 ) );
		return;
	}
	if ( '1' === post_value( 'reset' ) ) {
		$mode_removed  = Storage\delete( OPTION );
		$state_removed = Storage\clear_login_slots();
		$ok = $mode_removed && $state_removed;
	} else {
		$mode = post_value( 'mode' );
		if ( ! isset( MODES[ $mode ] ) || ( 'block' === $mode && '1' !== post_value( 'confirm_block' ) ) ) {
			wp_die( '動作モードを確認してください。「一時制限」を選ぶ場合は、確認欄へのチェックも必要です。', '', array( 'response' => 400 ) );
			return;
		}
		$previous = mode();
		if ( $previous !== $mode || 'off' === $mode ) {
			$ok = Storage\clear_login_slots();
		} else {
			$ok = true;
		}
		$ok = $ok && Storage\put( OPTION, $mode );
	}
	if ( ! $ok ) {
		wp_die( '設定を保存できませんでした。設定画面を開き直し、現在の動作モードを確認してください。', '', array( 'response' => 500 ) );
		return;
	}
	wp_safe_redirect( \PulltabWPSecurity\settings_url( 'pulltab-wp-login' ), 303 );
	exit;
}

function render() {
	if ( is_multisite() || ! current_user_can( 'manage_options' ) ) {
		return;
	}
	$mode  = mode();
	$near  = 'off' === $mode || bypassed() ? 0 : Storage\login_limited_count( window_end() );
	?>
	<p><strong>現在の動作：<?php echo esc_html( bypassed() ? '緊急停止中（wp-config.php）' : MODES[ $mode ] ); ?></strong></p>
	<p>WordPress標準のログイン画面が対象です。「監視のみ」は失敗を数えるだけで、ログインを止めません。「一時制限」では、同じログイン名またはメールアドレスと、同じ接続元からの失敗が1つの5分枠で5回に達すると、その枠が終わるまでその組み合わせのログインを制限します。アカウントを無期限に停止する機能ではありません。REST、XML-RPC、外部認証や独自ログインフォームは対象外です。</p>
	<p class="description">パスワードは保存せず、入力名やIPアドレスも元の値のまま保存しません。接続元にはWordPressサーバーが直接認識したアドレスを使うため、プロキシや共有回線では別の利用者が同じ接続元に見える場合があります。まずは監視のみで通常のログインを試してください。失敗回数はデータベースで同時に書き込めます。上限に達した組み合わせは次の認証処理でパスワード照合前に制限します。すでに認証処理が始まった通信や、同じ記録枠を別の組み合わせが使用中の場合には制限がかからないことがあります。</p>
	<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
		<input type="hidden" name="action" value="pulltab_login">
		<?php wp_nonce_field( 'pulltab_login', 'pulltab_login_token', false ); ?>
		<p><label for="pulltab-login-mode">動作モード</label>
			<select id="pulltab-login-mode" name="mode">
			<?php foreach ( MODES as $value => $label ) : ?>
				<option value="<?php echo esc_attr( $value ); ?>" <?php selected( $mode, $value ); ?>><?php echo esc_html( $label ); ?></option>
			<?php endforeach; ?>
			</select>
		</p>
		<p><label><input type="checkbox" name="confirm_block" value="1"> 一時制限を使うと、操作を間違えた利用者の正当なログインにも影響することがあると確認しました。</label></p>
		<p><button type="submit" class="button button-primary">ログイン保護設定を保存</button></p>
	</form>
	<p><strong>現在の5分枠で失敗が5回に達した組み合わせ（概算）：<?php echo (int) $near; ?> 件</strong></p>
	<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
		<input type="hidden" name="action" value="pulltab_login">
		<?php wp_nonce_field( 'pulltab_login', 'pulltab_login_token', false ); ?>
		<button type="submit" name="reset" value="1" class="button">ログイン防御を停止し、設定・記録を削除</button>
	</form>
	<?php
}
