<?php
/**
 * WordPress REST APIに届くHTTPリクエスト全体に対し、任意でアクセスを制限する。
 */
namespace PulltabWPSecurity\RestAccess;

use PulltabWPSecurity\Storage;

defined( 'ABSPATH' ) || exit;

const KEY = 'pulltab_rest_api_mode';
const ACTION = 'pulltab_rest_access';
const NONCE = 'pulltab_rest_access_nonce';
const MODES = array(
	'enabled'   => '有効（このプラグインでは制限しない）',
	'logged_in' => '未ログインだけ制限',
	'disabled'  => '無効（全員を制限）',
);

function register() {
	add_filter( 'rest_authentication_errors', __NAMESPACE__ . '\check', PHP_INT_MAX );
	add_action( 'admin_post_' . ACTION, __NAMESPACE__ . '\save' );
}

function mode() {
	$value = Storage\get( KEY, 'enabled' );
	return is_string( $value ) && isset( MODES[ $value ] ) ? $value : 'enabled';
}

function check( $result ) {
	if ( ! ( defined( 'REST_REQUEST' ) && REST_REQUEST ) || is_wp_error( $result ) ) {
		return $result;
	}

	$mode = mode();
	if ( 'disabled' === $mode || ( 'logged_in' === $mode && ! is_user_logged_in() ) ) {
		add_filter( 'rest_send_nocache_headers', '__return_true', PHP_INT_MAX );
		if ( 'disabled' === $mode ) {
			return new \WP_Error( 'pulltab_rest_api_disabled', 'REST APIは無効に設定されています。', array( 'status' => 403 ) );
		}
		return new \WP_Error( 'pulltab_rest_api_auth_required', 'REST APIを利用するには認証が必要です。', array( 'status' => 401 ) );
	}

	// 権限を新たに与えたり、別の認証処理の結果を上書きしたりしない。
	return $result;
}

function posted_string( $name ) {
	$value = $_POST[ $name ] ?? '';
	return is_string( $value ) ? wp_unslash( $value ) : '';
}

function save() {
	if ( 'POST' !== ( $_SERVER['REQUEST_METHOD'] ?? '' )
		|| is_multisite()
		|| ! current_user_can( 'manage_options' )
		|| ! wp_verify_nonce( posted_string( NONCE ), ACTION ) ) {
		wp_die( 'この設定を変更できません。管理画面を開き直してください。', '', array( 'response' => 403 ) );
		return;
	}
	$mode = posted_string( KEY );
	if ( ! isset( MODES[ $mode ] ) ) {
		wp_die( 'REST APIのモードを選んでください。', '', array( 'response' => 400 ) );
		return;
	}
	if ( ! Storage\ready() || ! Storage\put( KEY, $mode ) ) {
		wp_die( 'REST APIの設定を保存できませんでした。専用の保存先を確認してください。', '', array( 'response' => 500 ) );
		return;
	}
	wp_safe_redirect( \PulltabWPSecurity\settings_url( 'pulltab-rest-access' ), 303 );
	exit;
}

function render() {
	if ( is_multisite() || ! current_user_can( 'manage_options' ) ) {
		return;
	}
	$mode = mode();
	if ( ! Storage\ready() ) {
		echo '<p>設定を読み取れないため、この機能ではREST APIを制限していません。</p>';
		return;
	}
	?>
	<p>WordPressのREST API全体に適用するモードです。エンドポイントごとの設定はありません。</p>
	<p><strong>現在：<?php echo esc_html( MODES[ $mode ] ); ?></strong></p>
	<form action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" method="post">
		<input type="hidden" name="action" value="<?php echo esc_attr( ACTION ); ?>">
		<?php wp_nonce_field( ACTION, NONCE ); ?>
		<fieldset>
			<legend>REST APIの利用範囲</legend>
			<?php foreach ( MODES as $value => $label ) : ?>
				<p><label><input type="radio" name="<?php echo esc_attr( KEY ); ?>" value="<?php echo esc_attr( $value ); ?>" <?php checked( $mode, $value ); ?>> <?php echo esc_html( $label ); ?></label></p>
			<?php endforeach; ?>
		</fieldset>
		<p class="description">未ログインだけ制限する場合、WordPressがREST APIの認証に成功した利用者は、従来の権限で利用できます。認証なしの外部連携や公開ページの一部が動かなくなることがあります。</p>
		<p class="description">無効にするとブロックエディタ－や外部連携が使えなくなります。</p>
		<p class="description">「無効」で不具合が出たときは、この画面で「有効」に切り替えて保存してください。XML-RPCの遮断設定には影響しません。</p>
		<?php submit_button( 'REST APIの設定を保存' ); ?>
	</form>
	<?php
}
