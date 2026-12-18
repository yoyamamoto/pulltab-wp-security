<?php
/**
 * 管理者が設定できるXML-RPCリクエストの遮断。
 */
namespace PulltabWPSecurity\XmlRpc;

use PulltabWPSecurity\Storage;

defined( 'ABSPATH' ) || exit;

const KEY = 'pulltab_xmlrpc_block';
const ACTION = 'pulltab_xmlrpc';
const NONCE = 'pulltab_xmlrpc_nonce';

function register() {
	add_action( 'plugins_loaded', __NAMESPACE__ . '\enforce', -1001 );
	add_action( 'admin_post_' . ACTION, __NAMESPACE__ . '\save' );
}

function enabled() {
	return '1' === Storage\get( KEY, '0' );
}

function enforce() {
	if ( ! ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST ) || ! enabled() ) {
		return;
	}

	status_header( 403 );
	nocache_headers();
	if ( 'HEAD' !== ( $_SERVER['REQUEST_METHOD'] ?? '' ) ) {
		header( 'Content-Type: text/plain; charset=UTF-8' );
		echo "Forbidden\n";
	}
	exit;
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
		wp_die( 'この設定を変更できません。管理画面を開き直してから操作してください。', '', array( 'response' => 403 ) );
		return;
	}

	$value = array_key_exists( KEY, $_POST ) ? posted_string( KEY ) : '0';
	if ( '1' !== posted_string( 'pulltab_xmlrpc_switch_form' )
		|| ( '0' !== $value && '1' !== $value ) ) {
		wp_die( '「オフ」か「オン」を選んでください。', '', array( 'response' => 400 ) );
		return;
	}

	if ( ! Storage\ready() || ! Storage\put( KEY, $value ) ) {
		wp_die( 'XML-RPCの設定を保存できませんでした。専用の保存先を確認してください。', '', array( 'response' => 500 ) );
		return;
	}

	wp_safe_redirect( \PulltabWPSecurity\settings_url( 'pulltab-xmlrpc' ), 303 );
	exit;
}

function render() {
	if ( is_multisite() || ! current_user_can( 'manage_options' ) ) {
		return;
	}

	$enabled = enabled();
	if ( ! Storage\ready() ) {
		echo '<p>設定を読み取れません。この機能ではXML-RPCを遮断していません。</p>';
		return;
	}
	?>
	<p>オンにすると、WordPressに届いた <code>xmlrpc.php</code> への通信に403（Forbidden）を返します。ピンバックや、XML-RPCを使う外部投稿アプリ・連携サービスも止まることがあります。REST APIや通常の管理画面には影響しません。</p>
	<p><strong>現在：<?php echo $enabled ? 'オン（遮断する）' : 'オフ（このプラグインでは遮断しない）'; ?></strong></p>
	<form action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" method="post">
		<input type="hidden" name="action" value="<?php echo esc_attr( ACTION ); ?>">
		<?php wp_nonce_field( ACTION, NONCE ); ?>
		<input type="hidden" name="pulltab_xmlrpc_switch_form" value="1">
		<label class="pulltab-xmlrpc-switch">
			<input id="pulltab-xmlrpc-switch" class="pulltab-xmlrpc-switch__control" type="checkbox" role="switch" name="<?php echo esc_attr( KEY ); ?>" value="1" <?php checked( $enabled ); ?> aria-describedby="pulltab-xmlrpc-switch-help">
			<span class="pulltab-xmlrpc-switch__track" aria-hidden="true">
				<span class="pulltab-xmlrpc-switch__thumb"></span>
				<span class="pulltab-xmlrpc-switch__off">オフ</span>
				<span class="pulltab-xmlrpc-switch__on">オン</span>
			</span>
			<span>XML-RPCを遮断する</span>
		</label>
		<p id="pulltab-xmlrpc-switch-help" class="description">切り替えたあと「XML-RPCの設定を保存」を押すと反映します。初期状態はオフです。外部連携を利用していないか確認してからオンにしてください。</p>
		<?php submit_button( 'XML-RPCの設定を保存' ); ?>
	</form>
	<?php
}
