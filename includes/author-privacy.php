<?php
/**
 * WordPressが正規の投稿者URLに転送する前に、数値指定の投稿者アーカイブへのリクエストを止める。
 */
namespace PulltabWPSecurity\AuthorPrivacy;

use PulltabWPSecurity\Storage;

defined( 'ABSPATH' ) || exit;

const KEY    = 'pulltab_author_privacy';
const ACTION = 'pulltab_author_privacy_save';
const NONCE  = 'pulltab_author_privacy_nonce';

function register() {
	add_action( 'template_redirect', __NAMESPACE__ . '\reject_numeric_author', 1 );
	add_action( 'admin_post_' . ACTION, __NAMESPACE__ . '\save' );
}

/** 未設定・読み取り障害時も従来どおり保護し、明示的なオフだけを認める。 */
function enabled() {
	return '0' !== Storage\get( KEY, '1' );
}

function reject_numeric_author() {
	$method = $_SERVER['REQUEST_METHOD'] ?? '';
	if ( ! in_array( $method, array( 'GET', 'HEAD' ), true )
		|| is_admin()
		|| wp_doing_ajax()
		|| wp_doing_cron()
		|| ( defined( 'REST_REQUEST' ) && REST_REQUEST ) ) {
		return;
	}

	$author = $_GET['author'] ?? null;
	if ( ! is_string( $author ) || 1 !== preg_match( '/\A[0-9]+\z/', $author ) || ! enabled() ) {
		return;
	}

	// 投稿者を検索せず、どの数値でも同じ応答を返す。
	status_header( 404 );
	nocache_headers();
	if ( 'HEAD' !== $method ) {
		header( 'Content-Type: text/plain; charset=UTF-8' );
		echo "Not Found\n";
	}
	exit;
}

function save() {
	$nonce = $_POST[ NONCE ] ?? '';
	if ( 'POST' !== ( $_SERVER['REQUEST_METHOD'] ?? '' )
		|| is_multisite()
		|| ! current_user_can( 'manage_options' )
		|| ! is_string( $nonce )
		|| ! wp_verify_nonce( wp_unslash( $nonce ), ACTION ) ) {
		wp_die( 'この設定を変更できません。管理画面を開き直してから操作してください。', '', array( 'response' => 403 ) );
		return;
	}

	$form  = $_POST['pulltab_author_privacy_form'] ?? '';
	$value = array_key_exists( KEY, $_POST ) ? $_POST[ KEY ] : '0';
	if ( '1' !== $form || ! in_array( $value, array( '0', '1' ), true ) ) {
		wp_die( '「オフ」か「オン」を選んでください。', '', array( 'response' => 400 ) );
		return;
	}

	if ( ! Storage\put( KEY, $value ) ) {
		wp_die( '投稿者URLの設定を保存できませんでした。専用の保存先を確認してください。', '', array( 'response' => 500 ) );
		return;
	}

	wp_safe_redirect( \PulltabWPSecurity\settings_url( 'pulltab-author-privacy' ), 303 );
	exit;
}

function render() {
	if ( is_multisite() || ! current_user_can( 'manage_options' ) ) {
		return;
	}
	$enabled = enabled();
	?>
	<p>オンにすると、公開ページで <code>?author=数字</code> を開いたとき、投稿者URLへ転送せず404（ページが見つかりません）を返します。オフにすると、WordPress標準の動作に任せます。</p>
	<p class="description">投稿者名をサイト全体で非公開にする機能ではありません。通常の投稿者ページ、管理画面、REST APIは変更しません。</p>
	<?php if ( ! Storage\ready() ) : ?>
		<p><strong>保存済みの設定を確認できないため、制限を有効にしています。</strong> 設定を変更するには、専用の保存先を確認してください。</p>
		<?php return; ?>
	<?php endif; ?>
	<p><strong>現在：<?php echo $enabled ? 'オン（制限する）' : 'オフ（制限しない）'; ?></strong></p>
	<form action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" method="post">
		<input type="hidden" name="action" value="<?php echo esc_attr( ACTION ); ?>">
		<input type="hidden" name="pulltab_author_privacy_form" value="1">
		<?php wp_nonce_field( ACTION, NONCE ); ?>
		<label class="pulltab-xmlrpc-switch">
			<input class="pulltab-xmlrpc-switch__control" type="checkbox" role="switch" name="<?php echo esc_attr( KEY ); ?>" value="1" <?php checked( $enabled ); ?> aria-describedby="pulltab-author-privacy-switch-help">
			<span class="pulltab-xmlrpc-switch__track" aria-hidden="true">
				<span class="pulltab-xmlrpc-switch__thumb"></span>
				<span class="pulltab-xmlrpc-switch__off">オフ</span>
				<span class="pulltab-xmlrpc-switch__on">オン</span>
			</span>
			<span>数字の投稿者URLを制限する</span>
		</label>
		<p id="pulltab-author-privacy-switch-help" class="description">初期状態はオンです。切り替えたあと「投稿者URLの設定を保存」を押すと反映します。</p>
		<?php submit_button( '投稿者URLの設定を保存' ); ?>
	</form>
	<?php
}
