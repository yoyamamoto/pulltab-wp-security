<?php
/**
 * Optional read restrictions for the standard WordPress REST user routes.
 */
namespace PulltabWPSecurity\RestPrivacy;

use PulltabWPSecurity\Storage;

defined( 'ABSPATH' ) || exit;

const KEY = 'pulltab_rest_user_routes';
const ACTION = 'pulltab_rest_privacy';
const NONCE = 'pulltab_rest_privacy_nonce';
const MODES = array(
	'off' => '変更しない',
	'anonymous' => '未ログインだけ制限',
	'all' => '全員を制限',
);

function register() {
	add_filter( 'rest_pre_dispatch', __NAMESPACE__ . '\restrict', PHP_INT_MAX, 3 );
	add_action( 'admin_post_' . ACTION, __NAMESPACE__ . '\save' );
}

function settings() {
	$stored = Storage\get( KEY, array() );
	$modes = array( 'list' => 'off', 'single' => 'off' );
	if ( is_array( $stored ) ) {
		foreach ( $modes as $key => $unused ) {
			$mode = $stored[ $key ] ?? null;
			if ( is_string( $mode ) && isset( MODES[ $mode ] ) ) {
				$modes[ $key ] = $mode;
			}
		}
	}
	return $modes;
}

function restrict( $result, $server, $request ) {
	if ( is_wp_error( $result ) || ! ( $request instanceof \WP_REST_Request ) ) {
		return $result;
	}
	if ( ! in_array( $request->get_method(), array( 'GET', 'HEAD' ), true ) ) {
		return $result;
	}

	$route = $request->get_route();
	if ( 0 === strcasecmp( '/wp/v2/users', $route ) || 0 === strcasecmp( '/wp/v2/users/', $route ) ) {
		$which = 'list';
	} elseif ( 1 === preg_match( '#\A/wp/v2/users/[0-9]+/?\z#i', $route ) ) {
		$which = 'single';
	} else {
		return $result;
	}

	$mode = settings()[ $which ];
	if ( 'all' === $mode || ( 'anonymous' === $mode && ! is_user_logged_in() ) ) {
		return new \WP_Error( 'pulltab_rest_user_access_restricted', 'このユーザー情報の取得は制限されています。', array( 'status' => 403 ) );
	}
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

	$modes = array(
		'list' => posted_string( 'pulltab_rest_user_list' ),
		'single' => posted_string( 'pulltab_rest_user_single' ),
	);
	if ( ! isset( MODES[ $modes['list'] ], MODES[ $modes['single'] ] ) ) {
		wp_die( 'それぞれの項目で制限の範囲を選んでください。', '', array( 'response' => 400 ) );
		return;
	}

	if ( ! Storage\ready() || ! Storage\put( KEY, $modes ) ) {
		wp_die( 'REST APIの設定を保存できませんでした。専用の保存先を確認してください。', '', array( 'response' => 500 ) );
		return;
	}

	wp_safe_redirect( admin_url( 'tools.php?page=pulltab-wp-security#pulltab-rest-privacy' ), 303 );
	exit;
}

function render() {
	if ( is_multisite() || ! current_user_can( 'manage_options' ) ) {
		return;
	}
	$modes = settings();
	if ( ! Storage\ready() ) {
		echo '<p>設定を読み取れないため、この機能ではREST APIを制限していません。</p>';
		return;
	}
	$rows = array(
		'list' => array( 'ユーザー一覧', '/wp/v2/users' ),
		'single' => array( '個別ユーザー情報', '/wp/v2/users/{ID}' ),
	);
	?>
	<p>ユーザー一覧と個別ユーザー情報を取得するREST APIだけを、別々に制限できます。両方の初期設定は「変更しない」です。</p>
	<p>「未ログインだけ制限」では、WordPressが認証済みと判断した利用者には元の権限設定を適用します。「全員を制限」では、エディターの投稿者選択や外部連携にも影響することがあります。</p>
	<form action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" method="post">
		<input type="hidden" name="action" value="<?php echo esc_attr( ACTION ); ?>">
		<?php wp_nonce_field( ACTION, NONCE ); ?>
		<table class="widefat striped">
			<thead><tr><th scope="col">対象（GET・HEAD）</th><th scope="col">制限</th></tr></thead>
			<tbody>
				<?php foreach ( $rows as $key => $row ) : ?>
					<?php $id = 'pulltab_rest_user_' . $key; ?>
					<tr>
						<th scope="row"><label for="<?php echo esc_attr( $id ); ?>"><?php echo esc_html( $row[0] ); ?></label>
						<br><code><?php echo esc_html( $row[1] ); ?></code></th>
						<td><select name="<?php echo esc_attr( $id ); ?>" id="<?php echo esc_attr( $id ); ?>">
							<?php foreach ( MODES as $mode => $label ) : ?>
								<option value="<?php echo esc_attr( $mode ); ?>" <?php selected( $modes[ $key ], $mode ); ?>><?php echo esc_html( $label ); ?></option>
							<?php endforeach; ?>
						</select></td>
					</tr>
				<?php endforeach; ?>
			</tbody>
		</table>
		<p class="description">本人情報、投稿・メディアのAPI、書き込み操作は直接制限しません。公開ページの投稿者名や、WordPressより手前のキャッシュは対象外です。</p>
		<?php submit_button( 'REST APIの設定を保存' ); ?>
	</form>
	<?php
}
