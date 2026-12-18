<?php
/**
 * WordPressに届くリクエストの簡易制限。本文の解析、利用者のプロファイリング、外部照会は行わない。
 */
namespace PulltabWPSecurity\Firewall;

use PulltabWPSecurity\Storage;

defined( 'ABSPATH' ) || exit;

const OPTION = 'pulltab_firewall';
const COUNTS = 'pulltab_waf_counts';
const MODES  = array( 'off' => '停止', 'monitor' => '監視のみ', 'block' => '遮断' );

function register() {
	if ( is_multisite() ) {
		return;
	}
	add_action( 'plugins_loaded', __NAMESPACE__ . '\enforce', -1000 );
	add_action( 'admin_post_pulltab_firewall', __NAMESPACE__ . '\save' );
}

function bypassed() {
	// パッケージの名称変更後も、旧版の緊急停止設定を引き続き使えるようにする。
	return ( defined( 'PULLTAB_WAF_DISABLED' ) && PULLTAB_WAF_DISABLED )
		|| ( defined( 'YOWPSC_WAF_DISABLED' ) && YOWPSC_WAF_DISABLED );
}

function settings() {
	$option = Storage\get( OPTION, array() );
	$off    = array( 'mode' => 'off', 'limit_mib' => 0 );
	if ( ! is_array( $option ) || ! isset( $option['mode'], $option['limit_mib'] )
		|| ! is_string( $option['mode'] ) || ! isset( MODES[ $option['mode'] ] )
		|| ! is_int( $option['limit_mib'] ) || $option['limit_mib'] < 0 || $option['limit_mib'] > 512 ) {
		return $off;
	}
	return array( 'mode' => $option['mode'], 'limit_mib' => $option['limit_mib'] );
}

/**
 * 信頼できない長さの値を整数に変換せず、10進数の文字列として比較する。
 * Content-Length がなければ、本文のサイズは判定しない。
 */
function match_rule( $method, $length, $limit_mib ) {
	if ( is_string( $method ) && in_array( strtoupper( $method ), array( 'TRACE', 'TRACK' ), true ) ) {
		return 'method';
	}
	if ( $limit_mib < 1 || ( ! is_int( $length ) && ! is_string( $length ) )
		|| ! preg_match( '/\A[0-9]+\z/', (string) $length ) ) {
		return '';
	}
	$bytes = ltrim( (string) $length, '0' );
	$limit = (string) ( $limit_mib * 1048576 );
	if ( strlen( $bytes ) > strlen( $limit ) || ( strlen( $bytes ) === strlen( $limit ) && strcmp( $bytes, $limit ) > 0 ) ) {
		return 'length';
	}
	return '';
}

/**
 * リクエスト数ではなく、該当する通信があった1分単位の枠を数える。固定キーは最大4個。
 * 同じ1分枠に何度通信があっても、その都度書き込むわけではない。集計は可能な範囲で行う。
 */
function record_window( $mode, $rule ) {
	$key    = $mode . '_' . $rule;
	$minute = (int) floor( time() / 60 );
	$stats  = Storage\get( COUNTS, array() );
	$stats  = is_array( $stats ) ? $stats : array();
	$count  = max( 0, (int) ( $stats[ $key ]['count'] ?? 0 ) );
	if ( $count >= 9999 || (int) ( $stats[ $key ]['minute'] ?? -1 ) === $minute ) {
		return;
	}
	$stats[ $key ] = array( 'minute' => $minute, 'count' => $count + 1 );
	Storage\put( COUNTS, $stats );
}

function enforce() {
	if ( bypassed() || is_multisite() || 'cli' === PHP_SAPI || 'phpdbg' === PHP_SAPI ||
		( defined( 'WP_CLI' ) && WP_CLI ) || wp_doing_cron() || wp_installing() ||
		empty( $_SERVER['REQUEST_METHOD'] ) ) {
		return;
	}
	$config = settings();
	if ( 'off' === $config['mode'] ) {
		return;
	}
	$method = $_SERVER['REQUEST_METHOD'];
	$rule   = match_rule( $method, $_SERVER['CONTENT_LENGTH'] ?? '', $config['limit_mib'] );
	if ( '' === $rule ) {
		return;
	}
	record_window( $config['mode'], $rule );
	if ( 'block' === $config['mode'] ) {
		if ( ! headers_sent() ) {
			status_header( 'length' === $rule ? 413 : 403 );
			nocache_headers();
			header( 'Content-Type: text/plain; charset=UTF-8' );
		}
		if ( 'HEAD' !== $method ) {
			echo 'Request denied.';
		}
		exit;
	}
}

function post_value( $key ) {
	return isset( $_POST[ $key ] ) && is_string( $_POST[ $key ] ) ? wp_unslash( $_POST[ $key ] ) : '';
}

function save() {
	if ( 'POST' !== ( $_SERVER['REQUEST_METHOD'] ?? '' ) || is_multisite() || ! current_user_can( 'manage_options' )
		|| ! wp_verify_nonce( post_value( 'pulltab_token' ), 'pulltab_firewall' ) ) {
		wp_die( '設定を変更できません。管理者として設定画面を開き直し、もう一度お試しください。', '', array( 'response' => 403 ) );
		return;
	}
	if ( ! Storage\ready() ) {
		wp_die( '設定の保存先を利用できません。管理画面の案内に従って、データベースを確認してください。', '', array( 'response' => 503 ) );
		return;
	}
	if ( '1' === post_value( 'reset' ) ) {
		$mode_removed  = Storage\delete( OPTION );
		$stats_removed = Storage\delete( COUNTS );
		$ok = $mode_removed && $stats_removed;
	} else {
		$mode = post_value( 'mode' );
		$size = post_value( 'limit_mib' );
		if ( ! isset( MODES[ $mode ] ) || ! preg_match( '/\A(?:0|[1-9][0-9]{0,2})\z/', $size ) || (int) $size > 512
			|| ( 'block' === $mode && '1' !== post_value( 'confirm_block' ) ) ) {
			wp_die( '動作モードと本文サイズの上限を確認してください。「遮断」を選ぶ場合は、確認欄へのチェックも必要です。', '', array( 'response' => 400 ) );
			return;
		}
		$config = array( 'mode' => $mode, 'limit_mib' => (int) $size );
		$ok = Storage\put( OPTION, $config );
	}
	if ( ! $ok ) {
		wp_die( '設定を保存できませんでした。設定画面を開き直し、現在の動作モードを確認してください。', '', array( 'response' => 500 ) );
		return;
	}
	wp_safe_redirect( \PulltabWPSecurity\settings_url( 'pulltab-wp-firewall' ), 303 );
	exit;
}

function render() {
	if ( is_multisite() || ! current_user_can( 'manage_options' ) ) {
		return;
	}
	$config = settings();
	$stats  = Storage\get( COUNTS, array() );
	?>
	<p><strong>現在の動作：<?php echo esc_html( bypassed() ? '緊急停止中（wp-config.php）' : MODES[ $config['mode'] ] ); ?></strong></p>
	<p>WordPressまで届いた通信のうち、HTTPメソッドがTRACE・TRACKのものと、本文サイズが設定した上限を超えるものが対象です。通信の内容を見て攻撃全般を検知する機能ではありません。</p>
	<p><strong>停止</strong>：判定や集計をしません。<br><strong>監視のみ</strong>：該当する通信を通し、集計だけ行います。<br><strong>遮断</strong>：該当する通信を拒否して集計します。まずは監視のみで影響を確認してください。</p>
	<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
		<input type="hidden" name="action" value="pulltab_firewall">
		<?php wp_nonce_field( 'pulltab_firewall', 'pulltab_token', false ); ?>
		<p><label for="pulltab-mode">動作モード</label>
			<select id="pulltab-mode" name="mode">
			<?php foreach ( MODES as $value => $label ) : ?>
				<option value="<?php echo esc_attr( $value ); ?>" <?php selected( $config['mode'], $value ); ?>><?php echo esc_html( $label ); ?></option>
			<?php endforeach; ?>
			</select>
		</p>
		<p><label for="pulltab-limit">送信データ全体（本文）の上限（MiB）</label>
			<input id="pulltab-limit" name="limit_mib" type="number" min="0" max="512" required class="small-text" value="<?php echo (int) $config['limit_mib']; ?>" aria-describedby="pulltab-limit-note">
		</p>
		<p id="pulltab-limit-note" class="description">0にするとサイズ制限だけが無効になります。TRACE・TRACKのルールは動作モードに従います。上限は1〜512 MiBで指定します。Content-Lengthというヘッダーに申告された長さを使い、実際のサイズは測りません。このヘッダーがなければ、サイズは判定しません。管理画面のアップロード、フォーム、REST APIでも、ファイル1つではなく1回の送信の本文全体が対象です。</p>
		<p><label><input type="checkbox" name="confirm_block" value="1"> 遮断すると、通常のアップロードやフォーム送信も止まることがあると確認しました。</label></p>
		<p><button type="submit" class="button button-primary">リクエスト制限の設定を保存</button></p>
	</form>
	<h3>ルールに該当した分数の累計</h3>
	<p class="description">通信の件数ではなく、該当する通信があった時間を1分単位で数えます。同じ1分の間に同じモード・同じルールに10回該当しても「1分」です。概算で、モード・ルールごとの上限は9,999分です。IPアドレス、URL、本文は記録しません。</p>
	<ul>
	<?php foreach ( array( 'monitor' => '監視', 'block' => '遮断' ) as $mode => $label ) : ?>
		<li><?php echo esc_html( $label ); ?>：TRACE・TRACK <?php echo (int) ( $stats[ $mode . '_method' ]['count'] ?? 0 ); ?> 分 ／ サイズ超過 <?php echo (int) ( $stats[ $mode . '_length' ]['count'] ?? 0 ); ?> 分</li>
	<?php endforeach; ?>
	</ul>
	<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
		<input type="hidden" name="action" value="pulltab_firewall">
		<?php wp_nonce_field( 'pulltab_firewall', 'pulltab_token', false ); ?>
		<button type="submit" name="reset" value="1" class="button">リクエスト制限を停止し、設定・集計を削除</button>
	</form>
	<?php
}
