<?php
/**
 * Plugin Name: Pulltab WP Security
 * Description: サイト設定と更新情報を確認し、ログイン防御、ファイル点検、簡易リクエスト制限を使えるシングルサイト用プラグインです。
 * Version: 0.7.10
 * Requires at least: 6.0
 * Requires PHP: 7.4
 * License: GPL-2.0-or-later
 * Update URI: false
 * Text Domain: pulltab-wp-security
 */

namespace PulltabWPSecurity;

defined( 'ABSPATH' ) || exit;

const SLUG    = 'pulltab-wp-security';
const VERSION = '0.7.10';
const CAP     = 'manage_options';
const MENU    = 'PWSセキュリティ';
const FEATURES_SLUG = 'pulltab-wp-security-features';

/**
 * WordPressは名前を変更したパッケージを別のプラグインとして扱う。
 * 旧版が動作している間は、保護機能は動作させない。
 */
function previous_plugin_active() {
	$active = get_option( 'active_plugins', array() );
	if ( defined( 'PulltabWPSecurityCheck\SLUG' ) || defined( 'YoWPSecurityCheck\SLUG' ) ) {
		return true;
	}
	foreach ( (array) $active as $plugin ) {
		if ( is_string( $plugin ) && in_array( basename( $plugin ), array( 'pulltab-wp-security-check.php', 'yo-wp-security-check.php' ), true ) ) {
			return true;
		}
	}
	return false;
}

function previous_plugin_notice() {
	if ( current_user_can( 'activate_plugins' ) || current_user_can( CAP ) ) {
		echo '<div class="notice notice-warning"><p>' . esc_html( '旧版の pulltab-wp-security-check または Yo WP Security Check が有効なため、新版の機能は停止しています。旧版を無効化し、新版で設定を確認してください。' ) . '</p></div>';
	}
}

function activation_guard() {
	if ( is_multisite() ) {
		wp_die( esc_html( 'このプラグインは、マルチサイトでは有効化できません。単独で運用するWordPressサイトでお使いください。' ), '', array( 'response' => 403 ) );
		return;
	}
	if ( previous_plugin_active() ) {
		wp_die( esc_html( '新版を有効化する前に、旧版の pulltab-wp-security-check または Yo WP Security Check を無効化してください。' ), '', array( 'response' => 409 ) );
	}
}

register_activation_hook( __FILE__, __NAMESPACE__ . '\activation_guard' );
if ( is_multisite() ) {
	return;
}
if ( previous_plugin_active() ) {
	if ( is_admin() ) {
		add_action( 'admin_notices', __NAMESPACE__ . '\previous_plugin_notice' );
	}
	return;
}

require_once __DIR__ . '/includes/storage.php';
require_once __DIR__ . '/includes/file-audit.php';
require_once __DIR__ . '/includes/firewall.php';
require_once __DIR__ . '/includes/login.php';
require_once __DIR__ . '/includes/login-path.php';
require_once __DIR__ . '/includes/author-privacy.php';
require_once __DIR__ . '/includes/xmlrpc.php';
require_once __DIR__ . '/includes/rest-access.php';

register_activation_hook( __FILE__, __NAMESPACE__ . '\Storage\install' );
if ( is_admin() ) {
	add_action( 'admin_init', __NAMESPACE__ . '\Storage\maybe_install', 1 );
	add_action( 'admin_notices', __NAMESPACE__ . '\Storage\notice' );
	require_once __DIR__ . '/includes/update-audit.php';
	FileAudit\register();
	add_action( 'admin_menu', __NAMESPACE__ . '\register_page' );
	add_action( 'admin_init', __NAMESPACE__ . '\redirect_old_settings_page' );
}
Firewall\register();
Login\register();
LoginPath\register();
AuthorPrivacy\register();
XmlRpc\register();
RestAccess\register();

function register_page() {
	if ( is_multisite() || ! current_user_can( CAP ) ) {
		return;
	}
	// WordPress標準の「設定」（80）の直後に表示する。
	$hook = add_menu_page(
		MENU,
		MENU,
		CAP,
		SLUG,
		__NAMESPACE__ . '\render_page',
		'dashicons-shield',
		80.1
	);
	if ( $hook ) {
		add_action( 'load-' . $hook, __NAMESPACE__ . '\load_styles' );
	}

	// 一覧を追加しても、親メニューを開いたときは既存の設定画面にする。
	add_submenu_page( SLUG, MENU, '設定', CAP, SLUG );
	$list_hook = add_submenu_page( SLUG, '機能一覧', '機能一覧', CAP, FEATURES_SLUG, __NAMESPACE__ . '\render_features_page' );
	if ( $list_hook ) {
		add_action( 'load-' . $list_hook, __NAMESPACE__ . '\load_styles' );
	}
}

function settings_url( $section = '' ) {
	return admin_url( 'admin.php?page=' . SLUG ) . ( '' === $section ? '' : '#' . $section );
}

/** 古いブックマークから、管理者を新しい設定画面へ案内する。 */
function redirect_old_settings_page() {
	if ( is_multisite() || ! current_user_can( CAP ) || 'tools.php' !== ( $GLOBALS['pagenow'] ?? '' )
		|| SLUG !== ( $_GET['page'] ?? '' ) || ! in_array( $_SERVER['REQUEST_METHOD'] ?? '', array( 'GET', 'HEAD' ), true ) ) {
		return;
	}
	if ( wp_safe_redirect( settings_url(), 302 ) ) {
		exit;
	}
}

function load_styles() {
	wp_enqueue_style( SLUG, plugins_url( 'admin.css', __FILE__ ), array(), VERSION );
}

/**
 * 設定だけを点検する。リクエストデータ、URL、ファイルパス、ユーザー情報は結果に含めない。
 * 各項目には判定、確認結果の要約、推奨する対応を含める。
 */
function checks() {
	$items = array();

	$items['サイトとWordPress本体のURL'] = wp_is_using_https()
		? array( 'ok', 'WordPressの設定では、2つのURLがどちらもHTTPSです。', '証明書が有効か、HTTPからHTTPSへ転送されるかは、サーバー側で別に確認してください。' )
		: array( 'review', '2つのURLのうち、少なくとも1つがHTTPSに設定されていません。', '「設定 → 一般」で「WordPress アドレス」と「サイトアドレス」を確認してください。変更する前に、サーバーでHTTPSが使えることを確かめてください。' );

	$production = 'production' === wp_get_environment_type();
	if ( ! WP_DEBUG ) {
		$display = array( 'ok', 'WordPressのデバッグモードは無効です。', 'サーバー側の設定でエラーの詳細が表示される場合があります。この点検では確認していません。' );
	} elseif ( null === WP_DEBUG_DISPLAY ) {
		$display = array( 'unknown', 'デバッグモードは有効です。エラーの詳細が画面に出るかは、サーバーのPHP設定によります。', '公開画面にエラーの詳細が出ない設定か、サーバー管理者に確認してください。' );
	} elseif ( WP_DEBUG_DISPLAY ) {
		$display = array(
			$production ? 'review' : 'info',
			'デバッグモードが有効で、エラーの詳細を画面に表示する設定です。',
			$production ? '公開サイトでは、訪問者に詳細が見えないよう、管理者と表示設定を見直してください。' : '検証中に必要な設定ならそのまま使えます。公開前に詳細の画面表示を無効にしてください。',
		);
	} else {
		$display = array( 'ok', 'デバッグモードは有効ですが、WordPressでエラーの詳細を画面に表示する設定は無効です。', 'ログを残す場合は、保存場所と外部から見られない設定を別に確認してください。' );
	}
	$items['エラーの詳細表示'] = $display;

	// WordPressが map_meta_cap() で確認するファイル編集の制限に合わせる。
	$restricted = ( defined( 'DISALLOW_FILE_EDIT' ) && DISALLOW_FILE_EDIT )
		|| ! wp_is_file_mod_allowed( 'capability_edit_themes' );

	$items['管理画面でのコード編集'] = $restricted
		? array( 'ok', 'WordPress管理画面の標準機能では、テーマやプラグインのファイル編集が制限されています。', 'サーバー上のファイルを誰が編集できるかまでは、この点検では確認していません。' )
		: array( 'review', '標準の管理画面で、テーマやプラグインのファイルを編集できる設定です。', '管理画面でコードを編集する必要がない場合は、管理者と相談して編集機能を無効にすることをご検討ください。' );

	$items['新規ユーザー登録'] = get_option( 'users_can_register' )
		? array( 'info', '訪問者がWordPressの標準機能から会員登録できる設定です。', '登録が必要なら、「設定 → 一般」で新規ユーザーに最初に与える権限も確認してください。不要なら、同じ画面で登録を停止できます。' )
		: array( 'ok', 'WordPressの標準機能からの新規登録は停止しています。', '会員プラグインなど、別の登録フォームはこの点検の対象外です。' );

	return $items;
}

/** 一覧には設定の要約だけを表示し、ログインURLや点検ファイルの情報は表示しない。 */
function feature_statuses() {
	$statuses = array(
		'pulltab-settings'       => array( '読み取り専用', 'info' ),
		'pulltab-updates'        => array( '保存済み情報を表示', 'info' ),
	);
	$storage_sections = array(
		'pulltab-wp-login', 'pulltab-login-path', 'pulltab-xmlrpc',
		'pulltab-rest-access', 'pulltab-wp-file-audit', 'pulltab-wp-firewall',
	);

	if ( Storage\ready() ) {
		$statuses['pulltab-author-privacy'] = AuthorPrivacy\enabled()
			? array( 'オン（制限する）', 'active' )
			: array( 'オフ（制限しない）', 'inactive' );

		$login_mode = Login\mode();
		$statuses['pulltab-wp-login'] = Login\bypassed()
			? array( '緊急停止中', 'inactive' )
			: array( Login\MODES[ $login_mode ], 'block' === $login_mode ? 'active' : ( 'off' === $login_mode ? 'inactive' : 'info' ) );

		$slug = Storage\get( LoginPath\KEY, '' );
		if ( ! LoginPath\valid_slug( $slug ) ) {
			$statuses['pulltab-login-path'] = array( 'オフ（標準URL）', 'inactive' );
		} elseif ( LoginPath\bypassed() ) {
			$statuses['pulltab-login-path'] = array( 'オン設定・現在は標準URL（復旧・停止中）', 'inactive' );
		} elseif ( ! LoginPath\supported() ) {
			$statuses['pulltab-login-path'] = array( 'オン設定・現在は標準URL（利用条件を満たしていません）', 'inactive' );
		} else {
			$statuses['pulltab-login-path'] = array( 'オン（変更済み）', 'active' );
		}

		$statuses['pulltab-xmlrpc'] = XmlRpc\enabled()
			? array( 'オン（遮断）', 'active' )
			: array( 'オフ（このプラグインでは遮断しない）', 'inactive' );

		// REST API自体のオン・オフではなく、このプラグインによる制限の有無を示す。
		$rest_mode = RestAccess\mode();
		$statuses['pulltab-rest-access'] = array( RestAccess\MODES[ $rest_mode ], 'enabled' === $rest_mode ? 'inactive' : 'active' );

		$baseline = Storage\get( FileAudit\BASELINE, null );
		$statuses['pulltab-wp-file-audit'] = array(
			empty( $baseline['time'] ) ? '手動点検・比較基準は未作成' : '手動点検・比較基準あり',
			'info',
		);

		if ( Firewall\bypassed() ) {
			$statuses['pulltab-wp-firewall'] = array( '緊急停止中', 'inactive' );
		} else {
			$config = Firewall\settings();
			$mode   = $config['mode'];
			$label  = Firewall\MODES[ $mode ];
			if ( 'off' !== $mode ) {
				$label .= $config['limit_mib'] > 0
					? sprintf( '（本文サイズ上限：%d MiB）', $config['limit_mib'] )
					: '（本文サイズは判定しない）';
			}
			$statuses['pulltab-wp-firewall'] = array( $label, 'block' === $mode ? 'active' : ( 'off' === $mode ? 'inactive' : 'info' ) );
		}
	}

	// 読み取り途中で保存先に問題が出た場合も、既定値を現在の設定として表示しない。
	if ( ! Storage\ready() ) {
		$statuses['pulltab-author-privacy'] = array( '設定を確認できないため制限中', 'info' );
		foreach ( $storage_sections as $section ) {
			$statuses[ $section ] = array( '確認できません（保存先を利用できない状態）', 'info' );
		}
	}

	return $statuses;
}

/** 実装済みの機能と現在の設定を案内する。設定変更や点検は行わない。 */
function render_features_page() {
	if ( is_multisite() || ! current_user_can( CAP ) ) {
		wp_die( esc_html( 'このページを表示できるのは、サイトの設定を管理できるユーザーです。' ), '', array( 'response' => 403 ) );
		return;
	}

	$statuses = feature_statuses();
	$features = array(
		'pulltab-settings'        => array( '基本設定の点検', 'HTTPSのURL、デバッグ情報の表示、管理画面でのファイル編集、新規ユーザー登録の設定を確認します。設定は書き換えません。' ),
		'pulltab-updates'         => array( '更新情報の確認', 'WordPress本体・プラグイン・テーマの更新候補を、WordPressが保存済みの情報から表示します。更新情報の取得や自動更新はしません。' ),
		'pulltab-wp-login'        => array( 'ログイン防御', '標準ログインを監視・一時制限できます。同じ入力名と接続元で、同じ5分枠に5回失敗すると、その枠が終わるまで制限します。独自ログインフォームやXML-RPCは対象外です。' ),
		'pulltab-login-path'      => array( 'ログインURLの変更', '標準のログイン入口を任意のURLに変更できます。変更後は旧URLでのログインを404で拒否し、新URLには転送しません。' ),
		'pulltab-author-privacy'  => array( '数字の投稿者URLを制限', 'オンにすると、「?author=数字」でアクセスしても投稿者ページへ転送せず、404を返します。公開ページに表示済みの投稿者名は隠しません。' ),
		'pulltab-xmlrpc'          => array( 'XML-RPCの遮断', 'オンにすると、WordPressに届いたXML-RPCへの通信を403で拒否します。外部投稿アプリなどを使っている場合は、影響を確認してください。' ),
		'pulltab-rest-access'     => array( 'REST APIの利用範囲', 'API全体を「有効」「未ログインだけ制限」「無効」から選びます。無効にすると、ブロックエディターや外部連携が使えなくなります。' ),
		'pulltab-wp-file-audit'   => array( 'ファイルの改ざん・マルウェア点検', '手動で基準との差分を確認し、アップロード先のPHP系ファイルや、登録したSHA-256と一致するファイルを候補として表示します。コード解析や自動削除はしません。' ),
		'pulltab-wp-firewall'     => array( '簡易リクエスト制限', 'TRACE・TRACKと、申告された本文サイズが上限を超える通信を監視・遮断できます。通信内容を解析する汎用WAFではありません。' ),
	);
	?>
	<div class="wrap pulltab">
		<h1>機能一覧</h1>
		<p>Pulltab WP Security v<?php echo esc_html( VERSION ); ?> に含まれる機能です。「現在の設定」は表示専用です。機能名をクリックすると設定画面の該当箇所に移動します。</p>
		<p id="pulltab-feature-legend">緑の親指アイコンは保護が有効、灰色の親指アイコンは保護が無効または停止中です。「—」は監視のみ、点検・確認用、または状態を確認できない項目です。サイト全体の安全性を示すものではありません。</p>
		<table class="widefat striped pulltab-features" aria-describedby="pulltab-feature-legend">
			<thead>
				<tr><th scope="col" class="pulltab-feature-status">現在の設定</th><th scope="col">機能</th><th scope="col">できること・対象外</th></tr>
			</thead>
			<tbody>
				<?php foreach ( $features as $section => $feature ) : ?>
					<?php list( $status_label, $status_kind ) = $statuses[ $section ] ?? array( '確認できません', 'info' ); ?>
					<tr>
						<td class="pulltab-feature-status">
							<span class="pulltab-feature-icon pulltab-feature-icon--<?php echo esc_attr( $status_kind ); ?>" aria-hidden="true">
								<?php if ( 'info' === $status_kind ) : ?>
									-
								<?php else : ?>
									<!-- Font Awesome Free 7.2.0 by @fontawesome, © 2026 Fonticons, Inc. (CC BY 4.0): https://fontawesome.com/license/free -->
									<svg viewBox="0 0 512 512" width="22" height="22" fill="currentColor" focusable="false">
										<path d="M80 160c17.7 0 32 14.3 32 32l0 256c0 17.7-14.3 32-32 32l-48 0c-17.7 0-32-14.3-32-32L0 192c0-17.7 14.3-32 32-32l48 0zM270.6 16C297.9 16 320 38.1 320 65.4l0 4.2c0 6.8-1.3 13.6-3.8 19.9L288 160 448 160c26.5 0 48 21.5 48 48 0 19.7-11.9 36.6-28.9 44 17 7.4 28.9 24.3 28.9 44 0 23.4-16.8 42.9-39 47.1 4.4 7.3 7 15.8 7 24.9 0 22.2-15 40.8-35.4 46.3 2.2 5.5 3.4 11.5 3.4 17.7 0 26.5-21.5 48-48 48l-87.9 0c-36.3 0-71.6-12.4-99.9-35.1L184 435.2c-15.2-12.1-24-30.5-24-50l0-186.6c0-14.9 3.5-29.6 10.1-42.9L226.3 43.3C234.7 26.6 251.8 16 270.6 16z" />
									</svg>
								<?php endif; ?>
							</span>
							<span class="pulltab-feature-status-label"><?php echo esc_html( $status_label ); ?></span>
						</td>
						<th scope="row"><a href="<?php echo esc_url( settings_url( $section ) ); ?>"><?php echo esc_html( $feature[0] ); ?></a></th>
						<td><?php echo esc_html( $feature[1] ); ?></td>
					</tr>
				<?php endforeach; ?>
			</tbody>
		</table>
		<p>2段階認証・パスキーは、このプラグインには含まれていません。</p>
	</div>
	<?php
}

function storage_unavailable() {
	echo '<p>設定の保存先を利用できないため、この機能は一時停止しています。再読み込みしても解消しない場合は、専用テーブルの状態とデータベースの権限をサイト管理者に確認してください。</p>';
}

function render_page() {
	if ( is_multisite() || ! current_user_can( CAP ) ) {
		wp_die( esc_html( 'このページを表示できるのは、サイトの設定を管理できるユーザーです。' ), '', array( 'response' => 403 ) );
		return;
	}

	$states = array( 'review' => '要確認', 'unknown' => '判定できず', 'info' => '参考', 'ok' => '推奨設定' );
	$items  = checks();
	$counts = array_count_values( array_column( $items, 0 ) );
	$storage_ready = Storage\ready();
	?>
	<div class="wrap pulltab">
		<h1><?php echo esc_html( MENU ); ?></h1>
		<p class="pulltab-intro">サイトの設定や更新情報を確認し、必要な対策を選べます。このページを開くだけで、設定の変更やファイル点検は行いません。</p>
		<p>設定・点検結果の保存先：専用テーブル（<?php echo $storage_ready ? '利用可能' : '準備中、または利用できない状態'; ?>） <code>サイトの接頭辞 + pulltab_data</code></p>
		<nav class="pulltab-nav" aria-label="機能一覧">
			<ul>
				<li><a href="#pulltab-settings">基本設定</a></li>
				<li><a href="#pulltab-updates">更新情報</a></li>
				<li><a href="#pulltab-wp-login">ログイン防御</a></li>
				<li><a href="#pulltab-login-path">ログインURLの変更</a></li>
				<li><a href="#pulltab-author-privacy">数字の投稿者URLを制限</a></li>
				<li><a href="#pulltab-xmlrpc">XML-RPCの遮断</a></li>
				<li><a href="#pulltab-rest-access">REST APIの利用範囲</a></li>
				<li><a href="#pulltab-wp-file-audit">ファイル点検</a></li>
				<li><a href="#pulltab-wp-firewall">簡易リクエスト制限</a></li>
			</ul>
		</nav>
		<section id="pulltab-settings" class="pulltab-module" aria-labelledby="pulltab-settings-title">
			<h2 id="pulltab-settings-title" class="pulltab-module-title">基本設定の点検</h2>
			<p>WordPressの設定を読み取り、見直す項目があるかを表示します。設定は変更せず、結果も保存しません。</p>
			<div class="pulltab-overview">
				<h3>設定の確認結果</h3>
				<ul class="pulltab-stats">
					<?php foreach ( $states as $state => $label ) : ?>
						<li><?php echo esc_html( $label ); ?> <strong><?php echo (int) ( $counts[ $state ] ?? 0 ); ?></strong> 件</li>
					<?php endforeach; ?>
				</ul>
			</div>
			<?php foreach ( $states as $state => $label ) : ?>
				<?php foreach ( $items as $title => $row ) : ?>
					<?php if ( $row[0] !== $state ) { continue; } ?>
					<section class="pulltab-card">
						<div class="pulltab-heading">
							<h3><?php echo esc_html( $title ); ?></h3>
							<span class="pulltab-badge pulltab-<?php echo esc_attr( $state ); ?>"><?php echo esc_html( $label ); ?></span>
						</div>
						<p><strong><?php echo esc_html( $row[1] ); ?></strong></p>
						<p><?php echo esc_html( $row[2] ); ?></p>
					</section>
				<?php endforeach; ?>
			<?php endforeach; ?>
		</section>
		<section id="pulltab-updates" class="pulltab-module" aria-labelledby="pulltab-updates-title">
			<h2 id="pulltab-updates-title" class="pulltab-module-title">更新情報の確認</h2>
			<?php UpdateAudit\render(); ?>
		</section>
		<section id="pulltab-wp-login" class="pulltab-module" aria-labelledby="pulltab-login-title">
			<h2 id="pulltab-login-title" class="pulltab-module-title">ログイン防御</h2>
			<?php if ( $storage_ready ) { Login\render(); } else { storage_unavailable(); } ?>
		</section>
		<section id="pulltab-login-path" class="pulltab-module" aria-labelledby="pulltab-login-path-title">
			<h2 id="pulltab-login-path-title" class="pulltab-module-title">ログインURLの変更</h2>
			<?php if ( $storage_ready ) { LoginPath\render(); } else { storage_unavailable(); } ?>
		</section>
		<section id="pulltab-author-privacy" class="pulltab-module" aria-labelledby="pulltab-author-privacy-title">
			<h2 id="pulltab-author-privacy-title" class="pulltab-module-title">数字の投稿者URLを制限</h2>
			<?php AuthorPrivacy\render(); ?>
		</section>
		<section id="pulltab-wp-file-audit" class="pulltab-module" aria-labelledby="pulltab-file-title">
			<h2 id="pulltab-file-title" class="pulltab-module-title">ファイルの改ざん・マルウェア点検</h2>
			<?php if ( $storage_ready ) { FileAudit\render(); } else { storage_unavailable(); } ?>
		</section>
		<section id="pulltab-xmlrpc" class="pulltab-module" aria-labelledby="pulltab-xmlrpc-title">
			<h2 id="pulltab-xmlrpc-title" class="pulltab-module-title">XML-RPCの遮断</h2>
			<?php if ( $storage_ready ) { XmlRpc\render(); } else { storage_unavailable(); } ?>
		</section>
		<section id="pulltab-rest-access" class="pulltab-module" aria-labelledby="pulltab-rest-access-title">
			<h2 id="pulltab-rest-access-title" class="pulltab-module-title">REST APIの利用範囲</h2>
			<?php if ( $storage_ready ) { RestAccess\render(); } else { storage_unavailable(); } ?>
		</section>
		<section id="pulltab-wp-firewall" class="pulltab-module" aria-labelledby="pulltab-waf-title">
			<h2 id="pulltab-waf-title" class="pulltab-module-title">簡易リクエスト制限（HTTPメソッド・本文サイズ）</h2>
			<?php if ( $storage_ready ) { Firewall\render(); } else { storage_unavailable(); } ?>
		</section>
		<?php if ( $storage_ready && ! Storage\ready() ) : ?>
			<div class="notice notice-error inline"><p>保存先からデータの一部を読み取れませんでした。この画面では保護設定を確認できません。データベースの状態をサイト管理者に確認してください。</p></div>
		<?php endif; ?>
		<p class="description">点検の結果だけでサイトが安全とは判断できません。ログインや通信を制限する設定は、検証用サイトで普段の操作に影響がないか確かめてから使ってください。</p>
	</div>
	<?php
}
