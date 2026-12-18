<?php
/**
 * 手動でローカルのファイルを点検する。点検した内容は実行もコピーもしない。
 */
namespace PulltabWPSecurity\FileAudit;

use PulltabWPSecurity\Storage;

defined( 'ABSPATH' ) || exit;

const BASELINE   = 'pulltab_file_baseline';
const REPORT     = 'pulltab_file_report';
const SIGNATURES = 'pulltab_file_signatures';
const ACTION     = 'pulltab_file_audit';
const PHP_FILES  = '/\.(?:php[0-9]*|phtml|phar|inc)$/iD';

function register() {
	if ( ! is_multisite() ) {
		add_action( 'admin_post_' . ACTION, __NAMESPACE__ . '\handle' );
	}
}

/** 正規化されたローカルパスのみを許可し、パスの途中にもリンクがないことを確認する。 */
function canonical( $path ) {
	if ( ! is_string( $path ) || '' === $path || false !== strpos( $path, "\0" ) ) {
		return false;
	}
	$path = rtrim( str_replace( '\\', '/', $path ), '/' );
	if ( ! preg_match( '~^(?:[a-zA-Z]:)?/[^/]~', $path ) || preg_match( '~(?:^|/)\.{1,2}(?:/|$)~', $path ) ) {
		return false;
	}
	$actual = @realpath( $path );
	if ( false === $actual || str_replace( '\\', '/', $actual ) !== $path ) {
		return false;
	}
	for ( $part = $path; dirname( $part ) !== $part; $part = dirname( $part ) ) {
		if ( @is_link( $part ) ) {
			return false;
		}
	}
	return $path;
}

function issue( &$s, $message ) {
	$s['partial'] = true;
	$s['errors'][ $message ] = $message;
}

/** 既定の点検範囲は限定し、ディレクトリの探索と各ファイルの読み取りに上限を設ける。 */
function visit( $path, $depth, &$s ) {
	if ( $s['stop'] ) {
		return;
	}
	if ( ++$s['entries'] > 20000 || microtime( true ) > $s['deadline'] ) {
		issue( $s, '探索件数または時間の上限' );
		$s['stop'] = true;
		return;
	}
	$key = substr( $path, strlen( $s['content'] ) + 1 );
	if ( $depth > 24 || strlen( $key ) > 384 || ! preg_match( '/^[^\x00-\x1f\x7f\\\\]+$/uD', $key ) ) {
		issue( $s, '深い階層・長い名前・扱えないファイル名' );
		return;
	}
	clearstatcache( true, $path );
	$stat = @lstat( $path );
	if ( ! $stat || ( $stat['mode'] & 0170000 ) === 0120000 || @is_link( $path ) ) {
		issue( $s, 'リンクまたは参照できない項目' );
		return;
	}
	if ( ( $stat['mode'] & 0170000 ) === 0040000 ) {
		if ( isset( $s['dirs'][ $path ] ) ) {
			return;
		}
		if ( canonical( $path ) !== $path || ! ( $dir = @opendir( $path ) ) ) {
			issue( $s, '開けないフォルダー' );
			return;
		}
		$s['dirs'][ $path ] = true;
		while ( ! $s['stop'] && false !== ( $name = readdir( $dir ) ) ) {
			if ( '.' !== $name && '..' !== $name ) {
				visit( $path . '/' . $name, $depth + 1, $s );
			}
		}
		closedir( $dir );
		return;
	}
	if ( isset( $s['files'][ $key ] ) || 0 === strcasecmp( basename( $path ), 'wp-config.php' ) ||
		( ! preg_match( PHP_FILES, $key ) && ! preg_match( '/\.(?:css|m?js)$/iD', $key ) ) ) {
		return;
	}
	if ( ( $stat['mode'] & 0170000 ) !== 0100000 || $stat['nlink'] > 1 || canonical( $path ) !== $path ) {
		issue( $s, '通常の単一ファイルではない項目' );
		return;
	}
	if ( $stat['size'] < 0 || $stat['size'] > 4 * 1048576 ) {
		issue( $s, 'ファイルサイズの上限' );
		return;
	}
	if ( count( $s['files'] ) >= 3000 || $s['bytes'] + $stat['size'] > 64 * 1048576 ) {
		issue( $s, '対象ファイル数または総容量の上限' );
		$s['stop'] = true;
		return;
	}
	$s['bytes'] += $stat['size'];
	$fp = @fopen( $path, 'rb' );
	if ( ! $fp ) {
		issue( $s, '読めないファイル' );
		return;
	}
	$before = @fstat( $fp );
	$hash   = hash_init( 'sha256' );
	$ok     = $before && $stat['dev'] === $before['dev'] && $stat['ino'] === $before['ino']
		&& $stat['mode'] === $before['mode'] && $stat['size'] === $before['size']
		&& $stat['size'] === @hash_update_stream( $hash, $fp, $stat['size'] + 1 );
	$after = @fstat( $fp );
	fclose( $fp );
	clearstatcache( true, $path );
	$end = @lstat( $path );
	if ( ! $ok || ! $after || ! $end || $end['ino'] !== $before['ino'] || $end['dev'] !== $before['dev']
		|| $end['mode'] !== $before['mode'] || $before['size'] !== $after['size'] || $before['mtime'] !== $after['mtime']
		|| $before['ctime'] !== $after['ctime'] || $before['size'] !== $end['size'] || $before['mtime'] !== $end['mtime'] ) {
		issue( $s, '読み取り中の変更またはエラー' );
		return;
	}
	$s['files'][ $key ] = hash_final( $hash );
}

function collect() {
	$s = array(
		'files' => array(), 'errors' => array(), 'partial' => false, 'scope' => '', 'uploads' => '',
		'dirs' => array(), 'entries' => 0, 'bytes' => 0, 'stop' => false, 'deadline' => microtime( true ) + 6,
	);
	$site    = canonical( ABSPATH );
	$content = canonical( WP_CONTENT_DIR );
	if ( ! $site || ! $content || 0 !== strpos( $content, $site . '/' ) ) {
		issue( $s, 'コンテンツの場所が対象外' );
		return $s;
	}
	$s['content'] = $content;
	$uploads      = wp_get_upload_dir();
	$upload       = rtrim( str_replace( '\\', '/', (string) ( $uploads['basedir'] ?? '' ) ), '/' );
	$roots        = array( get_stylesheet_directory(), get_template_directory() );
	// 新規サイトではアップロード用フォルダーがないことがある。点検時には作成しない。
	if ( $upload === $content . '/uploads' && ! @file_exists( $upload ) && ! @is_link( $upload ) && @is_readable( $content ) ) {
		$s['uploads'] = 'uploads/';
	} elseif ( ! empty( $uploads['error'] ) || ! canonical( $upload ) || ! @is_dir( $upload ) || 0 !== strpos( $upload, $content . '/' ) ) {
		issue( $s, 'アップロード先が確認できないか対象外' );
	} else {
		$s['uploads'] = substr( $upload, strlen( $content ) + 1 ) . '/';
		$roots[]      = $upload;
	}
	$plugins = get_option( 'active_plugins', array() );
	if ( ! is_array( $plugins ) || count( $plugins ) > 500 ) {
		issue( $s, '有効なプラグイン一覧の取得エラーまたは上限' );
		$plugins = array();
	}
	foreach ( $plugins as $plugin ) {
		if ( ! is_string( $plugin ) || ! preg_match( '~^[^/\\\\:\x00]+(?:/[^/\\\\:\x00]+)*\.php$~iD', $plugin )
			|| preg_match( '~(?:^|/)\.{1,2}(?:/|$)~', $plugin ) ) {
			issue( $s, '対象外のプラグインパス' );
			continue;
		}
		$roots[] = WP_PLUGIN_DIR . '/' . ( false === strpos( $plugin, '/' ) ? $plugin : dirname( $plugin ) );
	}
	$roots = array_unique( $roots );
	sort( $roots, SORT_STRING );
	sort( $plugins, SORT_STRING );
	$scope_roots = array_values( array_diff( $roots, array( $upload ) ) );
	$s['scope'] = hash( 'sha256', serialize( array( 1, $content, $upload, $scope_roots, $plugins ) ) );
	foreach ( $roots as $root ) {
		$path = canonical( $root );
		if ( ! $path || 0 !== strpos( $path, $content . '/' ) ) {
			issue( $s, 'テーマ・プラグインの場所が確認できないか対象外' );
			continue;
		}
		visit( $path, 0, $s );
		if ( $s['stop'] ) {
			break;
		}
	}
	if ( microtime( true ) > $s['deadline'] ) {
		issue( $s, '時間の上限' );
	}
	unset( $s['content'], $s['dirs'], $s['deadline'] );
	ksort( $s['files'], SORT_STRING );
	return $s;
}

function record( &$r, $type, $key ) {
	if ( ++$r['counts'][ $type ] <= 10 ) {
		$r['examples'][ $type ][] = $key;
	}
}

function report( $scan, $baseline, $signatures ) {
	$types = array( 'added', 'changed', 'missing', 'upload', 'match' );
	$r = array(
		'time' => time(), 'state' => 'compared', 'total' => count( $scan['files'] ), 'errors' => array_values( $scan['errors'] ),
		'counts' => array_fill_keys( $types, 0 ), 'examples' => array_fill_keys( $types, array() ),
	);
	if ( $scan['partial'] ) {
		$r['state'] = 'partial';
	} elseif ( ! is_array( $baseline ) || ! isset( $baseline['files'], $baseline['scope'] ) || ! is_array( $baseline['files'] ) || ! empty( $baseline['partial'] ) ) {
		$r['state'] = 'no_baseline';
	} elseif ( $scan['scope'] !== $baseline['scope'] ) {
		$r['state'] = 'scope_changed';
	}
	$signatures = array_fill_keys( $signatures, true );
	foreach ( $scan['files'] as $key => $hash ) {
		if ( '' !== $scan['uploads'] && 0 === strpos( $key, $scan['uploads'] ) && preg_match( PHP_FILES, $key ) ) {
			record( $r, 'upload', $key );
		}
		if ( isset( $signatures[ $hash ] ) ) {
			record( $r, 'match', $key );
		}
		if ( 'compared' === $r['state'] ) {
			if ( ! isset( $baseline['files'][ $key ] ) ) {
				record( $r, 'added', $key );
			} elseif ( $baseline['files'][ $key ] !== $hash ) {
				record( $r, 'changed', $key );
			}
		}
	}
	if ( 'compared' === $r['state'] ) {
		foreach ( array_diff_key( $baseline['files'], $scan['files'] ) as $key => $unused ) {
			record( $r, 'missing', $key );
		}
	}
	return $r;
}

function fail( $text, $code = 400 ) {
	wp_die( esc_html( $text ), '', array( 'response' => $code ) );
}

function save( $key, $value ) {
	if ( ! Storage\put( $key, $value ) ) {
		fail( '点検データを保存できませんでした。データベースの状態を確認してから、もう一度お試しください。', 500 );
	}
}

function handle() {
	if ( is_multisite() || ! current_user_can( 'manage_options' ) ) {
		fail( 'この点検を行えるのは、サイトの設定を管理できるユーザーです。', 403 );
	}
	if ( 'POST' !== ( $_SERVER['REQUEST_METHOD'] ?? '' ) ) {
		fail( '点検画面を開き直し、画面にあるボタンから実行してください。', 405 );
	}
	check_admin_referer( ACTION );
	if ( ! Storage\ready() ) {
		fail( '点検データの保存先を利用できません。管理画面の案内に従って、データベースを確認してください。', 503 );
		return;
	}
	$op = $_POST['pulltab_operation'] ?? '';
	if ( 'signatures' === $op ) {
		$text = $_POST['pulltab_signatures'] ?? null;
		if ( ! is_string( $text ) || strlen( $text ) > 6800 ) {
			fail( '照合用の値が長すぎるか、読み取れませんでした。入力欄の書式と件数を確認してください。' );
		}
		$rows = preg_split( '/\R/', strtolower( trim( wp_unslash( $text ) ) ), -1, PREG_SPLIT_NO_EMPTY );
		if ( count( $rows ) > 100 ) {
			fail( '照合用の値は100件まで登録できます。100件以内に減らしてください。' );
		}
		foreach ( $rows as $row ) {
			if ( ! preg_match( '/^[0-9a-f]{64}$/D', $row ) ) {
				fail( 'SHA-256（半角の0〜9、a〜fで64文字）を、1行に1件ずつ入力してください。' );
			}
		}
		save( SIGNATURES, array_values( array_unique( $rows ) ) );
		if ( ! Storage\delete( REPORT ) ) {
			fail( '前回の点検結果を削除できませんでした。設定画面を開き直して、現在の結果を確認してください。', 500 );
		}
	} elseif ( 'baseline' === $op || 'scan' === $op ) {
		if ( 'baseline' === $op && '1' !== ( $_POST['pulltab_confirm'] ?? '' ) ) {
			fail( '現在のファイルを信頼できることを確かめ、確認欄にチェックしてから基準を保存してください。' );
		}
		$base = Storage\get( BASELINE, null );
		$scan = collect();
		$r    = report( $scan, $base, Storage\get( SIGNATURES, array() ) );
		if ( 'baseline' === $op ) {
			if ( $scan['partial'] || empty( $scan['files'] ) || $r['counts']['match'] ) {
				$r['state'] = 'refused';
			} else {
				$base = array( 'scope' => $scan['scope'], 'files' => $scan['files'], 'time' => time() );
				save( BASELINE, $base );
				$r['state'] = 'created';
			}
		}
		save( REPORT, $r );
	} else {
		fail( '点検の操作を確認できませんでした。点検画面を開き直し、もう一度お試しください。' );
	}
	wp_safe_redirect( \PulltabWPSecurity\settings_url( 'pulltab-wp-file-audit' ) );
	exit;
}

function form_start( $op ) {
	echo '<form action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" method="post">';
	wp_nonce_field( ACTION );
	echo '<input type="hidden" name="action" value="' . esc_attr( ACTION ) . '">';
	echo '<input type="hidden" name="pulltab_operation" value="' . esc_attr( $op ) . '">';
}

function render() {
	if ( is_multisite() || ! current_user_can( 'manage_options' ) ) {
		return;
	}
	$base = Storage\get( BASELINE, null );
	$r    = Storage\get( REPORT, null );
	$sigs = Storage\get( SIGNATURES, array() );
	?>
	<p>改ざん点検では、保存した信頼できるファイルの状態（比較基準）と現在を比べます。マルウェア点検では、不審なファイルの候補と、登録した照合用の値に一致するファイルを表示します。どちらも自動削除や修復は行いません。</p>
	<p>対象は、有効なテーマ（親・子）・プラグインとアップロード先にある、一部のコードやスタイルのファイル（PHP系、JS、MJS、CSS）です。WordPress本体、停止中のプラグイン、画像、データベースの内容は点検しません。</p>
	<p>保存した比較基準：<?php echo ! empty( $base['time'] ) ? esc_html( wp_date( 'Y-m-d H:i:s', $base['time'] ) . '（' . count( $base['files'] ) . '件）' ) : '未作成'; ?> ／ 照合用の登録値：<?php echo (int) count( $sigs ); ?> 件</p>
	<?php
	form_start( 'scan' );
	submit_button( 'ファイル点検を実行', 'primary', 'submit', false );
	echo '</form>';
	if ( is_array( $r ) ) {
		$states = array(
			'created' => '現在の状態を比較基準として保存しました。次回の点検で、追加・変更・欠落したファイルを確認できます。',
			'refused' => '基準は保存していません。点検が途中で終わった、対象ファイルがなかった、または登録した値と一致したファイルがある可能性があります。下の結果で理由を確認してください。',
			'compared' => '比較基準との照合が完了しました。差分は正規の更新でも出るため、心当たりのある変更か確認してください。',
			'no_baseline' => '比較基準がまだないため、ファイルの変化は判定していません。今回はマルウェアの候補だけを表示します。',
			'scope_changed' => '点検対象の構成が変わったため、以前の基準とは比較していません。変更に心当たりがあるか確かめ、現在の状態を信頼できると確認してから基準を作り直してください。',
			'partial' => '一部のファイルを読み取れなかったため、差分は判定していません。マルウェアの候補は、読み取れた範囲だけを表示します。',
		);
		$labels = array( 'match' => '登録したSHA-256と一致', 'upload' => 'アップロード先で見つかったPHP系ファイル', 'added' => '追加', 'changed' => '変更', 'missing' => '削除・欠落' );
		echo '<h3>直近の点検結果（' . esc_html( wp_date( 'Y-m-d H:i:s', $r['time'] ) ) . '）</h3>';
		echo '<p><strong>' . esc_html( $states[ $r['state'] ] ?? '判定保留' ) . '</strong> 読み取り：' . (int) $r['total'] . ' 件</p>';
		if ( $r['errors'] ) {
			echo '<p>点検を完了できなかった理由：' . esc_html( implode( '、', $r['errors'] ) ) . '。点検結果は一部のファイルに限られます。</p>';
		}
		foreach ( $labels as $key => $label ) {
			if ( 'compared' !== $r['state'] && ! in_array( $key, array( 'match', 'upload' ), true ) ) {
				continue;
			}
			echo '<p><strong>' . esc_html( $label ) . '：' . (int) $r['counts'][ $key ] . ' 件</strong></p>';
			if ( $r['examples'][ $key ] ) {
				echo '<ul>';
				foreach ( $r['examples'][ $key ] as $example ) {
					echo '<li><code>' . esc_html( $example ) . '</code></li>';
				}
				echo '</ul>';
			}
		}
		echo '<p class="description">ファイルの場所はコンテンツフォルダーを起点に、項目ごとに最初の10件まで表示します。差分や候補があっても感染の確定ではなく、0件でも安全とは判断できません。身に覚えのないファイルは、削除する前に配布元や信頼できるバックアップと照合してください。</p>';
	}
	?>
	<details>
		<summary>比較基準を作る・置き換える</summary>
		<p>初めて使う場合は、信頼できるバックアップや配布元と照合してから保存してください。差分が出た理由が分からないまま基準を置き換えると、不審な変更も新しい基準に含まれます。基準はこのサイトのデータベースに保存され、そのデータベース自体の改ざんは検知できません。</p>
		<?php form_start( 'baseline' ); ?>
		<p><label><input type="checkbox" name="pulltab_confirm" value="1" required>現在のファイルを信頼できると確認しました。以前の基準があれば置き換えます。</label></p>
		<?php submit_button( '現在の状態を基準として保存', 'secondary', 'submit', false ); ?>
		</form>
	</details>
	<details>
		<summary>照合用のSHA-256を登録する</summary>
		<p>SHA-256は、ファイルの内容から計算する64文字の識別値です。信頼できる情報源で確認した値を、1行に1件、最大100件登録できます。既知のマルウェアの値はプラグインに付属していません。空欄で保存すると全件を解除します。保存後に、もう一度ファイルを点検してください。</p>
		<?php form_start( 'signatures' ); ?>
		<textarea class="large-text code" name="pulltab_signatures" rows="4" maxlength="6800" aria-label="照合用SHA-256一覧"><?php echo esc_textarea( implode( "\n", $sigs ) ); ?></textarea>
		<?php submit_button( '照合用の値を保存', 'secondary', 'submit', false ); ?>
		</form>
	</details>
	<p class="description">アップロード先のPHP系ファイルは、正常な index.php なども候補に含めます。点検には時間や容量の上限があります（対象3,000件、探索20,000項目、1件4 MiB、合計64 MiB、6秒）。シンボリックリンクはたどりません。</p>
	<?php
}
