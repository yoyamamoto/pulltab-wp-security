<?php
/**
 * WordPressが保持している更新情報を読むだけで、更新情報の取得やインストールは開始しない。
 */

namespace PulltabWPSecurity\UpdateAudit;

defined( 'ABSPATH' ) || exit;

const MAX_AGE = 86400;

/**
 * WordPressの時刻は最後に記録された確認時刻であり、確認の成功を示すものではない。
 * 更新候補の件数は、すでにキャッシュにあるデータだけを使って数える。
 */
function summarize( $cached, $core, $now, $installed_version = '' ) {
	$unknown = array( 'state' => 'unknown', 'count' => 0, 'stamp' => 0 );
	if ( ! is_object( $cached ) || ! isset( $cached->last_checked ) || ! is_int( $cached->last_checked ) ) {
		return $unknown;
	}
	$stamp = $cached->last_checked;
	if ( $stamp <= 0 || $stamp > $now || $now - $stamp > MAX_AGE ) {
		return $unknown;
	}

	$count = 0;
	if ( $core ) {
		if ( ! isset( $cached->version_checked, $cached->updates ) || $cached->version_checked !== $installed_version ||
			! is_array( $cached->updates ) || ! $cached->updates ) {
			return $unknown;
		}
		foreach ( $cached->updates as $item ) {
			if ( ! is_object( $item ) || ! isset( $item->response ) || ! is_string( $item->response ) ) {
				return $unknown;
			}
			if ( in_array( $item->response, array( 'upgrade', 'autoupdate' ), true ) ) {
				++$count;
			} elseif ( 'latest' !== $item->response ) {
				return $unknown;
			}
		}
	} else {
		if ( ! isset( $cached->response, $cached->checked ) || ! is_array( $cached->response ) || ! is_array( $cached->checked ) ) {
			return $unknown;
		}
		foreach ( $cached->response as $item ) {
			$version = is_object( $item ) ? ( $item->new_version ?? '' ) : ( is_array( $item ) ? ( $item['new_version'] ?? '' ) : '' );
			if ( ! is_string( $version ) || '' === $version ) {
				return $unknown;
			}
			++$count;
		}
	}
	return array( 'state' => $count > 0 ? 'pending' : 'none', 'count' => $count, 'stamp' => $stamp );
}

function render() {
	if ( is_multisite() || ! current_user_can( 'manage_options' ) ) {
		return;
	}
	$now     = time();
	$version = get_bloginfo( 'version' );
	$labels  = array( 'update_core' => 'WordPress本体', 'update_plugins' => 'プラグイン', 'update_themes' => 'テーマ' );
	?>
	<p>WordPressがすでに保存している更新情報を読み取り、更新の候補を表示します。このプラグインは新しい情報を取りに行ったり、更新をインストールしたりしません。</p>
	<table class="widefat striped">
		<caption class="screen-reader-text">保存済みの更新情報</caption>
		<thead><tr><th scope="col">対象</th><th scope="col">結果</th><th scope="col">WordPressの記録時刻</th></tr></thead>
		<tbody>
			<?php foreach ( $labels as $key => $label ) : ?>
				<?php
				$core = 'update_core' === $key;
				$row  = summarize( get_site_transient( $key ), $core, $now, $version );
				if ( 'pending' === $row['state'] ) {
					$message = $core ? '更新候補あり' : sprintf( '更新候補：%d件', $row['count'] );
				} elseif ( 'none' === $row['state'] ) {
					$message = '保存済み情報に更新候補なし';
				} else {
					$message = '不明（情報がない、古い、または確認できない）';
				}
				?>
				<tr>
					<th scope="row"><?php echo esc_html( $label ); ?></th>
					<td><?php echo esc_html( $message ); ?></td>
					<td><?php echo $row['stamp'] ? esc_html( wp_date( 'Y-m-d H:i', $row['stamp'] ) ) : '—'; ?></td>
				</tr>
			<?php endforeach; ?>
		</tbody>
	</table>
	<p class="description">記録から24時間を超えた情報は「不明」と表示します。記録時刻は、更新情報の取得に成功した時刻とは限りません。配布元によっては、更新情報がWordPressに載らない製品もあります。候補が表示されなくても、最新版か、安全な状態かは判断できません。「ダッシュボード → 更新」と配布元の案内を併せて確認してください。</p>
	<?php
}
