<?php
/**
 * Uninstall cleanup for Lockora Security Audit.
 *
 * Removes all plugin options, transients, scheduled events, and user meta when
 * the plugin is deleted through the WordPress admin.
 *
 * @package LockoraSecurityAudit
 */

if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) ) {
	exit;
}

/**
 * Deletes the plugin data stored for the current site.
 */
function lockora_security_audit_uninstall_site(): void {
	$options = array(
		'lockora_hardening',
		'lockora_last_scan',
		'lockora_scan_history',
		'lockora_last_ai_summary',
		'lockora_last_ai_summary_meta',
		'lockora_ai_daily_usage',
		'lockora_wordfence_api_key',
		'lockora_ai_generation_lock',
		'lockora_schedule',
		'lockora_schedule_state',
		'lockora_report_prepared_by',
		'lockora_scan_lock',
	);

	foreach ( $options as $option ) {
		delete_option( $option );
	}

	wp_clear_scheduled_hook( 'lockora_scheduled_scan' );
	wp_clear_scheduled_hook( 'lockora_background_scan' );

	delete_transient( 'lockora_background_scan_queued' );
	delete_site_transient( 'lockora_ai_generation_cooldown' );
	delete_site_transient( 'lockora_wordfence_matches' );
	delete_site_transient( 'lockora_wordfence_subset' );

	global $wpdb;

	// Per-user notice transients use dynamic keys, so remove them directly.
	$wpdb->query( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Uninstall cleanup of dynamically keyed transients.
		"DELETE FROM {$wpdb->options} WHERE option_name LIKE '\_transient\_lockora\_notice\_%' OR option_name LIKE '\_transient\_timeout\_lockora\_notice\_%'"
	);
}

if ( is_multisite() ) {
	$lockora_site_ids = get_sites(
		array(
			'fields' => 'ids',
			'number' => 0,
		)
	);

	foreach ( $lockora_site_ids as $lockora_site_id ) {
		switch_to_blog( $lockora_site_id );
		lockora_security_audit_uninstall_site();
		restore_current_blog();
	}
} else {
	lockora_security_audit_uninstall_site();
}

delete_metadata( 'user', 0, 'lockora_last_login', '', true );
