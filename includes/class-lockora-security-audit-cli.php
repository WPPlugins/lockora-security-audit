<?php
/**
 * WP-CLI commands for Lockora Security Audit.
 *
 * @package LockoraSecurityAudit
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

if ( ! defined( 'WP_CLI' ) || ! WP_CLI || ! class_exists( 'WP_CLI' ) ) {
	return;
}

/**
 * Runs Lockora security scans and prints security reports.
 */
class Lockora_Security_Audit_CLI {

	/**
	 * Runs a security scan and prints the findings.
	 *
	 * ## OPTIONS
	 *
	 * [--format=<format>]
	 * : Output format for the findings.
	 * ---
	 * default: table
	 * options:
	 *   - table
	 *   - csv
	 *   - json
	 *   - yaml
	 *   - count
	 * ---
	 *
	 * [--fields=<fields>]
	 * : Comma-separated list of finding fields to display. Available: id, group, status, severity, title, recommendation, evidence.
	 *
	 * [--strict]
	 * : Exit with a non-zero status when any check fails. Useful for CI pipelines.
	 *
	 * ## EXAMPLES
	 *
	 *     # Run a scan and show the findings table.
	 *     wp lockora scan
	 *
	 *     # Run a scan and print the full report as JSON.
	 *     wp lockora scan --format=json
	 *
	 *     # Fail a CI job when any check fails.
	 *     wp lockora scan --strict
	 *
	 * @param array $args       Positional arguments (unused).
	 * @param array $assoc_args Associative arguments.
	 */
	public function scan( $args, $assoc_args ) {
		// Progress goes to STDERR so JSON, CSV, and YAML on STDOUT stay parseable.
		$this->progress( 'Running Lockora security scan...' );

		$report = Lockora_Security_Audit_Plugin::run_locked_scan( 'cli' );

		if ( is_wp_error( $report ) ) {
			WP_CLI::error( $report->get_error_message() );
		}

		$this->render_report( $report, $assoc_args );
	}

	/**
	 * Prints the most recent scan report without running a new scan.
	 *
	 * ## OPTIONS
	 *
	 * [--format=<format>]
	 * : Output format for the findings.
	 * ---
	 * default: table
	 * options:
	 *   - table
	 *   - csv
	 *   - json
	 *   - yaml
	 *   - count
	 * ---
	 *
	 * [--fields=<fields>]
	 * : Comma-separated list of finding fields to display. Available: id, group, status, severity, title, recommendation, evidence.
	 *
	 * [--strict]
	 * : Exit with a non-zero status when the stored report contains failures.
	 *
	 * ## EXAMPLES
	 *
	 *     wp lockora report
	 *     wp lockora report --format=json
	 *
	 * @param array $args       Positional arguments (unused).
	 * @param array $assoc_args Associative arguments.
	 */
	public function report( $args, $assoc_args ) {
		$report = Lockora_Security_Audit_Plugin::get_report_for_addon();

		if ( empty( $report['findings'] ) ) {
			WP_CLI::error( 'No scan has been run yet. Run "wp lockora scan" first.' );
		}

		$this->render_report( $report, $assoc_args );
	}

	/**
	 * Writes a progress message to STDERR unless --quiet is set.
	 *
	 * @param string $message Message.
	 */
	private function progress( $message ) {
		if ( WP_CLI::get_config( 'quiet' ) ) {
			return;
		}

		fwrite( STDERR, $message . PHP_EOL ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite -- CLI progress output.
	}

	/**
	 * Renders a report in the requested format and applies --strict.
	 *
	 * @param array $report     Scan report.
	 * @param array $assoc_args Associative arguments.
	 */
	private function render_report( array $report, array $assoc_args ) {
		$format = \WP_CLI\Utils\get_flag_value( $assoc_args, 'format', 'table' );

		if ( 'json' === $format || 'yaml' === $format ) {
			WP_CLI::print_value( $report, array( 'format' => $format ) );
		} else {
			$fields = \WP_CLI\Utils\get_flag_value( $assoc_args, 'fields', 'id,group,status,severity,title,recommendation' );

			\WP_CLI\Utils\format_items( $format, $report['findings'], array_map( 'trim', explode( ',', $fields ) ) );

			if ( 'table' === $format ) {
				WP_CLI::log(
					sprintf(
						'Score: %1$d/100 (%2$d passed, %3$d warnings, %4$d failures). Scanned: %5$s UTC.',
						(int) $report['score'],
						(int) $report['counts']['pass'],
						(int) $report['counts']['warning'],
						(int) $report['counts']['fail'],
						! empty( $report['scanned_at'] ) ? gmdate( 'Y-m-d H:i', strtotime( $report['scanned_at'] ) ) : 'unknown'
					)
				);
			}
		}

		if ( \WP_CLI\Utils\get_flag_value( $assoc_args, 'strict' ) && (int) $report['counts']['fail'] > 0 ) {
			WP_CLI::error( sprintf( '%d check(s) failed.', (int) $report['counts']['fail'] ) );
		}
	}
}

WP_CLI::add_command( 'lockora', 'Lockora_Security_Audit_CLI' );
