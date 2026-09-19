=== Lockora Security Audit ===
Contributors: cmdgw
Tags: security, hardening, vulnerability scanner, ai, site health
Requires at least: 6.0
Tested up to: 7.1
Requires PHP: 7.4
Stable tag: 0.4.3
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Lockora Security Audit checks WordPress security posture, hardening, core integrity, vulnerabilities, and optional AI reports.

== Description ==

Lockora Security Audit helps site owners and agencies review a WordPress site's security posture from the admin area.

Built and maintained by [WP Server Guard](https://wpserverguard.com/), WordPress server security and hardening specialists.

== Works well with Who Changed It? ==

Lockora finds security weaknesses. [Who Changed It? - Activity Log](https://wordpress.org/plugins/who-changed-it/) shows what changed, who changed it, and when, with severity classification, field-level diffs, and alerts. Use both together to connect a security finding to the activity that caused it.

Current prototype features include:

* Manual security scans.
* Weighted security score out of 100.
* Bounded scan history with current-versus-previous finding comparisons.
* WordPress core file integrity checks using official checksums, with CSV and TXT exports.
* Bounded wp-content anomaly scanning for executable uploads, unexpected PHP files outside standard code directories, runtime executables, and exposed backup or secret-like files, with CSV/TXT exports and clipboard copying.
* WordPress authentication key and salt checks, with explicit actions to generate missing salts or rotate the keys stored in wp-config.php.
* Must-use plugin directory presence checks.
* PHP version status using WordPress.org Serve Happy data.
* HTTPS and HTTP security header checks.
* WordPress core, plugin, and theme update posture checks.
* Administrator account posture checks for default usernames, excess admins, inactive admins, user ID 1 exposure, and an admin username/email inventory.
* Public exposure checks: debug.log and readme.html reachability, uploads directory listing, PHP execution inside uploads, and author archive user enumeration.
* SSL certificate expiry check, database table prefix check, automatic update posture check, and detection of login protection / two-factor plugins.
* Site Health integration: scan summary plus key configuration checks appear under Tools > Site Health > Status.
* WP-CLI support: `wp lockora scan` and `wp lockora report`, with `--format=json` and a `--strict` flag for CI pipelines.
* Optional known vulnerability matching with a configured Wordfence Intelligence API key.
* Optional AI client reports on WordPress 7.0+ when the site's AI Connector is configured.
* Reversible hardening toggles for XML-RPC, REST user routes, generator tag output, and basic security headers.
* A `lockora_scan_completed` action for integrations that need scan scores and finding counts.

== External Services ==

Lockora Security Audit may connect to external services only when the administrator runs a scan or generates an AI client report.

During a scan the plugin also sends HTTP requests to the site's own public URL (loopback requests) to inspect response headers, debug.log and readme.html reachability, uploads directory behavior, and author archive redirects, and it opens a TLS connection to the site's own hostname to read the SSL certificate expiry date. These requests stay within the site being scanned and send no data to third parties.

WordPress.org APIs:
* Used for WordPress core checksums, PHP version support status, and WordPress core/plugin/theme update data.
* Data sent: the site's WordPress version and locale for core checksums and PHP compatibility; WordPress itself may send installed plugin and theme slugs/versions to WordPress.org when update data is refreshed.
* WordPress.org terms: https://wordpress.org/about/terms/
* WordPress.org privacy policy: https://wordpress.org/about/privacy/

Wordfence Intelligence:
* Optional.
* Used only when a Wordfence Intelligence API key is configured and an administrator runs a scan that includes vulnerability matching.
* Used to retrieve vulnerability data and match it locally against installed WordPress core, plugin, and theme versions.
* Data sent: the configured Wordfence Intelligence API key is sent in an Authorization header when requesting the vulnerability feed. Installed software details are not sent by this plugin to the Wordfence Intelligence endpoint; matching is performed locally after the feed is retrieved.
* Wordfence Intelligence terms: https://www.wordfence.com/wordfence-intelligence-terms-and-conditions/
* Wordfence privacy policy: https://www.wordfence.com/privacy-policy/

WordPress AI Client / Connectors:
* Optional.
* Used only when the administrator clicks Generate Client Report.
* Data sent: sanitized scan findings, score, counts, and recommendations needed to generate a client-facing report. The plugin is designed not to send passwords, salts, API keys, raw logs, full user lists, or file contents.
* The configured AI provider is controlled by the site owner's WordPress Connector settings.
* Terms and privacy policy: these depend on the AI provider configured by the site owner in WordPress. Site owners should review the selected provider's terms and privacy policy before enabling AI reports.

== Installation ==

1. Upload the `lockora-security-audit` folder to `/wp-content/plugins/`.
2. Activate Lockora Security Audit from the Plugins screen.
3. Go to Tools > Lockora Security Audit.
4. Click Run Scan.

== Frequently Asked Questions ==

= Does Lockora Security Audit fix every issue automatically? =

No. It provides reversible hardening toggles for selected low-risk settings. Other findings should be reviewed by an administrator, developer, or host.

= Does Lockora Security Audit require AI? =

No. The scanner works without AI on WordPress 6.0 and newer. AI client reports are optional and require WordPress 7.0 or newer with AI Client support plus a configured AI Connector.

= Does Lockora Security Audit include a vulnerability database? =

No. It can optionally use a configured Wordfence Intelligence API key for known vulnerability matching.

= Does the wp-content scan validate every plugin and theme file? =

No. Plugin, theme, must-use plugin, and language directories contain legitimate executable files and are excluded from this anomaly pass by default. Lockora checks their update and vulnerability posture separately. The anomaly scan focuses on uploads, the wp-content root, cache and upgrade locations, backups, and secret-like files.

Developers can tune the scan with the `lockora_wp_content_allowed_files`, `lockora_wp_content_excluded_paths`, `lockora_wp_content_executable_extensions`, `lockora_wp_content_sensitive_extensions`, `lockora_wp_content_archive_extensions`, `lockora_wp_content_scan_max_files`, and `lockora_wp_content_max_reported_paths` filters. Allowed and excluded paths are relative to the wp-content directory.

= Does Lockora Security Audit send secrets to AI providers? =

The plugin is designed to send sanitized scan findings only. It does not intentionally send passwords, salts, API keys, raw logs, user lists, or file contents.

== Changelog ==

= 0.4.3 =
* Tested with WordPress 7.1.
* Fixed: an unreadable directory during the wp-content anomaly scan crashed the scan instead of reporting a warning, because the error path called a helper that does not exist.
* Fixed: findings supplied through the `lockora_vulnerability_findings` filter are now validated before they are counted, scored, stored, or displayed, so a malformed entry from another plugin can no longer break a scan.
* Fixed: core integrity and wp-content CSV exports no longer write a PHP 8.4 deprecation notice into the downloaded file.
* Fixed: the temporary PHP execution probe is now removed from the uploads directory even when the loopback request times out, and stale probes are cleared at the start of every scan so they are no longer reported as executable uploads.
* Added: vendor links in the plugin header, the plugin description, and the client report footer.

= 0.4.2 =
* Refined finding cards with stronger visual hierarchy, compact file metrics, categorized path previews, and unified file action toolbars.

= 0.4.1 =
* Added CSV and TXT exports plus clipboard copying for reported wp-content anomaly paths.

= 0.4.0 =
* Added a bounded wp-content anomaly scan for executable uploads, unexpected executables outside standard code directories, runtime executables, and backup or secret-like files.
* Added filters for wp-content allowlists, exclusions, executable and sensitive extensions, and scan/reporting limits.

= 0.3.2 =
* Moved the Who Changed It? integration action from individual finding cards to a single action at the top of Findings.

= 0.3.1 =
* Added CSV and TXT exports for WordPress core integrity results.
* Added a clipboard action for unexpected WordPress core files.
* Added guarded one-click rotation of authentication keys and salts stored directly in wp-config.php.

= 0.3.0 =
* Added bounded scan history and current-versus-previous finding comparisons.
* Added contextual links from findings to Who Changed It? or its WordPress.org listing.
* Added the `lockora_scan_completed` action for scan-result integrations.

= 0.2.2 =
* Added: style altered WordPress core files list items and heading in red color (#b32d2e) for enhanced visibility.

= 0.2.1 =
* Fixed: core integrity checks now show the full list of altered/missing/extra files through an interactive collapsible UI details panel when there are more than 5 files.
* Added: auto-trigger scan update when loading the admin dashboard after plugin upgrade, ensuring the detailed file lists are populated immediately without manual intervention.

= 0.2.0 =
* Fixed: wp-config.php can now be found one directory above the WordPress root, matching core behavior.
* Fixed: authentication salt checks now use runtime constants, so salts defined outside wp-config.php (for example Bedrock-style configs) are no longer reported as missing and can no longer receive duplicate defines.
* Fixed: generated salts can no longer be corrupted by regex replacement characters, and wp-config.php writes are now verified and rolled back if the written file does not match.
* Fixed: admin notices are stored server-side instead of being read from the URL, removing a notice spoofing vector.
* Fixed: network-activated plugins are no longer reported as inactive on multisite.
* Fixed: the inactive administrator check now uses recorded last-login times instead of short-lived session tokens, removing false positives.
* Fixed: the security header check falls back to GET when a server rejects HEAD requests, and the default fallback theme now follows WP_DEFAULT_THEME.
* Added: public exposure checks for debug.log, readme.html, uploads directory listing, PHP execution in uploads, and author enumeration.
* Added: SSL certificate expiry, database table prefix, automatic update posture, and login protection plugin checks.
* Added: Site Health integration with a scan summary and key configuration tests.
* Added: WP-CLI commands `wp lockora scan` and `wp lockora report` with JSON output and a --strict flag for CI.
* Added: uninstall cleanup that removes all plugin options, transients, and user meta on deletion.
* Hardened: AI report generation now uses a lock against concurrent requests, sanitizes finding text before prompting, and instructs the model to treat finding text as untrusted data.

= 0.1.2 =
* Lowered the required WordPress version to 6.0 for non-AI security scanning and hardening checks.
* Kept AI client reports disabled unless WordPress 7.0+ AI Client support is available.

= 0.1.1 =
* Fixed HTTP security header scanning when a server returns duplicate headers as arrays.

= 0.1.0 =
* Initial prototype with manual scans, hardening checks, core integrity checks, PHP version checks, vulnerability posture checks, optional Wordfence feed matching, and optional client-ready AI reports.
