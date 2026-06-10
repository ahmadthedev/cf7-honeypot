<?php
/**
 * Plugin Name: CF7 Honeypot Protection
 * Description: Lightweight honeypot spam protection for Contact Form 7.
 * Version: 1.0.0
 * Author: Ahmad Tahir
 * Author URI: https://ahmadthedev.com
 * License: MIT
 * License URI: https://opensource.org/licenses/MIT
 */

if (!defined('ABSPATH')) {
    exit;
}

final class ATDev_CF7_Honeypot_Protection
{
    private const OPTION_FIELD_NAME = 'atdev_cf7_honeypot_field_name';
    private const OPTION_STATS = 'atdev_cf7_honeypot_stats';
    private const MIN_SUBMIT_SECONDS = 3;
    private const CF7_PLUGIN_FILE = 'contact-form-7/wp-contact-form-7.php';

    private static $instance = null;

    public static function instance()
    {
        if (self::$instance === null) {
            self::$instance = new self();
        }

        return self::$instance;
    }

    private function __construct()
    {
        /**
         * If CF7 is not active anymore, show notice and do not run hooks.
         */
        if (!self::is_cf7_active()) {
            add_action('admin_notices', [$this, 'missing_cf7_notice']);
            return;
        }

        add_action('init', [$this, 'ensure_field_name']);
        add_action('wp_head', [$this, 'print_honeypot_css']);
        add_action('wp_dashboard_setup', [$this, 'add_dashboard_widget']);

        /**
         * Add honeypot field automatically to every CF7 form.
         */
        add_filter('wpcf7_form_elements', [$this, 'add_honeypot_field'], 20);

        /**
         * Block spam server-side before mail is sent.
         */
        add_filter('wpcf7_spam', [$this, 'detect_spam'], 20);

        /**
         * Count successful submissions for comparison with blocked spam.
         */
        add_action('wpcf7_mail_sent', [$this, 'record_successful_submission']);
    }

    public static function activate()
    {
        if (!self::is_cf7_active()) {
            deactivate_plugins(plugin_basename(__FILE__));

            wp_die(
                esc_html__('ATDev CF7 Honeypot Protection requires Contact Form 7 to be installed and activated first.', 'atdev-cf7-honeypot'),
                esc_html__('Plugin dependency missing', 'atdev-cf7-honeypot'),
                [
                    'back_link' => true,
                ]
            );
        }

        if (!get_option(self::OPTION_FIELD_NAME)) {
            add_option(self::OPTION_FIELD_NAME, self::generate_field_name());
        }

        $stats = get_option(self::OPTION_STATS, false);

        if ($stats === false) {
            add_option(self::OPTION_STATS, self::get_default_stats(), '', false);
        } else {
            update_option(self::OPTION_STATS, self::normalize_stats($stats), false);
        }
    }

    public static function is_cf7_active()
    {
        if (class_exists('WPCF7')) {
            return true;
        }

        if (!function_exists('is_plugin_active')) {
            include_once ABSPATH . 'wp-admin/includes/plugin.php';
        }

        $is_active = function_exists('is_plugin_active') && is_plugin_active(self::CF7_PLUGIN_FILE);

        $is_network_active = false;

        if (is_multisite() && function_exists('is_plugin_active_for_network')) {
            $is_network_active = is_plugin_active_for_network(self::CF7_PLUGIN_FILE);
        }

        return $is_active || $is_network_active;
    }

    public function missing_cf7_notice()
    {
        if (!current_user_can('activate_plugins')) {
            return;
        }

        ?>
        <div class="notice notice-error">
            <p>
                <strong>ATDev CF7 Honeypot Protection</strong> requires
                <strong>Contact Form 7</strong> to be installed and activated.
            </p>
        </div>
        <?php
    }

    public function ensure_field_name()
    {
        if (!get_option(self::OPTION_FIELD_NAME)) {
            update_option(self::OPTION_FIELD_NAME, self::generate_field_name());
        }

        if (get_option(self::OPTION_STATS, false) === false) {
            add_option(self::OPTION_STATS, self::get_default_stats(), '', false);
        }
    }

    private static function generate_field_name()
    {
        return 'business_website_' . strtolower(wp_generate_password(8, false, false));
    }

    private function get_field_name()
    {
        $field_name = get_option(self::OPTION_FIELD_NAME);

        if (!$field_name) {
            $field_name = self::generate_field_name();
            update_option(self::OPTION_FIELD_NAME, $field_name);
        }

        return sanitize_key($field_name);
    }

    private function get_time_field_name()
    {
        return $this->get_field_name() . '_started';
    }

    public function add_honeypot_field($content)
    {
        $field_name = $this->get_field_name();
        $time_field_name = $this->get_time_field_name();

        /**
         * Avoid duplicate injection.
         */
        if (strpos($content, 'name="' . esc_attr($field_name) . '"') !== false) {
            return $content;
        }

        $honeypot = sprintf(
            '
            <p class="atdev-cf7-honeypot-wrap" aria-hidden="true">
                <label>
                    Leave this field empty
                    <input type="text" name="%1$s" value="" tabindex="-1" autocomplete="new-password" />
                </label>
                <input type="hidden" name="%2$s" value="%3$d" />
            </p>
            ',
            esc_attr($field_name),
            esc_attr($time_field_name),
            time()
        );

        return $content . $honeypot;
    }

    public function detect_spam($spam)
    {
        /**
         * If another CF7 spam filter already marked this as spam,
         * do not override it.
         */
        if ($spam) {
            return $spam;
        }

        /**
         * Only run during CF7 submissions.
         */
        if (empty($_POST['_wpcf7'])) {
            return $spam;
        }

        $field_name = $this->get_field_name();
        $time_field_name = $this->get_time_field_name();

        $honeypot_value = isset($_POST[$field_name])
            ? trim(sanitize_text_field(wp_unslash($_POST[$field_name])))
            : '';

        /**
         * Main honeypot check:
         * Real users leave this empty.
         * Bots often fill it.
         */
        if ($honeypot_value !== '') {
            $this->add_spam_log('Honeypot field was filled.');
            $this->record_blocked_submission('honeypot_filled');
            return true;
        }

        /**
         * Speed check:
         * If submitted too quickly, likely automated.
         */
        if (isset($_POST[$time_field_name])) {
            $started_at = absint($_POST[$time_field_name]);

            if ($started_at > 0 && (time() - $started_at) < self::MIN_SUBMIT_SECONDS) {
                $this->add_spam_log('Form submitted too quickly.');
                $this->record_blocked_submission('submitted_too_quickly');
                return true;
            }
        }

        return $spam;
    }

    private static function get_default_stats()
    {
        return [
            'spam' => [
                'total' => 0,
                'honeypot_filled' => 0,
                'submitted_too_quickly' => 0,
            ],
            'success' => [
                'total' => 0,
            ],
            'last_spam_at' => '',
            'last_success_at' => '',
        ];
    }

    private static function normalize_stats($stats)
    {
        $defaults = self::get_default_stats();

        if (!is_array($stats)) {
            return $defaults;
        }

        if (!isset($stats['spam']) || !is_array($stats['spam'])) {
            $stats['spam'] = [];
        }

        if (!isset($stats['success']) || !is_array($stats['success'])) {
            $stats['success'] = [];
        }

        $stats = array_replace_recursive($defaults, $stats);

        $stats['spam']['total'] = absint($stats['spam']['total']);
        $stats['spam']['honeypot_filled'] = absint($stats['spam']['honeypot_filled']);
        $stats['spam']['submitted_too_quickly'] = absint($stats['spam']['submitted_too_quickly']);
        $stats['success']['total'] = absint($stats['success']['total']);
        $stats['last_spam_at'] = sanitize_text_field($stats['last_spam_at']);
        $stats['last_success_at'] = sanitize_text_field($stats['last_success_at']);

        return $stats;
    }

    private function get_stats()
    {
        return self::normalize_stats(get_option(self::OPTION_STATS, self::get_default_stats()));
    }

    private function update_stats($stats)
    {
        update_option(self::OPTION_STATS, self::normalize_stats($stats), false);
    }

    private function record_blocked_submission($reason)
    {
        $stats = $this->get_stats();

        $stats['spam']['total']++;

        if (isset($stats['spam'][$reason])) {
            $stats['spam'][$reason]++;
        }

        $stats['last_spam_at'] = current_time('mysql');

        $this->update_stats($stats);
    }

    public function record_successful_submission()
    {
        $stats = $this->get_stats();

        $stats['success']['total']++;
        $stats['last_success_at'] = current_time('mysql');

        $this->update_stats($stats);
    }

    public function add_dashboard_widget()
    {
        if (!current_user_can('manage_options')) {
            return;
        }

        wp_add_dashboard_widget(
            'atdev_cf7_honeypot_stats',
            esc_html__('CF7 Honeypot Stats', 'atdev-cf7-honeypot'),
            [$this, 'render_dashboard_widget']
        );
    }

    public function render_dashboard_widget()
    {
        if (!current_user_can('manage_options')) {
            return;
        }

        $stats = $this->get_stats();
        ?>
        <ul>
            <li>
                <?php esc_html_e('Blocked spam:', 'atdev-cf7-honeypot'); ?>
                <strong><?php echo esc_html(number_format_i18n($stats['spam']['total'])); ?></strong>
            </li>
            <li>
                <?php esc_html_e('Successful sends:', 'atdev-cf7-honeypot'); ?>
                <strong><?php echo esc_html(number_format_i18n($stats['success']['total'])); ?></strong>
            </li>
            <li>
                <?php esc_html_e('Filled honeypot:', 'atdev-cf7-honeypot'); ?>
                <?php echo esc_html(number_format_i18n($stats['spam']['honeypot_filled'])); ?>
            </li>
            <li>
                <?php esc_html_e('Submitted too quickly:', 'atdev-cf7-honeypot'); ?>
                <?php echo esc_html(number_format_i18n($stats['spam']['submitted_too_quickly'])); ?>
            </li>
            <li>
                <?php esc_html_e('Last spam:', 'atdev-cf7-honeypot'); ?>
                <?php echo $stats['last_spam_at'] ? esc_html($stats['last_spam_at']) : esc_html__('Never', 'atdev-cf7-honeypot'); ?>
            </li>
        </ul>
        <?php
    }

    private function add_spam_log($reason)
    {
        if (!class_exists('WPCF7_Submission')) {
            return;
        }

        $submission = WPCF7_Submission::get_instance();

        if (!$submission || !method_exists($submission, 'add_spam_log')) {
            return;
        }

        try {
            $submission->add_spam_log(
                'ATDev CF7 Honeypot Protection',
                $reason
            );
        } catch (Throwable $e) {
            // Keep submission flow safe if CF7 changes internal logging signature.
        }
    }

    public function print_honeypot_css()
    {
        ?>
        <style id="atdev-cf7-honeypot-css">
            .atdev-cf7-honeypot-wrap {
                position: absolute !important;
                left: -10000px !important;
                top: auto !important;
                width: 1px !important;
                height: 1px !important;
                overflow: hidden !important;
                opacity: 0 !important;
                pointer-events: none !important;
            }
        </style>
        <?php
    }
}

register_activation_hook(__FILE__, ['ATDev_CF7_Honeypot_Protection', 'activate']);

add_action('plugins_loaded', function () {
    ATDev_CF7_Honeypot_Protection::instance();
});
