# CF7 Honeypot Protection

Lightweight server-side honeypot spam protection for Contact Form 7.

## Features

- Automatically adds a hidden honeypot field to every Contact Form 7 form.
- Blocks submissions when the honeypot field is filled.
- Blocks submissions sent too quickly after the form loads.
- Adds spam reasons to the Contact Form 7 spam log when available.
- Counts blocked spam and successful sends in a compact `wp_options` record.
- Displays stats in a lightweight WordPress Dashboard widget.
- No settings page, no frontend scripts, and no extra assets.

## Requirements

- WordPress
- Contact Form 7
- PHP 7.4 or newer recommended

## Installation

1. Upload the `cf7-honeypot` folder to `wp-content/plugins/`.
2. Make sure Contact Form 7 is installed and active.
3. Activate **CF7 Honeypot Protection** from the WordPress Plugins screen.

The plugin will not activate unless Contact Form 7 is active.

## Spam Checks

The plugin blocks a submission when:

- The hidden honeypot field contains a value.
- The form is submitted in less than 3 seconds.

Valid users do not need to do anything. The honeypot field is injected automatically and hidden with inline CSS.

## Stats

Stats are stored in the serialized WordPress option:

```text
atdev_cf7_honeypot_stats
```

The option tracks:

- Total blocked spam
- Blocks from filled honeypot field
- Blocks from quick submissions
- Total successful CF7 sends
- Last blocked spam time
- Last successful send time

Admins can view these numbers from the **CF7 Honeypot Stats** widget on the WordPress Dashboard.

## License

MIT
