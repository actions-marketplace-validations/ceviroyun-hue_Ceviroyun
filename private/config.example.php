<?php
// Copy to config.php outside public_html; use install.php to generate a password hash instead of writing plaintext.
return [
    'scan_root' => '/home/CPANEL_USER/public_html',
    'username' => 'admin',
    'password_hash' => 'REPLACE_WITH_PASSWORD_HASH',
    'max_files' => 5000,
    'max_bytes' => 2097152,
    'seconds' => 12,
    'exclude' => ['/home/CPANEL_USER/public_html/scanner'],
];
