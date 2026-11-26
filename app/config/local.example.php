<?php
// Copy to local.php and set values for your XAMPP environment.
return [
    'app_env' => 'development',
    'app_url' => 'http://localhost/KeyNest',
    'db_host' => '127.0.0.1',
    'db_port' => '3306',
    'db_name' => 'keynest',
    'db_user' => 'root',
    'db_password' => '',
    // In local development, return one-time links in the UI instead of sending email.
    'dev_show_tokens' => true,
];
