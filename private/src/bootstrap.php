<?php
declare(strict_types=1);
require_once __DIR__.'/Scanner.php';
require_once __DIR__.'/Store.php';
require_once __DIR__.'/Auth.php';
require_once __DIR__.'/Advisories.php';
require_once __DIR__.'/History.php';
require_once __DIR__.'/ConfigReview.php';

function pss_config(string $private, ?string $webroot=null): array {
    $private=realpath($private);
    if ($private===false || ($webroot && \PSS\Scanner::inside($private,$webroot))) throw new RuntimeException('Private installation must be outside document root.');
    $config=require $private.'/config.php';
    if (!is_array($config) || !is_string($config['username']??null) || !is_string($config['password_hash']??null) || !is_string($config['scan_root']??null) || !is_dir($config['scan_root']) || (password_get_info($config['password_hash'])['algo']??null)===null) throw new RuntimeException('Invalid config.');
    $config['exclude']=array_merge($config['exclude']??[],[$private]);
    return $config;
}
