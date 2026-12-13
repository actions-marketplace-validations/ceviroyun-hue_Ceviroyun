<?php
declare(strict_types=1);
if (PHP_SAPI!=='cli') { http_response_code(404); exit; }
if (PHP_VERSION_ID<80100) { fwrite(STDERR,"PHP 8.1+ required.\n"); exit(1); }
if ($argc!==3) { fwrite(STDERR,"Usage: php install.php /absolute/site/root admin_name\n"); exit(1); }
$root=realpath($argv[1]); $user=$argv[2];
if (!$root || !is_dir($root) || $root===DIRECTORY_SEPARATOR || !preg_match('/^[a-zA-Z0-9_.-]{3,64}$/D',$user)) { fwrite(STDERR,"Invalid root or username.\n"); exit(1); }
$private=dirname(__DIR__); $path=$private.'/config.php';
if (file_exists($path)) { fwrite(STDERR,"Config already exists. No changes made.\n"); exit(1); }
umask(0077);
$password=bin2hex(random_bytes(18));
$config=['scan_root'=>$root,'username'=>$user,'password_hash'=>password_hash($password,PASSWORD_DEFAULT),'max_files'=>5000,'max_bytes'=>2097152,'seconds'=>12,'exclude'=>[$root.'/scanner']];
$handle=fopen($path,'x');
if (!$handle) exit(1);
$contents="<?php\nreturn ".var_export($config,true).";\n";
if (fwrite($handle,$contents)!==strlen($contents)) { fclose($handle); unlink($path); exit(1); }
fclose($handle); chmod($path,0600);
echo "Config created. Save the generated password securely; it is displayed only now.\nUsername: $user\nPassword: $password\n";
