<?php
declare(strict_types=1);
ini_set('display_errors','0');
header('Cache-Control: no-store, private');
header('X-Content-Type-Options: nosniff');
header('X-Frame-Options: DENY');
header('Referrer-Policy: no-referrer');
header("Content-Security-Policy: default-src 'none'; style-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'");
header('Permissions-Policy: camera=(), microphone=(), geolocation=()');
header('Content-Type: text/html; charset=utf-8');
if (PHP_VERSION_ID<80100) { http_response_code(503); exit('PHP 8.1+ required.'); }
$https=isset($_SERVER['HTTPS']) && !in_array(strtolower((string)$_SERVER['HTTPS']),['','off','0'],true);
$local=PHP_SAPI==='cli-server' && getenv('PSS_LOCAL_TEST')==='1' && in_array($_SERVER['REMOTE_ADDR']??'',['127.0.0.1','::1'],true);
if (!$https && !$local) { http_response_code(403); exit('HTTPS required.'); }
$private=getenv('PSS_PRIVATE_DIR') ?: dirname(__DIR__,2).'/php-security-scanner-private';
try {
    $webroot=realpath($_SERVER['DOCUMENT_ROOT']??'');
    if (!$webroot || !is_file($private.'/src/bootstrap.php') || !is_file($private.'/config.php')) throw new RuntimeException('Installation incomplete.');
    require $private.'/src/bootstrap.php';
    $config=pss_config($private,$webroot);
    $config['exclude'][]=__DIR__;
    $store=new \PSS\Store($private.'/data');
    ini_set('session.use_strict_mode','1');
    ini_set('session.use_only_cookies','1');
    $sessionDir=$private.'/data/sessions';
    if (!is_dir($sessionDir) && !mkdir($sessionDir,0700,true) && !is_dir($sessionDir)) throw new RuntimeException('Session directory unavailable.');
    if (is_link($sessionDir)) throw new RuntimeException('Invalid session path.');
    session_save_path($sessionDir);
    session_name('PSS_SESSION');
    $cookiePath=rtrim(dirname($_SERVER['SCRIPT_NAME']??'/index.php'),'/').'/';
    session_set_cookie_params(['lifetime'=>0,'path'=>$cookiePath,'secure'=>$https,'httponly'=>true,'samesite'=>'Strict']);
    if (!session_start()) throw new RuntimeException('Session unavailable.');
} catch (Throwable $e) { http_response_code(503); exit('Installation unavailable. See README for private directory configuration.'); }

use PSS\Auth;
use PSS\Advisories;
use PSS\History;
use PSS\Scanner;
function e(mixed $value):string { return htmlspecialchars((string)$value,ENT_QUOTES|ENT_SUBSTITUTE,'UTF-8'); }
function strarg(array $source,string $key):string { return is_string($source[$key]??null)?$source[$key]:''; }
function redirect():never { header('Location: ./',true,303); exit; }
$locales=require $private.'/src/lang.php';
$lang=strarg($_GET,'lang');
if (isset($locales[$lang])) $_SESSION['lang']=$lang;
$lang=$_SESSION['lang']??'tr';
if (!isset($locales[$lang])) $lang='tr';
$dict=$locales[$lang];
function t(string $key):string { global $dict; return e($dict[$key]??$key); }
$now=time();
if (!Auth::active($_SESSION,$now) && !empty($_SESSION['auth'])) {
    $_SESSION=['lang'=>$lang]; session_regenerate_id(true);
}
$_SESSION['csrf']??=bin2hex(random_bytes(32));
$auth=Auth::active($_SESSION,$now);
if ($auth) $_SESSION['last']=$now;
$error='';
if ($_SERVER['REQUEST_METHOD']==='POST') {
    if (!Auth::csrf($_SESSION['csrf'],strarg($_POST,'csrf'))) { http_response_code(403); exit('Invalid request.'); }
    $action=strarg($_POST,'action');
    try {
        if (!$auth && $action==='login') {
            $user=strarg($_POST,'username'); $password=strarg($_POST,'password');
            if (strlen($user)>64 || strlen($password)>256 || !Auth::verify($store,$config,$user,$password,$_SERVER['REMOTE_ADDR']??'unknown',$now)) {
                http_response_code(401); $error='login_error';
            } else {
                session_regenerate_id(true);
                $_SESSION=['auth'=>true,'last'=>$now,'created'=>$now,'lang'=>$lang,'csrf'=>bin2hex(random_bytes(32))];
                redirect();
            }
        } elseif ($auth && $action==='logout') {
            $_SESSION=[];
            $p=session_get_cookie_params();
            setcookie(session_name(),'',['expires'=>time()-3600,'path'=>$p['path'],'secure'=>$p['secure'],'httponly'=>true,'samesite'=>'Strict']);
            session_destroy(); redirect();
        } elseif ($auth && in_array($action,['scan','baseline','export'],true)) {
            if ($action==='export') {
                $report=$store->read('report');
                if (!$report) { http_response_code(404); exit; }
                unset($report['hashes']);
                $report['advisories']=Advisories::cached($config['scan_root'],$store->read('advisories'));
                $report['history']=$store->read('history')['entries']??[];
                header('Content-Type: application/json; charset=utf-8');
                header('Content-Disposition: attachment; filename="pss-report.json"');
                echo json_encode($report,JSON_THROW_ON_ERROR|JSON_INVALID_UTF8_SUBSTITUTE|JSON_PRETTY_PRINT); exit;
            }
            if ($action==='baseline' && strarg($_POST,'confirm')!=='yes') { $error='confirm_error'; }
            else {
                $store->locked('scan',static function()use($store,$config,$action):void {
                    // Match CLI and web scope by excluding the public directory (if configured).
                    $report=Scanner::run($config,$action==='scan'?$store->read('baseline'):null);
                    if ($action==='baseline') {
                        if (!$report['complete'] || $report['limited']) throw new RuntimeException('Partial baseline refused.');
                        $store->write('baseline',['scope'=>$report['scope'],'hashes'=>$report['hashes'],'date'=>$report['date']]);
                        $report['changes']['status']='compared';
                    }
                    $store->write('history',History::append($store->read('history'),$report,$action==='baseline'?'baseline':'web'));
                    unset($report['hashes']); $store->write('report',$report);
                });
                $_SESSION['notice']=$action==='baseline'?'baseline_saved':'scan_done'; redirect();
            }
        } else { http_response_code(403); exit('Forbidden.'); }
    } catch (Throwable $e) { http_response_code(503); $error='error'; }
} elseif ($_SERVER['REQUEST_METHOD']!=='GET') { http_response_code(405); exit; }
$notice=$_SESSION['notice']??''; unset($_SESSION['notice']);
$report=null; $baseline=null; $history=null; $historyDelta=null; $advisory=['status'=>'missing','findings'=>[]];
if ($auth) {
    try { $report=$store->read('report'); $baseline=$store->read('baseline'); $history=$store->read('history'); $historyDelta=History::comparison($history); $advisory=Advisories::cached($config['scan_root'],$store->read('advisories')); }
    catch (Throwable $e) { $error='error'; }
}
$csrf=$_SESSION['csrf'];
$filter=strarg($_GET,'severity');
if (!in_array($filter,['high','medium','info'],true)) $filter='all';
$counts=$report['severity_counts']??['high'=>0,'medium'=>0,'info'=>0];
function token():void { global $csrf; echo '<input type="hidden" name="csrf" value="'.e($csrf).'">'; }
?>
<!doctype html>
<html lang="<?=e($lang)?>"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>PHP Security Scanner</title><link rel="stylesheet" href="style.css"></head>
<body><header class="top"><div class="top-inner"><a class="brand" href="./"><span class="mark">P</span><span>PHP Security Scanner<small>v<?=e(Scanner::VERSION)?></small></span></a><nav aria-label="Language"><a href="?lang=tr" class="<?=$lang==='tr'?'current':''?>">TR</a><a href="?lang=en" class="<?=$lang==='en'?'current':''?>">EN</a><?php if($auth):?><form method="post"><?php token();?><button class="button secondary" name="action" value="logout"><?=t('signout')?></button></form><?php endif;?></nav></div></header>
<main class="<?=$auth?'container':'login-wrap'?>">
<?php if(!$auth):?>
<section class="panel login"><div class="mark large">P</div><h1><?=t('login_title')?></h1><p class="muted"><?=t('login_copy')?></p>
<?php if($error):?><p role="alert" class="alert"><?=t($error)?></p><?php endif;?>
<form method="post" class="login-form"><?php token();?><label for="username"><?=t('user')?></label><input id="username" name="username" autocomplete="username" maxlength="64" required><label for="password"><?=t('pass')?></label><input id="password" type="password" name="password" autocomplete="current-password" maxlength="256" required><button class="button primary" name="action" value="login"><?=t('signin')?></button></form></section>
<?php else:?>
<section class="intro"><div><p class="overline"><?=t('readonly')?></p><h1><?=t('dashboard')?></h1><p class="muted"><?=t('scope')?> · <code><?=e(basename($config['scan_root']))?></code></p></div><form method="post"><?php token();?><button class="button primary" name="action" value="scan"><?=t('scan')?></button></form></section>
<?php if($error):?><p role="alert" class="alert"><?=t($error)?></p><?php endif;?>
<?php if($notice):?><p role="status" class="success"><?=t($notice)?></p><?php endif;?>
<?php if(!$report):?><section class="panel empty"><h2><?=t('none')?></h2><p class="muted"><?=t('empty')?></p></section><?php else:?>
<section class="summary"><div class="metric"><span><?=t('scanned')?></span><strong><?=e($report['scanned'])?></strong><small><?=t('hashed')?>: <?=e($report['hashed'])?></small></div><div class="metric"><span><?=t('findings')?></span><strong><?=e($report['total'])?></strong><small><?=t('total')?></small></div><div class="metric"><span><?=t('high')?></span><strong class="risk-high"><?=e($counts['high'])?></strong><small><?=t('medium')?>: <?=e($counts['medium'])?></small></div><div class="metric"><span><?=t('skipped')?></span><strong><?=e($report['skipped'])?></strong><small><?=t('errors')?>: <?=e($report['errors'])?></small></div></section>
<section class="panel coverage"><div><h2><?=t('coverage')?></h2><p class="<?=$report['complete']?'good':'risk-high'?>"><?=t($report['complete']?'complete':'partial')?></p><p class="muted"><?=t('limits')?></p><?php if($report['limited']):?><p class="alert"><?=t('truncated')?></p><?php endif;?></div><div class="stamp"><span><?=t('latest')?></span><strong><?=e(str_replace('T',' ',substr($report['date'],0,19)))?> UTC</strong><span><?=t('time')?>: <?=e($report['seconds'])?> s</span><form method="post"><?php token();?><button class="button secondary" name="action" value="export"><?=t('download')?></button></form></div></section>
<?php endif;?>
<section class="panel"><h2><?=t('advisory_title')?></h2><p class="muted"><?=t('advisory_hint')?></p>
<p class="muted"><?=t('advisory_'.$advisory['status'])?></p>
<?php if(in_array($advisory['status'],['current','stale'],true)):?>
<p><?=t('advisory_updated')?>: <?=e($advisory['updated_at'])?> · <?=t('advisory_packages')?>: <?=e($advisory['packages'])?> · <?=t('findings')?>: <?=e(count($advisory['findings']))?></p>
<?php if(!$advisory['kev_available']):?><p class="muted"><?=t('advisory_kev_unavailable')?></p><?php endif;?>
<?php if($advisory['findings']):?><div class="table-wrap"><table><thead><tr><th><?=t('advisory_packages')?></th><th><?=t('advisory_id')?></th><th><?=t('advisory_kev')?></th></tr></thead><tbody>
<?php foreach($advisory['findings'] as $item):?><tr><td><code><?=e($item['package'])?> @ <?=e($item['version'])?></code></td><td><a href="https://osv.dev/vulnerability/<?=e(rawurlencode($item['id']))?>" rel="noreferrer noopener" target="_blank"><?=e($item['id'])?></a><small><?=e(implode(', ',$item['cves']))?></small><small><?=e($item['summary'])?></small></td><td><?=t($item['known_exploited']===true?'advisory_kev_yes':($item['known_exploited']===false?'advisory_kev_no':'advisory_kev_unknown'))?></td></tr><?php endforeach;?>
</tbody></table></div><?php endif;?>
<?php endif;?></section>
<section class="panel"><h2><?=t('history_title')?></h2><p class="muted"><?=t('history_hint')?></p>
<?php if($historyDelta!==null):?><p class="muted"><?=t('history_delta')?>: <?=e(sprintf('%+d',$historyDelta['total']))?> · <?=t('high')?>: <?=e(sprintf('%+d',$historyDelta['high']))?></p><?php endif;?>
<?php if(!empty($history['entries'])):?><div class="table-wrap"><table><thead><tr><th><?=t('history_date')?></th><th><?=t('history_origin')?></th><th><?=t('scanned')?></th><th><?=t('findings')?></th><th><?=t('high')?></th><th><?=t('coverage')?></th></tr></thead><tbody>
<?php foreach($history['entries'] as $entry):?><tr><td><code><?=e(substr($entry['date'],0,19))?> UTC</code></td><td><?=t('history_'.$entry['origin'])?></td><td><?=e($entry['scanned'])?></td><td><?=e($entry['total'])?></td><td><?=e($entry['high'])?></td><td><?=t($entry['complete']&&!$entry['limited']?'complete':'partial')?></td></tr><?php endforeach;?>
</tbody></table></div><?php else:?><p class="muted"><?=t('history_empty')?></p><?php endif;?></section>
<section class="panel integrity"><div><h2><?=t('integrity')?></h2><p class="muted"><?=t($baseline?'baseline_present':'baseline_absent')?></p><?php if($report):?><p><?=t('status_'.$report['changes']['status'])?></p><div class="changes"><?php foreach(['new','modified','removed'] as $key):?><div><strong><?=e($report['changes'][$key])?></strong><span><?=t($key)?></span></div><?php endforeach;?></div><?php endif;?></div><form method="post" class="baseline"><?php token();?><p class="muted"><?=t('baseline_hint')?></p><label class="check"><input type="checkbox" name="confirm" value="yes" required><?=t('confirm')?></label><button class="button secondary" name="action" value="baseline"><?=t('baseline')?></button></form></section>
<?php if($report):?><section class="panel results"><div class="section-header"><div><h2><?=t('findings')?></h2><p class="muted"><?=t('review')?></p></div><form method="get" class="filter"><label for="severity"><?=t('filter')?></label><div><select id="severity" name="severity"><?php foreach(['all','high','medium','info'] as $s):?><option value="<?=e($s)?>" <?=$filter===$s?'selected':''?>><?=t($s)?></option><?php endforeach;?></select><button class="button secondary"><?=t('apply')?></button></div></form></div><div class="table-wrap"><table><thead><tr><th><?=t('severity')?></th><th><?=t('rule')?></th><th><?=t('file')?></th></tr></thead><tbody><?php $shown=0; foreach($report['findings'] as $f): if($filter!=='all'&&$f['severity']!==$filter) continue; ++$shown;?><tr><td><span class="pill <?=e($f['severity'])?>"><?=t($f['severity'])?></span></td><td><strong><?=t($f['category'])?></strong><small><?=e($f['id'])?></small></td><td><code><?=e($f['file'])?><?=($f['line']>0?':'.e($f['line']):'')?></code></td></tr><?php endforeach;if(!$shown):?><tr><td colspan="3"><?=t('zero')?></td></tr><?php endif;?></tbody></table></div><details><summary><?=t('how')?></summary><p><?=t('guide')?></p></details></section><?php endif;?>
<p class="muted bottom"><?=t('limit_note')?></p>
<?php endif;?>
</main><footer><?=t('footer')?> · MIT</footer></body></html>
