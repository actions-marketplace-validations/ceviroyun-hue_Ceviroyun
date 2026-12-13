<?php
declare(strict_types=1);
if (PHP_SAPI!=='cli') { http_response_code(404); exit; }
require dirname(__DIR__).'/src/bootstrap.php';
try {
    $private=dirname(__DIR__);
    $config=pss_config($private);
    $config['seconds']=max(60,(int)($config['seconds']??12));
    $store=new \PSS\Store($private.'/data');
    $command=$argv[1]??'scan';
    if (!in_array($command,['scan','baseline','monitor'],true) || ($command==='baseline' && ($argv[2]??'')!=='--trusted')) throw new RuntimeException('Usage: php scan.php scan | monitor | baseline --trusted');
    $store->locked('scan',static function() use($store,$config,$command):void{
        if ($command==='baseline') {
            $report=\PSS\Scanner::run($config);
            if (!$report['complete'] || $report['limited']) throw new RuntimeException('Incomplete or truncated scan; baseline not saved.');
            $store->write('baseline',['scope'=>$report['scope'],'hashes'=>$report['hashes'],'date'=>$report['date']]);
            $report['changes']['status']='compared';
        } else $report=\PSS\Scanner::run($config,$store->read('baseline'));
        $origin=$command==='baseline'?'baseline':($command==='monitor'?'monitor':'cli');
        $store->write('history',\PSS\History::append($store->read('history'),$report,$origin));
        unset($report['hashes']);
        $report['advisories']=\PSS\Advisories::cached($config['scan_root'],$store->read('advisories'));
        $store->write('report',$report);
        if ($command==='monitor') {
            $alert=\PSS\History::alert($report);
            if ($alert!==null) echo $alert;
            return;
        }
        echo json_encode($report,JSON_PRETTY_PRINT|JSON_INVALID_UTF8_SUBSTITUTE|JSON_THROW_ON_ERROR)."\n";
    });
} catch(Throwable $e) { fwrite(STDERR,"Operation failed. Check configuration, permissions and limits.\n"); exit(1); }
