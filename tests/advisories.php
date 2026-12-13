<?php
declare(strict_types=1);
require dirname(__DIR__).'/private/src/bootstrap.php';
use PSS\Advisories;
use PSS\Store;
$root=sys_get_temp_dir().'/pss-advisory-'.bin2hex(random_bytes(8));
mkdir($root,0700);
$n=0;
function check(string $name,bool $ok):void { global $n; if(!$ok) throw new RuntimeException($name); ++$n; echo "PASS $name\n"; }
function rejected(callable $fn):bool { try { $fn(); return false; } catch(Throwable $e) { return true; } }
try {
    check('Missing composer.lock is explicit',Advisories::cached($root,null)['status']==='no_lock');
    $lock=['packages'=>[['name'=>'example/demo','version'=>'1.2.3','extra'=>['private'=>'never transmitted']]],'packages-dev'=>[['name'=>'example/dev','version'=>'2.0.0']]];
    file_put_contents($root.'/composer.lock',json_encode($lock));
    $i=Advisories::inventory($root);
    check('Root lock packages and dev packages',count($i['packages'])===2);
    check('Missing advisory cache is explicit',Advisories::cached($root,null)['status']==='missing');
    $query=static function(array $payload):array {
        if (str_contains(json_encode($payload),'private') || count($payload)>3) throw new RuntimeException('Excess data disclosed');
        if ($payload['package']['name']!=='example/demo') return [];
        if (!isset($payload['page_token'])) return ['vulns'=>[
            ['id'=>'TEST-001','aliases'=>['CVE-2099-0001'],'summary'=>'Synthetic test advisory'],
            ['id'=>'TEST-WITHDRAWN','withdrawn'=>'2026-01-01']
        ],'next_page_token'=>'next'];
        return ['vulns'=>[['id'=>'TEST-001','aliases'=>['CVE-2099-0001']],['id'=>'TEST-002','aliases'=>['CVE-2099-0002']],['id'=>'TEST-003']]];
    };
    $kev=['vulnerabilities'=>[['cveID'=>'CVE-2099-0001']]];
    $cache=Advisories::collect($i,$query,$kev);
    check('Pagination, withdrawn advisories and duplicate handling',count($cache['findings'])===3);
    check('Known exploited alias match',$cache['findings'][0]['known_exploited']===true);
    check('Not listed is distinct',$cache['findings'][1]['known_exploited']===false);
    check('No CVE alias means unknown',$cache['findings'][2]['known_exploited']===null);
    $unknown=Advisories::collect($i,$query,null);
    check('Unavailable KEV means unknown',$unknown['kev_available']===false && $unknown['findings'][0]['known_exploited']===null);
    check('Malformed OSV response is rejected',rejected(fn()=>Advisories::collect($i,fn()=>['error'=>'fixture'],null)));
    check('Repeated pagination is rejected',rejected(fn()=>Advisories::collect($i,fn()=>['next_page_token'=>'same'],null)));
    check('Malformed KEV rejected',rejected(fn()=>Advisories::collect($i,$query,['vulnerabilities'=>[]])));
    check('Current cache status',Advisories::cached($root,$cache)['status']==='current');
    check('Stale after 24h',Advisories::cached($root,$cache,time()+86401)['status']==='stale');
    $store=new Store($root.'/private');
    $store->locked('advisory',fn()=>$store->write('advisories',$cache));
    check('Private cache storage',$store->read('advisories')['lock_hash']===$i['hash']);
    $lock['packages'][0]['version']='1.2.4';
    file_put_contents($root.'/composer.lock',json_encode($lock));
    check('Changed lock invalidates old matches',Advisories::cached($root,$cache)['status']==='changed');
    unlink($root.'/composer.lock');
    if (@symlink($root.'/private/advisories.json',$root.'/composer.lock')) {
        check('Symlink lock rejected',rejected(fn()=>Advisories::inventory($root)));
        unlink($root.'/composer.lock');
    }
} finally {
    if (is_file($root.'/composer.lock')) unlink($root.'/composer.lock');
    if (is_dir($root.'/private')) { foreach(glob($root.'/private/*') as $f) unlink($f); rmdir($root.'/private'); }
    rmdir($root);
}
echo "$n advisory checks passed (synthetic fixtures; no network)\n";
