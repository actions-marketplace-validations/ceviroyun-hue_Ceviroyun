<?php
declare(strict_types=1);
if (PHP_SAPI!=='cli') { http_response_code(404); exit; }
require dirname(__DIR__).'/src/bootstrap.php';
use PSS\Advisories;
use PSS\Store;
if (($argv[1]??'')!=='refresh' || ($argv[2]??'')!=='--allow-network') {
    fwrite(STDERR,"Usage: php bin/advisories.php refresh --allow-network\nSends Composer package names and versions to OSV, downloads public CISA KEV metadata. No source or credentials are sent.\n"); exit(2);
}
function advisoryRequest(string $endpoint, ?array $payload=null): array {
    $url=match($endpoint) {
        'osv'=>'https://api.osv.dev/v1/query',
        'kev'=>'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json',
        default=>throw new RuntimeException('Invalid endpoint.')
    };
    $ch=curl_init($url);
    if (!$ch) throw new RuntimeException('Cannot initialize HTTPS.');
    $buffer='';
    curl_setopt_array($ch,[
        CURLOPT_CONNECTTIMEOUT=>5,CURLOPT_TIMEOUT=>12,CURLOPT_FOLLOWLOCATION=>false,
        CURLOPT_SSL_VERIFYPEER=>true,CURLOPT_SSL_VERIFYHOST=>2,CURLOPT_PROTOCOLS=>CURLPROTO_HTTPS,
        CURLOPT_HTTPHEADER=>['Accept: application/json','Content-Type: application/json'],
        CURLOPT_USERAGENT=>'PHP-Security-Scanner/1.2',
        CURLOPT_WRITEFUNCTION=>static function($ch,string $chunk)use(&$buffer):int{
            if (strlen($buffer)+strlen($chunk)>8388608) return 0;
            $buffer.=$chunk; return strlen($chunk);
        }
    ]);
    if ($payload!==null) curl_setopt_array($ch,[CURLOPT_POST=>true,CURLOPT_POSTFIELDS=>json_encode($payload,JSON_THROW_ON_ERROR)]);
    try {
        if (curl_exec($ch)===false || curl_getinfo($ch,CURLINFO_RESPONSE_CODE)!==200) throw new RuntimeException('Advisory HTTPS request failed.');
        $result=json_decode($buffer,true,64,JSON_THROW_ON_ERROR);
        if (!is_array($result) || array_is_list($result) && $result!==[]) throw new RuntimeException('Invalid advisory JSON.');
        return $result;
    } finally { curl_close($ch); }
}
try {
    if (!function_exists('curl_init')) throw new RuntimeException('PHP cURL required.');
    $private=dirname(__DIR__); $config=pss_config($private);
    $inventory=Advisories::inventory($config['scan_root']);
    if ($inventory===null) throw new RuntimeException('No composer.lock.');
    $store=new Store($private.'/data');
    $store->locked('advisory',static function()use($inventory,$store,$config):void{
        $deadline=microtime(true)+180;
        try { $kev=advisoryRequest('kev'); }
        catch (Throwable $e) { $kev=null; fwrite(STDERR,"CISA KEV unavailable; exploitation status unknown.\n"); }
        $cache=Advisories::collect($inventory,static function(array $q)use($deadline):array{
            if (microtime(true)>$deadline) throw new RuntimeException('Refresh time limit.');
            return advisoryRequest('osv',$q);
        },$kev);
        if ((Advisories::inventory($config['scan_root'])['hash']??null)!==$inventory['hash']) throw new RuntimeException('Lockfile changed during refresh.');
        $store->write('advisories',$cache);
        echo "Advisory refresh completed: ".count($cache['findings'])." package/record matches.\n";
    });
} catch(Throwable $e) { fwrite(STDERR,"Refresh failed. Previous cache was not replaced. Check cURL, network, lockfile and data limits.\n"); exit(1); }
