<?php
declare(strict_types=1);
namespace PSS;

/** Optional advisory lookup for exact Composer lock versions; never runs package code. */
final class Advisories
{
    private const MAX_PACKAGES=300;
    private const MAX_LOCK=4194304;
    public static function inventory(string $root): ?array
    {
        $root=realpath($root);
        if (!$root || $root===DIRECTORY_SEPARATOR) throw new \RuntimeException('Invalid root.');
        $path=$root.'/composer.lock';
        if (is_link($path)) throw new \RuntimeException('Symlinked composer.lock refused.');
        if (!file_exists($path)) return null;
        if (!is_file($path) || realpath($path)!==$path) throw new \RuntimeException('Invalid lockfile.');
        $handle=fopen($path,'rb');
        if (!$handle) throw new \RuntimeException('Cannot open lockfile.');
        try {
            $info=fstat($handle); $actual=lstat($path);
            if (!$info || !$actual || $info['ino']!==$actual['ino'] || $info['dev']!==$actual['dev'] ||
                ($actual['mode'] & 0170000)!==0100000 || is_link($path) || realpath($path)!==$path)
                throw new \RuntimeException('Lockfile changed.');
            $raw=stream_get_contents($handle,self::MAX_LOCK+1);
        } finally { fclose($handle); }
        if ($raw===false || strlen($raw)>self::MAX_LOCK) throw new \RuntimeException('Lockfile too large or unreadable.');
        $json=json_decode($raw,true,64,JSON_THROW_ON_ERROR);
        if (!is_array($json['packages']??null) || !is_array($json['packages-dev']??[])) throw new \RuntimeException('Invalid Composer package inventory.');
        $packages=[];
        foreach (array_merge($json['packages'],$json['packages-dev']??[]) as $p) {
            $name=$p['name']??null; $version=$p['version']??null;
            if (!is_string($name) || !preg_match('~^[a-z0-9_.-]+/[a-z0-9_.-]+$~D',$name) || strlen($name)>200 ||
                !is_string($version) || !preg_match('~^[a-zA-Z0-9][a-zA-Z0-9_.+/-]{0,99}$~D',$version))
                throw new \RuntimeException('Unrecognized package or version.');
            $packages[$name.'@'.$version]=['name'=>$name,'version'=>$version];
            if (count($packages)>self::MAX_PACKAGES) throw new \RuntimeException('Too many packages.');
        }
        ksort($packages);
        return ['hash'=>hash('sha256',$raw),'packages'=>array_values($packages)];
    }

    /** Testable source adapter. Requests disclose only package name/version, never files or paths. */
    public static function collect(array $inventory, callable $query, ?array $kev): array
    {
        $known=[];
        if ($kev!==null) {
            if (!is_array($kev['vulnerabilities']??null) || count($kev['vulnerabilities'])===0) throw new \RuntimeException('Invalid KEV catalog.');
            foreach ($kev['vulnerabilities'] as $entry) {
                $id=$entry['cveID']??'';
                if (is_string($id) && preg_match('/^CVE-[0-9]{4}-[0-9]{4,}$/D',$id)) $known[$id]=true;
            }
            if (!$known) throw new \RuntimeException('Invalid KEV entries.');
        }
        $findings=[];
        $count=0;
        foreach ($inventory['packages'] as $p) {
            $token=null; $seen=[]; $pages=0;
            do {
                if (++$pages>10) throw new \RuntimeException('Advisory page limit.');
                $payload=['package'=>['ecosystem'=>'Packagist','name'=>$p['name']],'version'=>$p['version']];
                if ($token!==null) $payload['page_token']=$token;
                $result=$query($payload);
                if (!is_array($result) || array_diff(array_keys($result),['vulns','next_page_token']) || !is_array($result['vulns']??[])) throw new \RuntimeException('Invalid advisory response.');
                foreach ($result['vulns']??[] as $v) {
                    $id=$v['id']??'';
                    if (!is_string($id) || !preg_match('/^[A-Za-z0-9._-]{1,100}$/D',$id)) throw new \RuntimeException('Invalid advisory identifier.');
                    if (!empty($v['withdrawn']) || isset($seen[$id])) continue;
                    $seen[$id]=true;
                    $cves=[];
                    foreach (array_merge([$id],is_array($v['aliases']??null)?$v['aliases']:[]) as $alias)
                        if (is_string($alias) && preg_match('/^CVE-[0-9]{4}-[0-9]{4,}$/D',$alias)) $cves[$alias]=true;
                    $cves=array_keys($cves);
                    $isKnown=$kev===null || !$cves ? null : (bool)array_intersect_key(array_fill_keys($cves,true),$known);
                    $summary=is_string($v['summary']??null)?substr($v['summary'],0,400):'';
                    $findings[]=['package'=>$p['name'],'version'=>$p['version'],'id'=>$id,
                        'cves'=>$cves,'known_exploited'=>$isKnown,'summary'=>$summary];
                    if (++$count>2000) throw new \RuntimeException('Advisory limit.');
                }
                $next=$result['next_page_token']??null;
                if ($next!==null && (!is_string($next) || strlen($next)>2048 || $next===$token)) throw new \RuntimeException('Invalid pagination.');
                $token=$next?:null;
            } while ($token!==null);
        }
        return ['schema'=>1,'lock_hash'=>$inventory['hash'],'updated_at'=>gmdate('c'),'packages'=>count($inventory['packages']),
            'kev_available'=>$kev!==null,'findings'=>$findings];
    }

    public static function cached(string $root, ?array $cache, ?int $now=null): array
    {
        try { $inventory=self::inventory($root); }
        catch (\Throwable $e) { return ['status'=>'invalid','findings'=>[]]; }
        if ($inventory===null) return ['status'=>'no_lock','findings'=>[]];
        if (!$cache || ($cache['schema']??null)!==1 || !is_array($cache['findings']??null)) return ['status'=>'missing','findings'=>[]];
        if (($cache['lock_hash']??null)!==$inventory['hash']) return ['status'=>'changed','findings'=>[]];
        $updated=is_string($cache['updated_at']??null)?strtotime($cache['updated_at']):false;
        $now??=time();
        if (!$updated || $updated>$now+300) return ['status'=>'invalid','findings'=>[]];
        $cache['status']=$now-$updated>86400?'stale':'current';
        unset($cache['lock_hash']);
        return $cache;
    }
}
