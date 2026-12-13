<?php
declare(strict_types=1);
namespace PSS;

final class Auth
{
    public static function verify(Store $store,array $config,string $user,string $password,string $ip,int $now): bool
    {
        return $store->locked('auth',static function() use ($store,$config,$user,$password,$ip,$now): bool {
            $all=$store->read('attempts')??[];
            foreach ($all as $key=>$entry) if (($entry['until']??0)<=$now) unset($all[$key]);
            $key=hash('sha256',$ip);
            $global=$all['global']??['count'=>0,'until'=>$now+900];
            $local=$all[$key]??['count'=>0,'until'=>$now+900];
            if ($global['count']>=60 || $local['count']>=5) return false;
            // Always do password verification, regardless of username.
            $valid=password_verify($password,$config['password_hash']);
            if ($valid && hash_equals($config['username'],$user)) {
                unset($all[$key]); $store->write('attempts',$all); return true;
            }
            $local['count']++; $global['count']++;
            $all[$key]=$local; $all['global']=$global;
            $store->write('attempts',$all);
            return false;
        });
    }
    public static function csrf(string $expected,string $actual): bool
    { return $expected!=='' && hash_equals($expected,$actual); }
    public static function active(array $session,int $now): bool
    { return ($session['auth']??false)===true && $now-($session['last']??0)<1800 && $now-($session['created']??0)<28800; }
}
