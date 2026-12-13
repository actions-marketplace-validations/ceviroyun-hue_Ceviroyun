<?php
declare(strict_types=1);
namespace PSS;

/** Text-only configuration indicators; never parses directives as executable configuration. */
final class ConfigReview
{
    public static function inspect(string $name,string $data):array
    {
        $name=strtolower($name);
        if (!in_array($name,['.htaccess','.user.ini','php.ini'],true)) return [];
        $out=[];
        if (strlen($data)>262144) {
            $data=substr($data,0,262144);
            $out[]=['id'=>'C006','severity'=>'info','category'=>'config_limit','line'=>0];
        }
        $seen=[];
        $rules=[
            'display_errors'=>'C001','display_startup_errors'=>'C001',
            'auto_prepend_file'=>'C002','auto_append_file'=>'C002',
            'allow_url_include'=>'C003','session.cookie_httponly'=>'C005','session.cookie_secure'=>'C005'
        ];
        $categories=['C001'=>'config_debug','C002'=>'config_include','C003'=>'config_remote','C004'=>'config_indexes','C005'=>'config_cookie'];
        foreach (preg_split('/\\r\\n|\\r|\\n/',$data) as $i=>$line) {
            $line=trim($line);
            if ($line==='' || $line[0]==='#' || $line[0]===';') continue;
            $id=null;
            if ($name==='.htaccess' && preg_match('/^Options\\s+(.+)$/i',$line,$m)) {
                $args=preg_split('/\\s+/',trim($m[1]));
                $args=array_map('strtolower',$args);
                if ((in_array('indexes',$args,true)||in_array('+indexes',$args,true)) && !in_array('-indexes',$args,true)) $id='C004';
            } else {
                $pattern=$name==='.htaccess'?'/^php_(?:flag|value)\\s+([a-z_.]+)\\s+(.+)$/i':'/^([a-z_.]+)\\s*=\\s*(.*)$/i';
                if (preg_match($pattern,$line,$m)) {
                    $key=strtolower($m[1]); $value=strtolower(trim(explode(';',$m[2],2)[0]," \\t\"'"));
                    $enabled=in_array($value,['1','on','yes','true','stdout','stderr'],true);
                    $disabled=in_array($value,['0','off','no','false','none',''],true);
                    $candidate=$rules[$key]??null;
                    if (($candidate==='C001'||$candidate==='C003') && $enabled) $id=$candidate;
                    if ($candidate==='C002' && !in_array($value,['','none'],true)) $id=$candidate;
                    if ($candidate==='C005' && $disabled) $id=$candidate;
                }
            }
            if ($id!==null && !isset($seen[$id])) {
                $seen[$id]=true;
                $out[]=['id'=>$id,'severity'=>$id==='C003'?'high':'medium','category'=>$categories[$id],'line'=>$i+1];
            }
        }
        return $out;
    }
}
