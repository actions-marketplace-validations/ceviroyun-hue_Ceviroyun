<?php
declare(strict_types=1);

namespace PSS;

final class Scanner
{
    public const VERSION = '1.1.0';
    // Heuristics, not proof of exploitability. Do not include matched source in findings.
    private const RULES = [
        ['M001','high','shell','~\\b(?:eval|assert)\\s*\\(\\s*(?:base64_decode|gzinflate|gzuncompress|str_rot13)\\s*\\(~i'],
        ['M002','high','shell','~\\b(?:system|exec|shell_exec|passthru|popen|proc_open)\\s*\\(\\s*\\$_(?:GET|POST|REQUEST|COOKIE)\\b~i'],
        ['M003','high','shell','~\\beval\\s*\\(\\s*\\$_(?:GET|POST|REQUEST|COOKIE)\\b~i'],
        ['M004','medium','obfuscation','~\\b(?:base64_decode|gzinflate|gzuncompress|str_rot13)\\s*\\(~i'],
        ['S001','high','sql','~(?:->\\s*(?:query|exec)|\\bmysqli_query)\\s*\\([^;\\r\\n]{0,500}\\$_(?:GET|POST|REQUEST|COOKIE)\\b~i'],
        ['S002','medium','xss','~\\b(?:echo|print)\\s+\\$_(?:GET|POST|REQUEST|COOKIE)\\b~i'],
        ['S003','high','include','~\\b(?:require|include)(?:_once)?\\s*\\(?\\s*\\$_(?:GET|POST|REQUEST|COOKIE)\\b~i'],
        ['S004','high','deserialize','~\\bunserialize\\s*\\(\\s*\\$_(?:GET|POST|REQUEST|COOKIE)\\b~i'],
        ['S005','medium','upload','~\\bmove_uploaded_file\\s*\\([^;\\r\\n]{0,500}\\$_FILES\\b~i'],
        ['S006','high','file_access','~\\b(?:file_get_contents|file_put_contents|readfile|fopen|unlink|copy)\\s*\\(\\s*\\$_(?:GET|POST|REQUEST|COOKIE)\\b~i'],
        ['K001','high','secret','~(?:-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----|\\b(?:AKIA|ASIA)[A-Z0-9]{16}\\b|\\bgh[pousr]_[A-Za-z0-9]{30,}\\b)~'],
        ['K002','medium','secret','~\\b(?:api[_-]?key|secret[_-]?key|access[_-]?token|client[_-]?secret|db[_-]?password|password)\\b[\\x22\\x27]?\\s*(?:=>|=|:)\\s*[\\x22\\x27][^\\x22\\x27\\r\\n$]{8,}[\\x22\\x27]~i'],
    ];
    // Unquoted dotenv assignments only, to avoid flagging arbitrary text.
    private const ENV_RULE = '~^[ \\t]*(?:export[ \\t]+)?(?:[A-Z0-9]+_)*(?:PASSWORD|PASSWD|API_KEY|SECRET|SECRET_KEY|ACCESS_TOKEN|TOKEN|CLIENT_SECRET|PRIVATE_KEY)[ \\t]*=[ \\t]*[^\\s#\\x22\\x27$]{8,}[ \\t]*(?:#[^\\r\\n]*)?\\r?$~mi';
    private const PHP_EXT = ['php','php3','php4','php5','php7','php8','phtml','phar','inc'];
    private const TEXT_EXT = ['env','ini','conf','config','json','yaml','yml','js','ts','html','htm','txt','xml','sql','pem','key','log'];

    public static function inside(string $path, string $root): bool
    {
        $root = rtrim($root, DIRECTORY_SEPARATOR);
        return $path === $root || str_starts_with($path, $root . DIRECTORY_SEPARATOR);
    }

    public static function run(array $config, ?array $baseline = null): array
    {
        $root = realpath($config['scan_root']);
        if ($root === false || !is_dir($root) || $root === DIRECTORY_SEPARATOR) {
            throw new \RuntimeException('Invalid scan root.');
        }
        $exclude = array_values(array_filter(array_map('realpath', $config['exclude'] ?? [])));
        $exclude=array_values(array_unique($exclude));
        sort($exclude);
        $maxFiles = max(1, min(50000, (int)($config['max_files'] ?? 5000)));
        $maxBytes = max(1024, min(8388608, (int)($config['max_bytes'] ?? 2097152)));
        $seconds = max(1, min(300, (int)($config['seconds'] ?? 12)));
        $scope = hash('sha256', json_encode([$root,$exclude,$maxBytes], JSON_THROW_ON_ERROR));
        $start = microtime(true);
        $count = $skipped = $errors = $total = 0;
        $hashes = $findings = [];
        $severityCounts=['high'=>0,'medium'=>0,'info'=>0];
        $stopped = false;
        $limited = false;
        $add = static function (string $id,string $severity,string $category,string $file,int $line=0) use (&$findings,&$total,&$limited,&$severityCounts): void {
            ++$total; ++$severityCounts[$severity];
            if (count($findings) >= 2000) { $limited = true; return; }
            $findings[] = compact('id','severity','category','file','line');
        };
        $stack = [$root];
        while ($stack) {
            if (microtime(true)-$start >= $seconds || $count >= $maxFiles) { $stopped=true; break; }
            $path = array_pop($stack);
            if (is_link($path)) { ++$skipped; continue; }
            $resolved=realpath($path);
            if ($resolved === false || !self::inside($resolved,$root)) { ++$errors; continue; }
            foreach ($exclude as $ex) {
                if (self::inside($resolved,$ex)) { ++$skipped; continue 2; }
            }
            if (in_array(basename($path),['.git','node_modules','vendor'],true) && is_dir($path)) { ++$skipped; continue; }
            if (is_dir($path)) {
                try {
                    // Limit queued paths as well as files to keep memory bounded.
                    foreach (new \FilesystemIterator($path, \FilesystemIterator::SKIP_DOTS) as $entry) {
                        if (count($stack) >= $maxFiles*2 || microtime(true)-$start >= $seconds) { $stopped=true; break 2; }
                        $stack[]=$entry->getPathname();
                    }
                } catch (\UnexpectedValueException) { ++$errors; }
                continue;
            }
            if (!is_file($path)) { ++$skipped; continue; }
            ++$count;
            $relative=substr($resolved,strlen($root)+1);
            if (preg_match('//u',$relative)!==1) { ++$errors; continue; }
            // Names may themselves contain sensitive data; reports remain private.
            $mode=@fileperms($path);
            if ($mode!==false && ($mode & 0002)) $add('P001','medium','permissions',$relative);
            $size=@filesize($path);
            if ($size===false || !is_readable($path)) { ++$errors; continue; }
            if ($size>$maxBytes) { ++$skipped; continue; }
            $handle=@fopen($path,'rb');
            if (!$handle) { ++$errors; continue; }
            $info=fstat($handle);
            $actual=@lstat($path);
            if (!$info || !$actual || $info['ino']!==$actual['ino'] || $info['dev']!==$actual['dev'] || ($actual['mode'] & 0170000)!==0100000 || is_link($path) || realpath($path)!==$resolved) {
                fclose($handle); ++$errors; continue;
            }
            $data=stream_get_contents($handle,$maxBytes+1);
            fclose($handle);
            if ($data===false) { ++$errors; continue; }
            if (strlen($data)>$maxBytes) { ++$skipped; continue; }
            $hashes[$relative]=hash('sha256',$data);
            $ext=strtolower(pathinfo($path,PATHINFO_EXTENSION));
            $php=in_array($ext,self::PHP_EXT,true) || stripos($data,'<?php')!==false || str_contains($data,'<?=');
            if ($php && in_array($ext,['jpg','jpeg','png','gif','webp','ico'],true)) $add('M005','high','disguised',$relative);
            if (!$php && !in_array($ext,self::TEXT_EXT,true) && !in_array(strtolower(basename($path)),['.env','.htaccess'],true) && !str_starts_with(strtolower(basename($path)),'.env.')) continue;
            $basename=strtolower(basename($path));
            if ($basename==='.env' || str_starts_with($basename,'.env.')) {
                $result=preg_match(self::ENV_RULE,$data,$match,PREG_OFFSET_CAPTURE);
                if ($result===false) ++$errors;
                elseif ($result===1) $add('K003','medium','secret',$relative,substr_count(substr($data,0,$match[0][1]),"\n")+1);
            }
            foreach (self::RULES as [$id,$severity,$category,$regex]) {
                if (!$php && $id[0]!=='K') continue;
                $result=preg_match($regex,$data,$match,PREG_OFFSET_CAPTURE);
                if ($result===false) { ++$errors; continue; }
                if ($result===1) {
                    $line=substr_count(substr($data,0,$match[0][1]),"\n")+1;
                    $add($id,$severity,$category,$relative,$line);
                }
            }
        }
        ksort($hashes);
        // Excluded, oversized, symlink and nonregular files never participate.
        $complete=!$stopped && $errors===0;
        $changes=['new'=>0,'modified'=>0,'removed'=>0,'status'=>'none'];
        if ($baseline!==null) {
            if (($baseline['scope']??'')!==$scope || !is_array($baseline['hashes']??null)) {
                $changes['status']='incompatible';
            } else {
                $changes['status']=$complete?'compared':'partial';
                foreach ($hashes as $name=>$hash) {
                    if (!isset($baseline['hashes'][$name])) { ++$changes['new']; $add('I001','info','integrity_new',(string)$name); }
                    elseif (!hash_equals($baseline['hashes'][$name],$hash)) { ++$changes['modified']; $add('I002','medium','integrity_changed',(string)$name); }
                }
                // An unreadable, oversized or symlink-replaced file is not a confirmed deletion.
                if ($complete) foreach ($baseline['hashes'] as $name=>$hash) {
                    if (!isset($hashes[$name]) && !file_exists($root.DIRECTORY_SEPARATOR.$name) && !is_link($root.DIRECTORY_SEPARATOR.$name)) {
                        ++$changes['removed']; $add('I003','medium','integrity_removed',(string)$name);
                    }
                }
            }
        }
        $order=['high'=>0,'medium'=>1,'info'=>2];
        usort($findings,static fn(array $a,array $b):int=>($order[$a['severity']]<=>$order[$b['severity']]) ?: strcmp($a['file'],$b['file']));
        return ['version'=>self::VERSION,'date'=>gmdate('c'),'scope'=>$scope,'complete'=>$complete,'limited'=>$limited,'scanned'=>$count,'hashed'=>count($hashes),'skipped'=>$skipped,'errors'=>$errors,'seconds'=>round(microtime(true)-$start,2),'total'=>$total,'severity_counts'=>$severityCounts,'findings'=>$findings,'changes'=>$changes,'hashes'=>$hashes];
    }
}
