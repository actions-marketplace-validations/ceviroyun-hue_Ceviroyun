<?php
declare(strict_types=1);
require dirname(__DIR__).'/private/src/bootstrap.php';
use PSS\Scanner;
use PSS\Store;
use PSS\Auth;
$root=sys_get_temp_dir().'/pss-test-'.bin2hex(random_bytes(8));
mkdir($root,0700);
$site=$root.'/site'; mkdir($site);
$testCount=0;$fail=0;$skip=0;
function check(string $name,bool $condition):void {
    global $testCount,$fail;
    ++$testCount; if(!$condition) ++$fail;
    echo ($condition?'PASS':'FAIL')." $name\n";
}
function skipped(string $name):void { global $skip; ++$skip; echo "SKIP $name\n"; }
function removeTree(string $dir):void {
    foreach(new FilesystemIterator($dir,FilesystemIterator::SKIP_DOTS) as $item) {
        if(!$item->isLink()&&$item->isDir()) removeTree($item->getPathname()); else unlink($item->getPathname());
    } rmdir($dir);
}
try {
    // These fixture strings are NEVER included or executed.
    file_put_contents($site.'/safe.php','<?php echo htmlspecialchars($name, ENT_QUOTES, "UTF-8");');
    file_put_contents($site.'/risky.php','<?php eval(base64_decode($text)); echo $_GET["x"]; $db->query("SELECT ".$_GET["id"]); include $_POST["file"]; unserialize($_GET["x"]);');
    $secret='dummy-test-secret-not-a-real-key';
    file_put_contents($site.'/.env','API_KEY="'.$secret.'"');
    $rawSecret='fixture-only-credential';
    file_put_contents($site.'/.env.local',"DB_PASSWORD=".$rawSecret."\nOTHER=ignored\n");
    file_put_contents($site.'/image.jpg','<?PHP /* fixture */');
    file_put_contents($site.'/access.php','<?php file_get_contents($_GET["file"]);');
    file_put_contents($site.'/ordinary.txt',"DB_PASSWORD=".$rawSecret."\n");
    file_put_contents($site.'/large.txt',str_repeat('a',8200));
    mkdir($site.'/vendor'); file_put_contents($site.'/vendor/no.php','<?php echo $_GET["x"];');
    mkdir($site.'/excluded'); file_put_contents($site.'/excluded/no.php','<?php echo $_GET["x"];');
    file_put_contents($root.'/outside.php','<?php echo $_GET["x"];');
    $link=@symlink($root.'/outside.php',$site.'/linked.php');
    $before=hash_file('sha256',$site.'/risky.php');
    $c=['scan_root'=>$site,'max_files'=>100,'max_bytes'=>4096,'seconds'=>10,'exclude'=>[$site.'/excluded']];
    $report=Scanner::run($c);
    $ids=array_column($report['findings'],'id');
    foreach(['M001','M004','S001','S002','S003','S004','K002','K003','M005','S006'] as $id) check('Rule '.$id,in_array($id,$ids,true));
    check('No findings in safe fixture',!in_array('safe.php',array_column(array_filter($report['findings'], static fn($f)=>$f['id']!=='P001'),'file'),true));
    check('Permission rule evaluated according to file mode',in_array('P001',$ids,true) === (bool)(fileperms($site.'/safe.php') & 0002));
    check('No source mutation',hash_file('sha256',$site.'/risky.php')===$before);
    check('Secret is not in report',!str_contains(json_encode($report),$secret) && !str_contains(json_encode($report),$rawSecret));
    check('Unquoted dotenv rule is scoped to env files',count(array_filter($report['findings'],static fn($f)=>$f['id']==='K003' && $f['file']==='.env.local' && $f['line']===1))===1 && count(array_filter($report['findings'],static fn($f)=>$f['id']==='K003'))===1);
    check('Uppercase PHP tag in image',count(array_filter($report['findings'],static fn($f)=>$f['id']==='M005' && $f['file']==='image.jpg'))===1);
    check('Directory exclusions respected',!isset($report['hashes']['vendor/no.php'],$report['hashes']['excluded/no.php']) && !isset($report['hashes']['vendor/no.php']) && !isset($report['hashes']['excluded/no.php']));
    check('Oversized files skipped',!isset($report['hashes']['large.txt']));
    if($link) check('Symlink not followed',!isset($report['hashes']['linked.php'])); else skipped('Symlink not available in runtime');
    check('Scan traversal completes',$report['complete']);
    check('Line number exists',count(array_filter($report['findings'],static fn($f)=>$f['id']==='M001' && $f['line']===1))===1);
    $base=['scope'=>$report['scope'],'hashes'=>$report['hashes']];
    file_put_contents($site.'/safe.php','<?php echo "changed";');
    file_put_contents($site.'/new.php','<?php echo "new";');
    unlink($site.'/image.jpg');
    $next=Scanner::run($c,$base);
    check('Integrity: modified',$next['changes']['modified']===1);
    check('Integrity: new',$next['changes']['new']===1);
    check('Integrity: removed',$next['changes']['removed']===1);
    $partial=Scanner::run(array_replace($c,['max_files'=>1]),$base);
    check('File limit marks partial',!$partial['complete']);
    check('Partial scan does not infer deletion',$partial['changes']['removed']===0);
    $other=Scanner::run(array_replace($c,['max_bytes'=>2048]),$base);
    check('Changed scope rejects baseline',$other['changes']['status']==='incompatible');
    check('Path boundary handles siblings',!Scanner::inside('/var/www2/a','/var/www'));
    $store=new Store($root.'/data');
    $store->write('report',['x'=>1]); check('Atomic store round-trip',$store->read('report')===['x'=>1]);
    try { $store->read('../other'); check('Store key traversal blocked',false); } catch(InvalidArgumentException) { check('Store key traversal blocked',true); }
    $auth=['username'=>'admin','password_hash'=>password_hash('correct-test-pass',PASSWORD_DEFAULT)];
    check('Correct credentials',Auth::verify($store,$auth,'admin','correct-test-pass','127.0.0.1',100));
    check('Wrong username',!Auth::verify($store,$auth,'other','correct-test-pass','127.0.0.2',100));
    for($i=0;$i<5;$i++) Auth::verify($store,$auth,'admin','wrong','127.0.0.3',100);
    check('Login rate limit',!Auth::verify($store,$auth,'admin','correct-test-pass','127.0.0.3',101));
    check('Login rate limit expires',Auth::verify($store,$auth,'admin','correct-test-pass','127.0.0.3',1001));
    check('CSRF accepts correct token',Auth::csrf('token','token'));
    check('CSRF rejects wrong token',!Auth::csrf('token','wrong'));
    check('CSRF rejects empty token',!Auth::csrf('',''));
    check('Session active',Auth::active(['auth'=>true,'last'=>100,'created'=>90],110));
    check('Session idle timeout',!Auth::active(['auth'=>true,'last'=>100,'created'=>90],1900));
    check('Session absolute timeout',!Auth::active(['auth'=>true,'last'=>28880,'created'=>90],28900));
    $lang=require dirname(__DIR__).'/private/src/lang.php';
    check('TR/EN translation key parity',array_keys($lang['tr'])===array_keys($lang['en']));
} catch(Throwable $e) { ++$fail; echo 'ERROR '.get_class($e).': '.$e->getMessage()."\n"; }
finally { removeTree($root); }
echo "PHP ".PHP_VERSION." — ".($testCount-$fail)."/$testCount checks passed, $fail failed, $skip skipped\n";
exit($fail?1:0);
