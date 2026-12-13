<?php
require dirname(__DIR__).'/private/src/bootstrap.php';
$root=sys_get_temp_dir().'/pss-demo-'.bin2hex(random_bytes(8));
mkdir($root,0700);
try {
    // Documentation fixtures: inert comments, valid tiny image, and ordinary text.
    $png=base64_decode('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+jR3sAAAAASUVORK5CYII=');
    $files=[
        'index.php'=>'<?php /* sample homepage */',
        'c99.php'=>'<?php /* c99shell synthetic marker */',
        'sample.png'=>$png.'<?php /* synthetic marker */',
        'error_log'=>"Example log entry\n<?php /* synthetic marker */",
        'photo.jpg'=>'Synthetic non-image test string',
        'readme.txt'=>'Documentation sample',
    ];
    foreach($files as $name=>$data) { file_put_contents($root.'/'.$name,$data); chmod($root.'/'.$name,0644); }
    $r=\PSS\Scanner::run(['scan_root'=>$root,'max_files'=>100,'max_bytes'=>2097152,'seconds'=>10]);
    unset($r['hashes'],$r['scope']);
    echo json_encode($r,JSON_PRETTY_PRINT|JSON_THROW_ON_ERROR)."\n";
} finally { foreach(glob($root.'/*') as $f) unlink($f); rmdir($root); }
