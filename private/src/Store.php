<?php
declare(strict_types=1);
namespace PSS;

final class Store
{
    public function __construct(private string $dir)
    {
        if (!is_dir($dir) && !mkdir($dir,0700,true)) throw new \RuntimeException('Cannot create storage.');
        if (is_link($dir)) throw new \RuntimeException('Invalid storage.');
    }
    private function path(string $name): string
    {
        if (!in_array($name,['report','baseline','attempts','lock','advisories','history'],true)) throw new \InvalidArgumentException('Invalid storage key.');
        return $this->dir.'/'.$name.'.json';
    }
    public function read(string $name): ?array
    {
        $path=$this->path($name);
        if (!is_file($path)) return null;
        if (is_link($path)) throw new \RuntimeException('Invalid record.');
        $data=file_get_contents($path);
        if ($data===false) throw new \RuntimeException('Cannot read record.');
        $result=json_decode($data,true,512,JSON_THROW_ON_ERROR);
        if (!is_array($result)) throw new \RuntimeException('Invalid record.');
        return $result;
    }
    public function write(string $name,array $data): void
    {
        $tmp=tempnam($this->dir,'tmp-');
        if ($tmp===false) throw new \RuntimeException('Cannot create temporary file.');
        try {
            chmod($tmp,0600);
            $json=json_encode($data,JSON_THROW_ON_ERROR|JSON_INVALID_UTF8_SUBSTITUTE|JSON_PRETTY_PRINT|JSON_UNESCAPED_SLASHES);
            if (file_put_contents($tmp,$json)!==strlen($json) || !rename($tmp,$this->path($name))) throw new \RuntimeException('Cannot save record.');
        } finally { if (is_file($tmp)) unlink($tmp); }
    }
    public function locked(string $key,callable $fn): mixed
    {
        // Separate locks prevent simultaneous scans and lost login counter updates.
        if (!in_array($key,['scan','auth','advisory'],true)) throw new \InvalidArgumentException('Invalid lock.');
        $path=$this->dir.'/'.$key.'.lock';
        if (is_link($path)) throw new \RuntimeException('Invalid lock.');
        $handle=fopen($path,'c');
        if (!$handle) throw new \RuntimeException('Cannot lock storage.');
        chmod($path,0600);
        try {
            if (!flock($handle,LOCK_EX|LOCK_NB)) throw new \RuntimeException('Busy. Try again.');
            return $fn();
        } finally { flock($handle,LOCK_UN); fclose($handle); }
    }
}
