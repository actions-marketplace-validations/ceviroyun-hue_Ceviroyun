<?php
declare(strict_types=1);
namespace PSS;

/** Bounded private scan summaries; never retain source, paths or matched secrets. */
final class History
{
    public const LIMIT=30;
    public static function append(?array $history,array $report,string $origin):array
    {
        if (!in_array($origin,['web','cli','monitor','baseline'],true)) throw new \InvalidArgumentException('Invalid origin.');
        $list=is_array($history['entries']??null)?array_values(array_filter($history['entries'],'is_array')):[];
        $entry=[
            'date'=>$report['date'],'version'=>$report['version'],'scope'=>$report['scope'],
            'origin'=>$origin,'complete'=>(bool)$report['complete'],'limited'=>(bool)$report['limited'],
            'scanned'=>(int)$report['scanned'],'skipped'=>(int)$report['skipped'],'errors'=>(int)$report['errors'],
            'high'=>(int)$report['severity_counts']['high'],'medium'=>(int)$report['severity_counts']['medium'],
            'total'=>(int)$report['total'],
            'changes'=>array_intersect_key($report['changes'],array_flip(['status','new','modified','removed'])),
        ];
        array_unshift($list,$entry);
        return ['schema'=>1,'entries'=>array_slice($list,0,self::LIMIT)];
    }
    public static function comparison(?array $history):?array
    {
        $items=$history['entries']??[];
        if (count($items)<2) return null;
        [$latest,$previous]=$items;
        if (!$latest['complete'] || !$previous['complete'] || $latest['limited'] || $previous['limited'] ||
            $latest['origin']==='baseline' || $previous['origin']==='baseline' ||
            $latest['scope']!==$previous['scope'] || $latest['version']!==$previous['version']) return null;
        return ['high'=>$latest['high']-$previous['high'],'total'=>$latest['total']-$previous['total']];
    }
    /** A minimal, path-free message suitable for optional cPanel cron mail. */
    public static function alert(array $report):?string
    {
        $changes=$report['changes'];
        $integrity=(int)$changes['new']+(int)$changes['modified']+(int)$changes['removed'];
        $kev=0;
        if (($report['advisories']['status']??null)==='current') {
            foreach ($report['advisories']['findings']??[] as $item)
                if (($item['known_exploited']??null)===true) ++$kev;
        }
        if (!$report['complete'] || $report['limited'] || $report['errors'] || $report['severity_counts']['high'] || $integrity || $kev) {
            return sprintf("PHP Security Scanner: review required. High indicators: %d; integrity differences: %d; known-exploited advisory matches: %d; partial/truncated: %s. Sign in to the private panel to review.\n",
                $report['severity_counts']['high'],$integrity,$kev,(!$report['complete']||$report['limited'])?'yes':'no');
        }
        return null;
    }
}
