<?php
declare(strict_types=1);
require_once __DIR__ . '/../FritzSmartHome/EnergyHistory.php';

function checkEnergy(bool $good, string $message): void
{
    if (!$good) throw new RuntimeException($message);
}
function historyReader(array $rows): callable
{
    usort($rows, static fn($a,$b) => $b['TimeStamp'] <=> $a['TimeStamp']);
    return static function(int $from, int $to, int $limit) use ($rows): array {
        return array_slice(array_values(array_filter($rows,
            static fn($r) => $r['TimeStamp'] >= $from && $r['TimeStamp'] <= $to)), 0, $limit);
    };
}
function sample(int $time, $value): array { return ['TimeStamp'=>$time,'Value'=>$value]; }

$tz = new DateTimeZone('Europe/Berlin');
$now = (new DateTimeImmutable('2027-01-01 21:40:00', $tz))->getTimestamp();
$midnight = (new DateTimeImmutable('2027-01-01 00:00:00', $tz))->getTimestamp();
$month = $now - 30*86400;
$read = historyReader([
    sample($month - 15, 1970.3), sample($month + 60, 1970.301),
    sample($midnight - 20, 1970.759), sample($midnight + 300, 1970.76),
    sample($now - 150, 1970.770),
]);
$periods = FritzEnergyHistory::periods($read, $now, 1970.771, $tz);
checkEnergy($periods === ['energyTodayKWh'=>0.012,'energy30DaysKWh'=>0.471], 'Lifetime baseline subtraction and both boundaries');

// No data at the 30-day boundary; today's reading is still valid.
$read = historyReader([sample($midnight - 10, 120),sample($now - 30, 120.1)]);
checkEnergy(FritzEnergyHistory::periods($read,$now,120.2,$tz) ===
    ['energyTodayKWh'=>0.2,'energy30DaysKWh'=>null], 'Independent period availability');
checkEnergy(FritzEnergyHistory::periods(historyReader([]),$now,50,$tz) ===
    ['energyTodayKWh'=>null,'energy30DaysKWh'=>null], 'No history is not zero');
checkEnergy(FritzEnergyHistory::consumption(historyReader([sample($midnight,50)]),$midnight,$now,50) === 0.0,
    'Genuine zero consumption');

$reset = historyReader([sample($midnight-5,12),sample($midnight+5,13),
    sample($midnight+25,0),sample($midnight+40,14)]);
checkEnergy(FritzEnergyHistory::consumption($reset,$midnight,$now,15) === null,
    'Detect reset even when final counter exceeds opening');
checkEnergy(FritzEnergyHistory::consumption($reset,$midnight,$now,1) === null, 'Current below opening');
checkEnergy(FritzEnergyHistory::consumption($read,$midnight,$now,null) === null, 'No current value');
checkEnergy(FritzEnergyHistory::consumption($read,$midnight,$now,-1) === null, 'Negative counter');
checkEnergy(FritzEnergyHistory::consumption(static function(){throw new RuntimeException('archive unavailable');},$midnight,$now,1) === null,
    'Failed archive is unavailable, not an exception');

// Simulate inclusive pagination using a tiny page size.
$rows = [sample($midnight-1,10)];
for ($i=1;$i<=9;$i++) $rows[] = sample($midnight+$i,10+$i/1000);
$read = historyReader($rows);
checkEnergy(FritzEnergyHistory::consumption($read,$midnight,$now,10.010,3,6) === 0.01, 'Paginated counter');
checkEnergy(FritzEnergyHistory::consumption($read,$midnight,$now,10.010,3,1) === null, 'Bounded incomplete read');
// Reset across page boundary.
$rows[5]['Value'] = 0;
checkEnergy(FritzEnergyHistory::consumption(historyReader($rows),$midnight,$now,10.010,3,6) === null, 'Paginated reset');

// Germany's 23-hour day still begins at actual local midnight, not now-minus-24h.
$dst = (new DateTimeImmutable('2026-03-29 20:00:00',$tz))->getTimestamp();
$dstStart = (new DateTimeImmutable('2026-03-29 00:00:00',$tz))->getTimestamp();
$read = historyReader([sample($dst-30*86400-1,10),sample($dstStart-10,11),sample($dstStart+10,11.1)]);
checkEnergy(FritzEnergyHistory::periods($read,$dst,11.2,$tz) ===
    ['energyTodayKWh'=>0.2,'energy30DaysKWh'=>1.2], 'DST-aware today and rolling period');
echo "Energy history tests passed\n";
