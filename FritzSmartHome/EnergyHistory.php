<?php
declare(strict_types=1);

/** Read-only consumption calculation for a cumulative energy counter in kWh. */
final class FritzEnergyHistory
{
    private static function value($value): ?float
    {
        if (!is_numeric($value)) return null;
        $number = (float)$value;
        return is_finite($number) && $number >= 0 ? $number : null;
    }

    /** AC_GetLoggedValues returns the most recent sample first. */
    public static function consumption(callable $read, int $start, int $end, ?float $current,
        int $pageSize = 10000, int $maxPages = 6): ?float
    {
        if ($current === null || self::value($current) === null || $end < $start
            || $start <= 0 || $pageSize < 2 || $pageSize > 10000 || $maxPages < 1) return null;
        try {
            // A counter stays valid between changes; the last sample at or before
            // the period boundary is the opening reading. Never assume zero.
            $opening = $read(0, $start, 1);
            if (!is_array($opening) || count($opening) !== 1) return null;
            $row = $opening[0];
            if (!is_array($row) || !is_int($row['TimeStamp'] ?? null)
                || $row['TimeStamp'] > $start || $row['TimeStamp'] <= 0) return null;
            $baseline = self::value($row['Value'] ?? null);
            if ($baseline === null || $current < $baseline) return null;

            // Walk backward through changes to detect counter resets or corrections.
            // A reset makes the full-window total unknowable; do not invent a delta.
            // The inclusive overlap prevents silently skipping a paginated boundary.
            $newer = $current;
            $until = $end;
            for ($page = 0; $page < $maxPages; ++$page) {
                if ($until <= $start) return round($current - $baseline, 3);
                $rows = $read($start + 1, $until, $pageSize);
                if (!is_array($rows) || count($rows) > $pageSize) return null;
                $previousTime = $until;
                foreach ($rows as $sample) {
                    if (!is_array($sample) || !is_int($sample['TimeStamp'] ?? null)) return null;
                    $timestamp = $sample['TimeStamp'];
                    $older = self::value($sample['Value'] ?? null);
                    if ($timestamp <= $start || $timestamp > $previousTime || $older === null
                        || $older > $newer || $older < $baseline) return null;
                    $previousTime = $timestamp;
                    $newer = $older;
                }
                if (count($rows) < $pageSize) return round($current - $baseline, 3);
                if ($previousTime >= $until) return null; // No progress / ambiguous timestamp.
                $until = $previousTime;
            }
            // Archive read incomplete (bounded to six pages per period).
            return null;
        } catch (Throwable $e) {
            return null;
        }
    }

    /** Site-local midnight, and a rolling 30×24-hour period. */
    public static function periods(callable $read, int $now, ?float $current, DateTimeZone $timezone): array
    {
        $today = (new DateTimeImmutable('@' . $now))->setTimezone($timezone)->setTime(0, 0)->getTimestamp();
        return [
            'energyTodayKWh' => self::consumption($read, $today, $now, $current),
            'energy30DaysKWh' => self::consumption($read, $now - 30 * 86400, $now, $current)
        ];
    }
}
