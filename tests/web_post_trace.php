<?php
declare(strict_types=1);

require_once __DIR__ . '/../FritzSmartHome/Webhook.php';

$logs = [];
$authenticated = true;
function IPS_LogMessage($sender, $message) { $GLOBALS['logs'][] = $sender . ' ' . $message; }
function IPS_InstanceExists($id) { return $id === 42; }
function IPS_GetInstance($id) { return ['ModuleInfo'=>['ModuleID'=>'{7C5A3841-3F7B-4D2A-9E1C-5B6D8F9A0E12}']]; }
function IPS_GetProperty($id, $name) { return $name === 'PortalEnabled' ? true : 'https://portal.example.test'; }
function IPS_GetInstanceListByModuleID($id) { return [123]; }
function IPS_GetObjectIDByIdent($ident,$parent) {
    if ($parent === 14706 && $ident === 'Device_' . substr(sha1('12345 678901'),0,16)) return 222;
    if ($parent === 222 && $ident === 'D' . substr(sha1('12345 678901'),0,12) . '_EnergyKWh') return 333;
    return false;
}
function IPS_VariableExists($id) { return $id === 333; }
function AC_GetLoggingStatus($archive,$variable) { return $archive === 123 && $variable === 333; }
function AC_GetLoggedValues($archive,$variable,$from,$to,$limit) {
    ++$GLOBALS['archiveReads'];
    $now = time();
    $today = strtotime('today');
    $rows = [
        ['TimeStamp'=>$now - 5, 'Value'=>1970.770],
        ['TimeStamp'=>$today - 60, 'Value'=>1970.759],
        ['TimeStamp'=>$now - 30*86400 - 60, 'Value'=>1969.727],
    ];
    usort($rows, static fn($a,$b) => $b['TimeStamp'] <=> $a['TimeStamp']);
    return array_slice(array_values(array_filter($rows,static fn($r) => $r['TimeStamp'] >= $from && $r['TimeStamp'] <= $to)),0,$limit);
}
$GLOBALS['archiveReads'] = 0;
function SEC_IsPortalAuthenticated($id) { return $GLOBALS['authenticated']; }

final class Harness
{
    use FritzSmartHomeWebhook;
    public int $InstanceID = 14706;
    public bool $debug = true;
    public bool $change = true;
    public bool $state = true;
    public int $commands = 0;

    private function ReadPropertyBoolean($name) { return $name === 'DebugEnabled' ? $this->debug : true; }
    private function ReadPropertyInteger($name) { return 42; }
    private function vid(string $ain, string $suffix): string { return 'D'.substr(sha1($ain),0,12).'_'.$suffix; }
    private function ReadAttributeString($name) { return 'dummy-CSRF-key'; }
    private function logDebug($message) {}
    private function credentials() { return ['host'=>'https://fritz.example.test', 'pass'=>'dummy-password']; }
    private function login($credentials) { return 'dummy-sid'; }
    private function aha($credentials, $sid, $cmd, $ain = '', $param = null) {
        if ($cmd === 'getdevicelistinfos') {
            return '<devicelist><device identifier="12345 678901"><name>Tempest</name><present>1</present><switch><state>'
                . ($this->state ? '1' : '0') . '</state></switch><powermeter><power>570</power><energy>1970771</energy></powermeter></device></devicelist>';
        }
        if ($cmd === 'setswitchoff' || $cmd === 'setswitchon') {
            ++$this->commands;
            if ($this->change) $this->state = $cmd === 'setswitchon';
            return $cmd === 'setswitchon' ? '1' : '0';
        }
        if ($cmd === 'getswitchstate') return $this->state ? '1' : '0';
        throw new RuntimeException('Unexpected mock call');
    }
    public function token(): string { return $this->webCSRF(42, (int)floor(time()/3600)); }
    public function request(array $server, string $body, array $query = []): array {
        return $this->webResponse($server, $query, $body);
    }
}

function check(bool $ok, string $message): void { if (!$ok) throw new RuntimeException($message); }
function see(string $marker): void { check(str_contains(implode("\n", $GLOBALS['logs']), $marker), 'Missing log: ' . $marker); }
function correlate(array $reply): void {
    $id = $reply['headers']['X-Fritz-Request-ID'] ?? '';
    check(preg_match('/^[0-9a-f]{16}$/', $id) === 1, 'Missing trace header');
    foreach ($GLOBALS['logs'] as $line) check(str_contains($line, 'Web POST ' . $id . ':'), 'Trace IDs differ');
}
$_COOKIE['SEC_PORTAL_V2_42'] = 'dummy-cookie';
$h = new Harness();
$server = ['REQUEST_METHOD'=>'POST','HTTP_HOST'=>'portal.example.test','HTTP_ORIGIN'=>'https://portal.example.test',
    'HTTP_SEC_FETCH_SITE'=>'same-origin','CONTENT_TYPE'=>'application/json','HTTP_X_FRITZ_CSRF'=>$h->token()];
$body = json_encode(['action'=>'switch','ain'=>'12345 678901','value'=>false], JSON_THROW_ON_ERROR);

$authenticated = false;
$r = $h->request($server, $body);
check($r['status'] === 401 && $h->commands === 0, 'Authentication rejection'); see('passkey authorization failed'); correlate($r);
$authenticated = true; $logs = [];
$r = $h->request(array_replace($server, ['HTTP_ORIGIN'=>'https://other.example.test']), $body);
check($r['status'] === 403 && $h->commands === 0, 'Origin rejection'); see('Origin header missing or mismatched'); correlate($r);
$logs = [];
$r = $h->request(array_replace($server, ['HTTP_X_FRITZ_CSRF'=>'dummy-invalid-token']), $body);
check($r['status'] === 403 && $h->commands === 0, 'CSRF rejection'); see('CSRF token mismatch or expired'); correlate($r);
check(!str_contains(implode("\n",$logs), 'dummy-invalid-token'), 'Token exposed');
$logs = [];
$r = $h->request($server, '{invalid');
check($r['status'] === 422 && $h->commands === 0, 'JSON rejection'); see('invalid JSON'); correlate($r);
$logs = [];
$r = $h->request($server, $body);
check($r['status'] === 200 && $h->commands === 1 && !$h->state, 'Verified switch-off');
see('Sending AHA setswitchoff'); see('AHA command response=0'); see('AHA getswitchstate read-back=0'); see('Switch state verified'); correlate($r);
foreach (['dummy-cookie','dummy-password','dummy-sid','dummy-CSRF-key',$server['HTTP_X_FRITZ_CSRF'],'12345 678901'] as $secret) {
    check(!str_contains(implode("\n",$logs),$secret), 'Sensitive data exposed');
}
$logs = []; $h->change = false; $h->state = true;
$r = $h->request($server, $body);
check($r['status'] === 503 && $h->commands === 2 && $h->state, 'Read-back failure');
see('AHA getswitchstate read-back=1'); see('Inventory switch state=1'); see('Switch state not confirmed'); correlate($r);
$logs = []; $h->debug = false; $h->change = true;
$r = $h->request($server, $body);
check($r['status'] === 200 && $logs === [], 'Debug disabled must not block command');
$h->debug = true;
check($GLOBALS['archiveReads'] === 0, 'POST must not read energy history');
$r = $h->request(array_replace($server, ['REQUEST_METHOD'=>'GET']), '', ['view'=>'state']);
check($r['status'] === 200 && $logs === [], 'GET must remain quiet');
$d = json_decode($r['body'],true,512,JSON_THROW_ON_ERROR)['devices'][0];
check(abs($d['powerW']-0.57)<0.000001 && abs($d['energyKWh']-1970.771)<0.000001, 'Live power and total conversion');
check(abs($d['energyTodayKWh']-0.012)<0.000001 && abs($d['energy30DaysKWh']-1.044)<0.000001,
    'Archive period readings on the state endpoint');
$archiveReadsAfterGet = $GLOBALS['archiveReads'];
// IP-Symcon's embedded web server exports headers using HTTP_* keys.
// Run full switch requests (not merely a parser unit test) against both forms.
$native = $server;
unset($native['CONTENT_TYPE']);
$valid = [
    ['HTTP_CONTENT_TYPE'=>'application/json'],
    ['HTTP_CONTENT_TYPE'=>'Application/JSON; charset=UTF-8'],
    ['CONTENT_TYPE'=>'application/json'],
    ['CONTENT_TYPE'=>'', 'HTTP_CONTENT_TYPE'=>'application/json'],
    ['CONTENT_TYPE'=>'application/json; charset=utf-8', 'HTTP_CONTENT_TYPE'=>'application/json'],
];
foreach ($valid as $headers) {
    $logs = []; $subject = new Harness();
    $r = $subject->request(array_replace($native,$headers), $body);
    check($r['status'] === 200 && $subject->commands === 1 && !$subject->state, 'JSON header variant must reach AHA');
    see('JSON content type accepted via');
    if (isset($headers['HTTP_CONTENT_TYPE'])) see('HTTP_CONTENT_TYPE');
    see('Switch state verified'); correlate($r);
}
$invalid = [
    [],
    ['CONTENT_TYPE'=>'', 'HTTP_CONTENT_TYPE'=>' '],
    ['HTTP_CONTENT_TYPE'=>'text/plain'],
    ['HTTP_CONTENT_TYPE'=>'application/jsonp'],
    ['HTTP_CONTENT_TYPE'=>'application/x-www-form-urlencoded'],
    ['CONTENT_TYPE'=>'application/json', 'HTTP_CONTENT_TYPE'=>'text/plain'],
    ['CONTENT_TYPE'=>'text/plain', 'HTTP_CONTENT_TYPE'=>'application/json'],
    ['HTTP_CONTENT_TYPE'=>['application/json']],
    ['CONTENT_TYPE'=>null, 'HTTP_CONTENT_TYPE'=>'application/json'],
    ['HTTP_CONTENT_TYPE'=>'; charset=UTF-8'],
];
foreach ($invalid as $headers) {
    $logs = []; $subject = new Harness();
    $r = $subject->request(array_replace($native,$headers), $body);
    check($r['status'] === 415 && $subject->commands === 0 && $subject->state, 'Invalid MIME type must not reach AHA');
    see('POST rejected:'); see('HTTP response 415'); correlate($r);
}

check($GLOBALS['archiveReads'] === $archiveReadsAfterGet, 'Switch POST regression: no archive reads');
echo "Web POST trace, Symcon content-type and energy state tests passed\n";
