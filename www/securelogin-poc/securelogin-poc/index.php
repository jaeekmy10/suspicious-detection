<?php
/* Secure Login PoC - rule-based risk scoring (3 rules, no MySQL; JSON file storage) */
session_start();
date_default_timezone_set('Asia/Kuala_Lumpur');

const USERS = ['demo' => 'Demo@123', 'iman' => 'Iman@123'];
const W_DEVICE = 20, W_FAILED = 20, W_TIME = 15;      // rule weights
const FAIL_N = 3, FAIL_WINDOW = 600;                   // R3: >=3 failed in 10 minutes
const STATE = __DIR__ . '/data/state.json';

function load() { return is_file(STATE) ? (json_decode(file_get_contents(STATE), true) ?: []) : []; }
function save($s) { file_put_contents(STATE, json_encode($s, JSON_PRETTY_PRINT), LOCK_EX); }
function h($s) { return htmlspecialchars((string)$s, ENT_QUOTES); }
function level($s) { return $s <= 20 ? 'Low' : ($s <= 40 ? 'Medium' : ($s <= 70 ? 'High' : 'Critical')); }
function deviceHash($sim) {
    if ($sim === 'new') return substr(hash('sha256', 'simulated-new-device-' . date('Ymd')), 0, 12);
    return substr(hash('sha256', ($_SERVER['HTTP_USER_AGENT'] ?? '') . ($_SERVER['HTTP_ACCEPT_LANGUAGE'] ?? '')), 0, 12);
}

$state = load();
$state += ['users' => [], 'events' => []];
$view = 'login'; $error = ''; $result = null; $notice = '';

if (isset($_GET['reset'])) { @unlink(STATE); session_destroy(); header('Location: index.php'); exit; }
if (isset($_GET['logout'])) { session_destroy(); header('Location: index.php'); exit; }

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $action = $_POST['action'] ?? 'login';

    if ($action === 'login') {
        $u = trim($_POST['username'] ?? ''); $p = $_POST['password'] ?? '';
        $now = time();
        $simTime = $_POST['sim_time'] ?? 'real';
        $simDev  = $_POST['sim_device'] ?? 'this';
        $user = $state['users'][$u] ?? ['devices' => [], 'failed' => [], 'first_done' => false];

        if (isset(USERS[$u]) && hash_equals(USERS[$u], $p)) {
            // ---- Collect login context ----
            $hour = ($simTime === 'night') ? 2 : (int)date('G', $now);
            $timeStr = ($simTime === 'night') ? '02:30 (simulated)' : date('H:i', $now);
            $dev = deviceHash($simDev);
            $recent = array_values(array_filter($user['failed'], fn($t) => $now - $t <= FAIL_WINDOW));
            $nFailed = count($recent);
            $first = !$user['first_done'];

            // ---- Apply rules ----
            $rules = [];
            if ($first) {
                $rules[] = ['R2', 'New device', 'First login: device saved as baseline', 0, false];
            } else {
                $new = !in_array($dev, $user['devices'], true);
                $rules[] = ['R2', 'New device', $new ? "Device $dev not in known devices" : "Device $dev is a known device", $new ? W_DEVICE : 0, $new];
            }
            $f = $nFailed >= FAIL_N;
            $rules[] = ['R3', 'Multiple failed attempts', "$nFailed failed attempt(s) in last 10 min (threshold " . FAIL_N . ")", $f ? W_FAILED : 0, $f];
            $night = $hour >= 0 && $hour <= 5;
            $rules[] = ['R4', 'Unusual login time', "Login time $timeStr (unusual = 00:00-05:59)", $night ? W_TIME : 0, $night];

            // ---- Calculate score and classify ----
            $score = min(100, array_sum(array_column($rules, 3)));
            $lvl = level($score);

            // ---- Update state ----
            if ($first) { $user['devices'][] = $dev; $user['first_done'] = true; }
            $user['failed'] = [];
            $state['users'][$u] = $user;
            $state['events'][] = ['t' => date('Y-m-d H:i:s', $now), 'user' => $u, 'score' => $score, 'level' => $lvl, 'device' => $dev, 'status' => 'pending'];
            save($state);

            $_SESSION['user'] = $u;
            $_SESSION['result'] = compact('rules', 'score', 'lvl', 'dev', 'timeStr', 'nFailed');
            $_SESSION['event_idx'] = count($state['events']) - 1;
            header('Location: index.php'); exit;
        } else {
            if (isset(USERS[$u])) {
                $user['failed'][] = $now;
                $user['failed'] = array_values(array_filter($user['failed'], fn($t) => $now - $t <= FAIL_WINDOW));
                $state['users'][$u] = $user;
                $state['events'][] = ['t' => date('Y-m-d H:i:s', $now), 'user' => $u, 'score' => '-', 'level' => 'Failed login', 'device' => '-', 'status' => '-'];
                save($state);
                $n = count($user['failed']);
                $error = "Invalid username or password. Failed attempts (last 10 min): $n";
            } else {
                $error = 'Invalid username or password.';
            }
        }
    }

    if ($action === 'confirm' && isset($_SESSION['result'])) {
        $idx = $_SESSION['event_idx']; $u = $_SESSION['user']; $dev = $_SESSION['result']['dev'];
        if (($_POST['answer'] ?? '') === 'yes') {
            if (!in_array($dev, $state['users'][$u]['devices'], true)) $state['users'][$u]['devices'][] = $dev;
            $state['events'][$idx]['status'] = 'Confirmed by user (device marked known)';
            $_SESSION['notice'] = 'Thank you. This device is now saved as a known device.';
        } else {
            $state['events'][$idx]['status'] = 'Reported as not me (sessions ended, password change required)';
            save($state); session_destroy();
            session_start(); $_SESSION['flash'] = 'Login reported as suspicious. Other sessions ended; please change your password.';
            header('Location: index.php'); exit;
        }
        save($state); header('Location: index.php'); exit;
    }
}

if (isset($_SESSION['user'], $_SESSION['result'])) { $view = 'result'; $result = $_SESSION['result']; $notice = $_SESSION['notice'] ?? ''; }
$flash = $_SESSION['flash'] ?? ''; unset($_SESSION['flash']);
$events = array_slice(array_reverse($state['events']), 0, 8);
?>
<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>Secure Login PoC</title>
<meta name="viewport" content="width=device-width,initial-scale=1">
<style>
*{box-sizing:border-box}body{font-family:Segoe UI,Arial,sans-serif;background:#f3f5f9;margin:0;color:#1d2433}
.wrap{max-width:860px;margin:30px auto;padding:0 16px}h1{font-size:20px;margin:0 0 4px}.sub{color:#5b6477;font-size:13px;margin-bottom:18px}
.card{background:#fff;border:1px solid #dde2ec;border-radius:10px;padding:20px;margin-bottom:16px}
label{display:block;font-size:13px;margin:10px 0 4px;font-weight:600}input,select{width:100%;padding:9px;border:1px solid #c5ccdb;border-radius:6px;font-size:14px}
button{background:#2f5fd0;color:#fff;border:0;border-radius:6px;padding:10px 18px;font-size:14px;cursor:pointer;margin-top:14px}button.red{background:#c0392b}button.grey{background:#6b7385}
.err{background:#fdecea;color:#a12618;padding:10px;border-radius:6px;margin-bottom:10px;font-size:14px}.ok{background:#e8f5e9;color:#1e6b2a;padding:10px;border-radius:6px;margin-bottom:10px;font-size:14px}
.demo{border:1px dashed #b58900;background:#fffbea}.demo b{color:#8a6500}
table{width:100%;border-collapse:collapse;font-size:13.5px}th,td{padding:8px;border-bottom:1px solid #e6e9f0;text-align:left}th{background:#f6f8fc}
.pts{font-weight:700}.trig{color:#b03a2e}.total{font-size:15px;font-weight:700}
.badge{display:inline-block;padding:4px 12px;border-radius:14px;color:#fff;font-weight:700}.Low{background:#2e9d57}.Medium{background:#d9a100}.High{background:#e0701b}.Critical{background:#c0392b}
.row{display:flex;gap:12px}.row>div{flex:1}.small{font-size:12px;color:#6b7385}a{color:#2f5fd0}
</style></head><body><div class="wrap">
<h1>Secure Login System - Proof of Concept</h1>
<div class="sub">Rule-based risk scoring | 3 rules: R2 New device (+20), R3 Failed attempts (+20), R4 Login time (+15)</div>

<?php if ($view === 'login'): ?>
<div class="card">
  <?php if ($flash): ?><div class="err"><?= h($flash) ?></div><?php endif; ?>
  <?php if ($error): ?><div class="err"><?= h($error) ?></div><?php endif; ?>
  <form method="post"><input type="hidden" name="action" value="login">
    <label>Username</label><input name="username" value="demo" autocomplete="off">
    <label>Password</label><input type="password" name="password">
    <div class="demo card" style="margin-top:16px;padding:14px">
      <b>DEMO MODE</b> <span class="small">(lets you show scenarios without waiting until 2 AM or owning a second laptop)</span>
      <div class="row">
        <div><label>Device</label><select name="sim_device"><option value="this">This device (real)</option><option value="new">Simulate new device</option></select></div>
        <div><label>Login time</label><select name="sim_time"><option value="real">Real server time</option><option value="night">Simulate 02:30 (night)</option></select></div>
      </div>
      <div class="small" style="margin-top:8px">Failed attempts are real: enter a wrong password 3 times, then log in correctly.</div>
    </div>
    <button>Login</button> <a class="small" href="?reset=1" onclick="return confirm('Reset all demo data?')">Reset demo data</a>
  </form>
  <div class="small" style="margin-top:10px">Test accounts: demo / Demo@123 &nbsp;|&nbsp; iman / Iman@123</div>
</div>

<?php else: $r = $result; ?>
<div class="card">
  <?php if ($notice): ?><div class="ok"><?= h($notice) ?></div><?php endif; ?>
  <div style="display:flex;justify-content:space-between;align-items:center">
    <div><b>Login successful</b> - user: <?= h($_SESSION['user']) ?></div><a href="?logout=1">Logout</a>
  </div>
  <h3>Risk score calculation</h3>
  <table><tr><th>Rule</th><th>Name</th><th>Detail</th><th>Points</th></tr>
  <?php foreach ($r['rules'] as $x): ?>
    <tr><td><?= h($x[0]) ?></td><td><?= h($x[1]) ?></td><td><?= h($x[2]) ?></td>
    <td class="pts <?= $x[4] ? 'trig' : '' ?>"><?= $x[4] ? '+' : '' ?><?= (int)$x[3] ?></td></tr>
  <?php endforeach; ?>
  <tr><td colspan="3" class="total">Total risk score (max 100)</td><td class="total"><?= (int)$r['score'] ?></td></tr></table>
  <p>Risk level: <span class="badge <?= h($r['lvl']) ?>"><?= h($r['lvl']) ?></span>
  <span class="small">&nbsp;Low 0-20 | Medium 21-40 | High 41-70 | Critical 71-100</span></p>
  <p class="small">Formula: Risk Score = R2 + R3 + R4 (sum of triggered rules). With these 3 rules the maximum is 55 (High); Critical needs all 5 rules in the full system.</p>

  <?php $ev = $state['events'][$_SESSION['event_idx']] ?? null;
  if ($r['score'] >= 21 && $ev && $ev['status'] === 'pending'): ?>
    <div class="err" style="background:#fff4e5;color:#7a4a00"><b>Suspicious login activity detected.</b> Was this you?<br>
    <span class="small">Time: <?= h($r['timeStr']) ?> | Device: <?= h($r['dev']) ?></span>
    <form method="post" style="display:inline"><input type="hidden" name="action" value="confirm">
      <button name="answer" value="yes">Yes, it was me</button>
      <button class="red" name="answer" value="no">No, this was not me</button></form></div>
  <?php elseif ($r['score'] <= 20): ?><div class="ok">Low risk: login recorded only, no action needed.</div><?php endif; ?>
</div>
<?php endif; ?>

<div class="card"><b>Recent login events</b> <span class="small">(stored in data/state.json)</span>
<table><tr><th>Time</th><th>User</th><th>Score</th><th>Level</th><th>Status</th></tr>
<?php foreach ($events as $e): ?><tr><td><?= h($e['t']) ?></td><td><?= h($e['user']) ?></td><td><?= h($e['score']) ?></td><td><?= h($e['level']) ?></td><td><?= h($e['status']) ?></td></tr><?php endforeach; ?>
<?php if (!$events): ?><tr><td colspan="5" class="small">No events yet.</td></tr><?php endif; ?></table></div>
</div></body></html>
