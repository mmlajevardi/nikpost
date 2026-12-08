<?php
/* NIK POST API — نیک‌پست | نیاز: PHP 7.4 یا بالاتر */
ini_set('display_errors', '0');
error_reporting(E_ALL);

const DATA_DIR   = __DIR__ . '/data';
const DB_FILE    = DATA_DIR . '/db.json';
const UP_DIR     = __DIR__ . '/uploads';
const MAX_MEDIA  = 20 * 1024 * 1024;
const MAX_AVATAR = 2 * 1024 * 1024;
const MEDIA_RE   = '#^uploads/[a-f0-9]{24}\.(jpg|png|webp|gif|mp4|webm|mov)$#';

header('Content-Type: application/json; charset=utf-8');
header('X-Content-Type-Options: nosniff');
header('Cache-Control: no-store');

function out($a, $code = 200) { http_response_code($code); echo json_encode($a, JSON_UNESCAPED_UNICODE); exit; }
function fail($msg, $code = 400) { out(['ok' => false, 'error' => $msg], $code); }

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST' || ($_SERVER['HTTP_X_NP'] ?? '') !== '1') fail('درخواست نامعتبر.', 403);
if (empty($_POST) && (int)($_SERVER['CONTENT_LENGTH'] ?? 0) > 0) fail('حجم فایل از حد مجاز هاست بیشتر است.', 413);

session_set_cookie_params(['lifetime' => 0, 'path' => '/', 'httponly' => true, 'samesite' => 'Lax',
  'secure' => !empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off']);
session_name('NIKPOSTSESS');
session_start();

/* ---------- پوشه‌ها و محافظت ---------- */
$deny = "<IfModule mod_authz_core.c>\nRequire all denied\n</IfModule>\n<IfModule !mod_authz_core.c>\nDeny from all\n</IfModule>\n";
foreach ([DATA_DIR, UP_DIR] as $d) if (!is_dir($d) && !@mkdir($d, 0755, true)) fail('ساخت پوشه روی سرور ممکن نشد.', 500);
if (!file_exists(DATA_DIR . '/.htaccess')) file_put_contents(DATA_DIR . '/.htaccess', $deny);
if (!file_exists(UP_DIR . '/.htaccess')) file_put_contents(UP_DIR . '/.htaccess', "<FilesMatch \"\\.(php\\d?|phtml|phar|pl|py|cgi|sh)$\">\n" . $deny . "</FilesMatch>\n");
if (!file_exists(UP_DIR . '/index.html')) file_put_contents(UP_DIR . '/index.html', '');

/* ---------- دیتابیس (فایل JSON با قفل) ---------- */
$FP = fopen(DB_FILE, 'c+');
if (!$FP || !flock($FP, LOCK_EX)) fail('خطای ذخیره‌سازی روی سرور.', 500);
$RAW = stream_get_contents($FP);
$DB = $RAW ? json_decode($RAW, true) : [];
if (!is_array($DB)) fail('فایل داده خراب است؛ نسخه‌ی قبلی در data/db.bak.json هست.', 500);
$DB += ['users' => [], 'posts' => [], 'follows' => [], 'saved' => []];

function save() {
  global $FP, $DB, $RAW;
  $j = json_encode($DB, JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE);
  if ($j === false) fail('خطا در ذخیره‌ی داده.', 500);
  if ($RAW) @file_put_contents(DATA_DIR . '/db.bak.json', $RAW);
  ftruncate($FP, 0); rewind($FP); fwrite($FP, $j); fflush($FP);
  $RAW = $j;
}

/* ---------- توابع کمکی ---------- */
function me() { global $DB; $u = $_SESSION['u'] ?? null; return ($u !== null && isset($DB['users'][$u])) ? $DB['users'][$u] : null; }
function needMe() { $m = me(); if (!$m) fail('اول وارد حساب شو.', 401); return $m; }
function needAdmin() { $m = needMe(); if (($m['role'] ?? '') !== 'admin') fail('دسترسی ندارید.', 403); return $m; }
function p($k) { return trim((string)($_POST[$k] ?? '')); }
function cut($s, $n) { return function_exists('mb_substr') ? mb_substr($s, 0, $n) : substr($s, 0, $n); }
function validUser($u) { return preg_match('/^[a-z][a-z0-9_.]{2,19}$/', $u) === 1; }
function now() { return (int)round(microtime(true) * 1000); }
function loginAs($u) { session_regenerate_id(true); $_SESSION['u'] = $u; }
function pub($u) {
  return ['username' => $u['username'], 'displayName' => $u['displayName'], 'avatarUrl' => $u['avatar'] ?? null,
          'bio' => $u['bio'] ?? '', 'role' => $u['role'] ?? 'user'];
}
function postIdx($id) { global $DB; foreach ($DB['posts'] as $i => $p) if ($p['id'] === $id) return $i; fail('پست پیدا نشد.', 404); }
function toggle(array &$arr, $v) { $k = array_search($v, $arr, true); if ($k === false) { $arr[] = $v; return true; } array_splice($arr, $k, 1); return false; }
function delFile($url) { if ($url && preg_match(MEDIA_RE, $url)) @unlink(__DIR__ . '/' . $url); }
function saveUpload($field, $kinds, $max) {
  if (empty($_FILES[$field]) || $_FILES[$field]['error'] === UPLOAD_ERR_NO_FILE) return null;
  $f = $_FILES[$field];
  if ($f['error'] !== UPLOAD_ERR_OK) fail(in_array($f['error'], [UPLOAD_ERR_INI_SIZE, UPLOAD_ERR_FORM_SIZE]) ? 'حجم فایل از حد مجاز هاست بیشتر است.' : 'آپلود فایل ناموفق بود.');
  if ($f['size'] > $max) fail('حجم فایل زیاد است.');
  if (!class_exists('finfo')) fail('افزونه‌ی fileinfo روی هاست فعال نیست.', 500);
  $mime = (new finfo(FILEINFO_MIME_TYPE))->file($f['tmp_name']);
  $map = ['image/jpeg' => 'jpg', 'image/png' => 'png', 'image/webp' => 'webp', 'image/gif' => 'gif',
          'video/mp4' => 'mp4', 'video/webm' => 'webm', 'video/quicktime' => 'mov'];
  if (!isset($map[$mime]) || !in_array(explode('/', $mime)[0], $kinds, true)) fail('نوع فایل مجاز نیست.');
  $name = 'uploads/' . bin2hex(random_bytes(12)) . '.' . $map[$mime];
  if (!move_uploaded_file($f['tmp_name'], __DIR__ . '/' . $name)) fail('ذخیره‌ی فایل روی سرور ناموفق بود.', 500);
  return $name;
}
function renameUser($old, $new) {
  global $DB;
  $sw = function ($x) use ($old, $new) { return $x === $old ? $new : $x; };
  foreach ($DB['posts'] as $i => $p) {
    if ($p['author'] === $old) $DB['posts'][$i]['author'] = $new;
    $DB['posts'][$i]['likes'] = array_map($sw, $p['likes']);
    foreach ($p['comments'] as $j => $c) if ($c['username'] === $old) $DB['posts'][$i]['comments'][$j]['username'] = $new;
  }
  foreach ($DB['follows'] as $who => $f) foreach (['following', 'followers'] as $k) $DB['follows'][$who][$k] = array_map($sw, $f[$k]);
  foreach (['follows', 'saved'] as $t) if (isset($DB[$t][$old])) { $DB[$t][$new] = $DB[$t][$old]; unset($DB[$t][$old]); }
  unset($DB['users'][$old]);
}

$m = me();
$hasAdmin = false;
foreach ($DB['users'] as $u) if (($u['role'] ?? '') === 'admin') $hasAdmin = true;

/* ---------- عملیات ---------- */
switch (p('action')) {
case 'state':
  out(['ok' => true, 'needsSetup' => !$hasAdmin, 'me' => $m ? pub($m) : null]);

case 'setup_admin':
  if ($hasAdmin) fail('حساب ادمین قبلاً ساخته شده.', 403);
  $pass = (string)($_POST['password'] ?? '');
  if (strlen($pass) < 8) fail('رمز ادمین باید حداقل ۸ کاراکتر باشد.');
  $DB['users']['admin'] = ['username' => 'admin', 'displayName' => cut(p('displayName'), 40) ?: 'مدیر سایت',
    'hash' => password_hash($pass, PASSWORD_DEFAULT), 'role' => 'admin', 'avatar' => null, 'bio' => '', 'createdAt' => now()];
  save(); loginAs('admin'); out(['ok' => true]);

case 'register':
  if (!$hasAdmin) fail('اول باید حساب ادمین ساخته شود.', 403);
  $u = strtolower(p('username')); $name = cut(p('displayName'), 40); $pass = (string)($_POST['password'] ?? '');
  if ($name === '' || $u === '' || $pass === '') fail('همه‌ی فیلدها الزامی است.');
  if (!validUser($u)) fail('آیدی باید با حرف انگلیسی شروع شود و فقط حروف انگلیسی، عدد، نقطه و _ داشته باشد (۳ تا ۲۰ کاراکتر).');
  if (strlen($pass) < 6) fail('رمز عبور باید حداقل ۶ کاراکتر باشد.');
  if (isset($DB['users'][$u])) fail('این آیدی قبلاً ثبت شده. یک آیدی دیگر انتخاب کن.');
  $DB['users'][$u] = ['username' => $u, 'displayName' => $name, 'hash' => password_hash($pass, PASSWORD_DEFAULT),
    'role' => 'user', 'avatar' => saveUpload('avatar', ['image'], MAX_AVATAR), 'bio' => '', 'createdAt' => now()];
  save(); loginAs($u); out(['ok' => true]);

case 'login':
  $u = strtolower(p('username')); $usr = $DB['users'][$u] ?? null;
  if (!$usr || !password_verify((string)($_POST['password'] ?? ''), $usr['hash'])) {
    flock($FP, LOCK_UN); usleep(800000); fail('آیدی یا رمز عبور اشتباه است.');
  }
  loginAs($u); out(['ok' => true]);

case 'logout':
  $_SESSION = []; session_destroy(); out(['ok' => true]);

case 'data':
  $m = needMe();
  out(['ok' => true, 'me' => pub($m), 'users' => array_values(array_map('pub', $DB['users'])),
       'posts' => $DB['posts'], 'follows' => $DB['follows'], 'saved' => $DB['saved'][$m['username']] ?? []]);

case 'create_post':
  $m = needMe();
  $type = p('type') === 'video' ? 'video' : 'image';
  $media = saveUpload('media', [$type], MAX_MEDIA);
  if (!$media) fail('یک عکس یا ویدیو انتخاب کن.');
  array_unshift($DB['posts'], ['id' => bin2hex(random_bytes(8)), 'author' => $m['username'], 'type' => $type, 'media' => $media,
    'caption' => cut(p('caption'), 2200), 'createdAt' => now(), 'likes' => [], 'comments' => []]);
  save(); out(['ok' => true]);

case 'delete_post':
  $m = needMe(); $i = postIdx(p('id')); $post = $DB['posts'][$i];
  if ($post['author'] !== $m['username'] && ($m['role'] ?? '') !== 'admin') fail('دسترسی ندارید.', 403);
  delFile($post['media']); array_splice($DB['posts'], $i, 1);
  save(); out(['ok' => true]);

case 'like':
  $m = needMe(); $i = postIdx(p('id'));
  toggle($DB['posts'][$i]['likes'], $m['username']);
  save(); out(['ok' => true]);

case 'comment':
  $m = needMe(); $i = postIdx(p('id')); $t = cut(p('text'), 500);
  if ($t === '') fail('متن کامنت خالی است.');
  $DB['posts'][$i]['comments'][] = ['username' => $m['username'], 'text' => $t, 'createdAt' => now()];
  save(); out(['ok' => true]);

case 'save':
  $m = needMe(); $id = p('id'); postIdx($id);
  $s = $DB['saved'][$m['username']] ?? []; toggle($s, $id); $DB['saved'][$m['username']] = $s;
  save(); out(['ok' => true]);

case 'follow':
  $m = needMe(); $me = $m['username']; $t = strtolower(p('username'));
  if (!isset($DB['users'][$t]) || $t === $me) fail('کاربر نامعتبر است.');
  foreach ([$me, $t] as $x) $DB['follows'][$x] = $DB['follows'][$x] ?? ['following' => [], 'followers' => []];
  $on = toggle($DB['follows'][$me]['following'], $t);
  $fl = $DB['follows'][$t]['followers']; $k = array_search($me, $fl, true);
  if ($on && $k === false) $fl[] = $me;
  if (!$on && $k !== false) array_splice($fl, $k, 1);
  $DB['follows'][$t]['followers'] = $fl;
  save(); out(['ok' => true]);

case 'update_profile':
  $m = needMe(); $isAdmin = ($m['role'] ?? '') === 'admin';
  $target = strtolower(p('target')) ?: $m['username'];
  if (!isset($DB['users'][$target])) fail('کاربر پیدا نشد.', 404);
  if ($target !== $m['username'] && !$isAdmin) fail('دسترسی ندارید.', 403);
  $usr = $DB['users'][$target];
  $name = cut(p('displayName'), 40); $newU = strtolower(p('username')); $pass = (string)($_POST['newPassword'] ?? '');
  if ($name === '') fail('نام نمی‌تواند خالی باشد.');
  if (!validUser($newU)) fail('آیدی باید با حرف انگلیسی شروع شود و فقط حروف انگلیسی، عدد، نقطه و _ داشته باشد (۳ تا ۲۰ کاراکتر).');
  if (($usr['role'] ?? '') === 'admin' && $newU !== $target) fail('آیدی ادمین قابل تغییر نیست.');
  if ($newU !== $target && isset($DB['users'][$newU])) fail('این آیدی قبلاً گرفته شده.');
  if ($pass !== '') {
    if (strlen($pass) < 6) fail('رمز جدید باید حداقل ۶ کاراکتر باشد.');
    if ($target === $m['username'] && !password_verify((string)($_POST['currentPassword'] ?? ''), $usr['hash'])) fail('رمز عبور فعلی اشتباه است.');
    $usr['hash'] = password_hash($pass, PASSWORD_DEFAULT);
  }
  $usr['displayName'] = $name; $usr['bio'] = cut(p('bio'), 300);
  if (p('removeAvatar') === '1') { delFile($usr['avatar'] ?? null); $usr['avatar'] = null; }
  $av = saveUpload('avatar', ['image'], MAX_AVATAR);
  if ($av) { delFile($usr['avatar'] ?? null); $usr['avatar'] = $av; }
  if ($newU !== $target) {
    renameUser($target, $newU); $usr['username'] = $newU;
    if ($target === $m['username']) $_SESSION['u'] = $newU;
  }
  $DB['users'][$newU] = $usr;
  save(); out(['ok' => true, 'username' => $newU]);

case 'delete_user':
  needAdmin(); $t = strtolower(p('username'));
  if (!isset($DB['users'][$t])) fail('کاربر پیدا نشد.', 404);
  if (($DB['users'][$t]['role'] ?? '') === 'admin') fail('حساب ادمین قابل حذف نیست.', 403);
  $keep = [];
  foreach ($DB['posts'] as $p) {
    if ($p['author'] === $t) { delFile($p['media']); continue; }
    $p['likes'] = array_values(array_diff($p['likes'], [$t]));
    $p['comments'] = array_values(array_filter($p['comments'], function ($c) use ($t) { return $c['username'] !== $t; }));
    $keep[] = $p;
  }
  $DB['posts'] = $keep;
  foreach ($DB['follows'] as $who => $f) foreach (['following', 'followers'] as $k) $DB['follows'][$who][$k] = array_values(array_diff($f[$k], [$t]));
  delFile($DB['users'][$t]['avatar'] ?? null);
  unset($DB['users'][$t], $DB['follows'][$t], $DB['saved'][$t]);
  save(); out(['ok' => true]);

case 'backup':
  needAdmin();
  if (!class_exists('ZipArchive')) fail('افزونه‌ی ZipArchive روی هاست فعال نیست.', 500);
  $tmp = tempnam(sys_get_temp_dir(), 'npb');
  $zip = new ZipArchive();
  if ($zip->open($tmp, ZipArchive::CREATE | ZipArchive::OVERWRITE) !== true) fail('ساخت فایل بک‌آپ ممکن نشد.', 500);
  $zip->addFromString('db.json', json_encode($DB, JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE));
  foreach (glob(UP_DIR . '/*') ?: [] as $f) { $rel = 'uploads/' . basename($f); if (is_file($f) && preg_match(MEDIA_RE, $rel)) $zip->addFile($f, $rel); }
  $zip->close();
  flock($FP, LOCK_UN);
  header('Content-Type: application/zip');
  header('Content-Disposition: attachment; filename="nikpost-backup.zip"');
  header('Content-Length: ' . filesize($tmp));
  readfile($tmp); @unlink($tmp); exit;

case 'restore':
  $m = needAdmin();
  if (!class_exists('ZipArchive')) fail('افزونه‌ی ZipArchive روی هاست فعال نیست.', 500);
  $f = $_FILES['backup'] ?? null;
  if (!$f || $f['error'] !== UPLOAD_ERR_OK) fail('فایل بک‌آپ آپلود نشد (شاید حجمش از حد مجاز هاست بیشتر است).');
  $zip = new ZipArchive();
  if ($zip->open($f['tmp_name']) !== true) fail('فایل بک‌آپ معتبر نیست.');
  $new = json_decode((string)$zip->getFromName('db.json'), true);
  if (!is_array($new) || !is_array($new['users'] ?? null) || !is_array($new['posts'] ?? null)) fail('این فایل، بک‌آپ نیک‌پست نیست.');
  for ($i = 0; $i < $zip->numFiles; $i++) {
    $name = $zip->getNameIndex($i);
    if (!preg_match(MEDIA_RE, $name)) continue; /* فقط فایل‌های مجاز؛ جلوی Zip Slip را می‌گیرد */
    $in = $zip->getStream($name); $o = fopen(__DIR__ . '/' . $name, 'wb');
    if ($in && $o) stream_copy_to_stream($in, $o);
    if ($in) fclose($in);
    if ($o) fclose($o);
  }
  $zip->close();
  $new += ['follows' => [], 'saved' => []];
  if (!isset($new['users'][$m['username']])) $new['users'][$m['username']] = $m;
  $DB = $new;
  save(); out(['ok' => true]);

default:
  fail('عملیات نامعتبر.');
}
