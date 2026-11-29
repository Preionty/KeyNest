<?php
declare(strict_types=1);
require dirname(__DIR__) . '/app/bootstrap.php';

$action = (string)($_GET['action'] ?? '');
$method = $_SERVER['REQUEST_METHOD'] ?? 'GET';
$allowedMethods = [
    'csrf' => ['GET'], 'register' => ['POST'], 'verify-email' => ['POST'], 'resend-verification' => ['POST'], 'login' => ['POST'],
    'logout' => ['POST'], 'me' => ['GET'], 'forgot-account-password' => ['POST'],
    'reset-account-password' => ['POST'], 'vault' => ['GET', 'POST'], 'item-save' => ['POST'],
    'item-delete' => ['POST'], 'recovery-save' => ['POST'], 'recovery-revoke' => ['POST'],
    'sessions' => ['GET'], 'session-revoke' => ['POST'], 'events' => ['GET'],
    'profile' => ['GET', 'POST'], 'admin-users' => ['GET'], 'admin-status' => ['POST'],
    'admin-events' => ['GET'],
];
if (!isset($allowedMethods[$action])) json_response(['ok' => false, 'error' => 'Endpoint not found.'], 404);
if (!in_array($method, $allowedMethods[$action], true)) json_response(['ok' => false, 'error' => 'Method not allowed.'], 405);
if ($method === 'GET' && $action === 'csrf') json_response(['ok' => true, 'csrf' => csrf_token()]);
if ($method !== 'GET') require_csrf();
$data = $method === 'GET' ? $_GET : input_json();

try {
    switch ($action) {
        case 'register': {
            if ($method !== 'POST') break;
            $name = trim((string)($data['full_name'] ?? ''));
            $email = trim((string)($data['email'] ?? ''));
            $emailNorm = mb_strtolower($email, 'UTF-8');
            $password = (string)($data['password'] ?? '');
            if (mb_strlen($name) < 2 || mb_strlen($name) > 120 || !filter_var($email, FILTER_VALIDATE_EMAIL) || strlen($password) < 12 || strlen($password) > 72) {
                json_response(['ok' => false, 'error' => 'Enter a name, valid email, and account password between 12 and 72 bytes.'], 422);
            }
            $hash = password_hash($password, auth_password_algorithm());
            $pdo = db();
            try {
                $pdo->beginTransaction();
                $stmt = $pdo->prepare('INSERT INTO users (full_name,email,email_normalized,auth_password_hash) VALUES (?,?,?,?)');
                $stmt->execute([$name, $email, $emailNorm, $hash]);
                $uid = (int)$pdo->lastInsertId();
                $token = bin2hex(random_bytes(32));
                $pdo->prepare('INSERT INTO email_verification_tokens (user_id,token_hash,expires_at) VALUES (?,?,DATE_ADD(UTC_TIMESTAMP(),INTERVAL 30 MINUTE))')->execute([$uid, hash('sha256', $token)]);
                $pdo->commit();
            } catch (PDOException $e) {
                if ($pdo->inTransaction()) $pdo->rollBack();
                if ((string)$e->getCode() === '23000') {
                    $existingStmt = $pdo->prepare('SELECT user_id,email,email_verified_at FROM users WHERE email_normalized=? LIMIT 1');
                    $existingStmt->execute([$emailNorm]);
                    $existing = $existingStmt->fetch();
                    if ($existing) {
                        if (!$existing['email_verified_at']) {
                            $token = bin2hex(random_bytes(32));
                            $pdo->prepare('UPDATE email_verification_tokens SET used_at=UTC_TIMESTAMP() WHERE user_id=? AND used_at IS NULL')->execute([$existing['user_id']]);
                            $pdo->prepare('INSERT INTO email_verification_tokens (user_id,token_hash,expires_at) VALUES (?,?,DATE_ADD(UTC_TIMESTAMP(),INTERVAL 30 MINUTE))')->execute([$existing['user_id'], hash('sha256', $token)]);
                            $url = $config['app_url'] . '/verify.html#token=' . rawurlencode($token);
                            if ($config['app_env'] === 'development' && $config['dev_show_tokens']) {
                                json_response(['ok'=>true,'message'=>'An account already exists and still needs verification. Use this fresh local link to continue.','development_verification_link'=>$url]);
                            }
                            if (!send_token_email($existing['email'], 'Verify your KeyNest account', $url)) {
                                json_response(['ok'=>false,'code'=>'email_delivery_failed','error'=>'The account still needs verification, but KeyNest could not send the email. Check the SMTP settings in app/config/local.php, then request a fresh verification link.'], 503);
                            }
                            json_response(['ok'=>true,'message'=>'If this account needs verification, a fresh link has been sent. Otherwise, sign in or reset account access.']);
                        }
                        if ($config['app_env'] === 'development') {
                            json_response(['ok'=>false,'code'=>'account_exists','error'=>'An account with this email already exists. Sign in, or reset the account password if needed.'], 409);
                        }
                        json_response(['ok'=>true,'message'=>'If this account needs verification, a fresh link has been sent. Otherwise, sign in or reset account access.']);
                    }
                    throw $e;
                }
                throw $e;
            }
            $url = $config['app_url'] . '/verify.html#token=' . rawurlencode($token);
            $result = ['ok' => true, 'message' => 'Account created. Check your email for the verification link.'];
            if ($config['dev_show_tokens'] && $config['app_env'] === 'development') {
                $result['message'] = 'Account created. Open the local development verification link to continue.';
                $result['development_verification_link'] = $url;
            } else {
                if (!send_token_email($email, 'Verify your KeyNest account', $url)) {
                    event_log($uid, 'registration_created');
                    json_response(['ok'=>false,'code'=>'email_delivery_failed','error'=>'Your account was created, but KeyNest could not send the verification email. Check the SMTP settings in app/config/local.php, then request a fresh verification link.'], 503);
                }
            }
            event_log($uid, 'registration_created');
            json_response($result, 201);
        }
        case 'verify-email': {
            $token = (string)($data['token'] ?? '');
            if (!preg_match('/^[a-f0-9]{64}$/', $token)) json_response(['ok'=>false,'error'=>'This verification link is invalid or expired.'], 422);
            $stmt = db()->prepare('SELECT token_id,user_id FROM email_verification_tokens WHERE token_hash=? AND used_at IS NULL AND expires_at>UTC_TIMESTAMP() LIMIT 1');
            $stmt->execute([hash('sha256',$token)]); $row=$stmt->fetch();
            if (!$row) json_response(['ok'=>false,'error'=>'This verification link is invalid or expired.'], 422);
            $pdo=db(); $pdo->beginTransaction();
            $pdo->prepare('UPDATE email_verification_tokens SET used_at=UTC_TIMESTAMP() WHERE token_id=?')->execute([$row['token_id']]);
            $pdo->prepare('UPDATE users SET email_verified_at=UTC_TIMESTAMP() WHERE user_id=?')->execute([$row['user_id']]);
            $pdo->commit(); event_log((int)$row['user_id'],'email_verified');
            json_response(['ok'=>true,'message'=>'Email verified. You can sign in now.']);
        }
        case 'resend-verification': {
            $email=mb_strtolower(trim((string)($data['email']??'')),'UTF-8');
            $ip=(string)($_SERVER['REMOTE_ADDR']??'unknown');
            $limited=rate_limited('verification-resend-email',$email.'|'.$ip,5,900) || rate_limited('verification-resend-ip',$ip,30,900);
            $result=['ok'=>true,'message'=>'If this account needs verification, a fresh link is ready or has been sent.'];
            if($limited || !filter_var($email,FILTER_VALIDATE_EMAIL)) json_response($result);
            $stmt=db()->prepare('SELECT user_id,email,email_verified_at FROM users WHERE email_normalized=? AND account_status=? LIMIT 1');
            $stmt->execute([$email,'active']); $row=$stmt->fetch();
            if($row && !$row['email_verified_at']) {
                $pdo=db(); $pdo->beginTransaction();
                $pdo->prepare('UPDATE email_verification_tokens SET used_at=UTC_TIMESTAMP() WHERE user_id=? AND used_at IS NULL')->execute([$row['user_id']]);
                $token=bin2hex(random_bytes(32));
                $pdo->prepare('INSERT INTO email_verification_tokens (user_id,token_hash,expires_at) VALUES (?,?,DATE_ADD(UTC_TIMESTAMP(),INTERVAL 30 MINUTE))')->execute([$row['user_id'],hash('sha256',$token)]);
                $pdo->commit();
                $url=$config['app_url'].'/verify.html#token='.rawurlencode($token);
                if($config['dev_show_tokens'] && $config['app_env']==='development') {
                    $result['message']='Open this local link to verify your account.';
                    $result['development_verification_link']=$url;
                } else send_token_email($row['email'],'Verify your KeyNest account',$url);
                event_log((int)$row['user_id'],'verification_link_resent');
            }
            json_response($result);
        }
        case 'login': {
            $email = mb_strtolower(trim((string)($data['email'] ?? '')), 'UTF-8'); $password=(string)($data['password'] ?? '');
            $remoteIp = (string)($_SERVER['REMOTE_ADDR'] ?? 'unknown');
            $attemptKey = hash('sha256', $email . '|' . $remoteIp);
            $throttle = db()->prepare('SELECT attempts,window_started_at,locked_until FROM auth_attempts WHERE identifier_hash=?'); $throttle->execute([$attemptKey]); $attemptState=$throttle->fetch();
            if ($attemptState && $attemptState['locked_until'] && strtotime($attemptState['locked_until'] . ' UTC') > time()) json_response(['ok'=>false,'error'=>'Too many sign-in attempts. Wait 15 minutes and try again.'],429);
            $stmt=db()->prepare('SELECT user_id,full_name,email,auth_password_hash,email_verified_at,account_status FROM users WHERE email_normalized=? LIMIT 1');
            $stmt->execute([$email]); $row=$stmt->fetch();
            if (!$row || !password_verify($password, $row['auth_password_hash']) || !$row['email_verified_at'] || $row['account_status']!=='active') {
                $fresh = !$attemptState || strtotime($attemptState['window_started_at'] . ' UTC') < time() - 900;
                $attempts = $fresh ? 1 : (int)$attemptState['attempts'] + 1;
                $lockedUntil = $attempts >= 8 ? gmdate('Y-m-d H:i:s', time() + 900) : null;
                db()->prepare('INSERT INTO auth_attempts (identifier_hash,attempts,window_started_at,locked_until) VALUES (?,?,UTC_TIMESTAMP(),?) ON DUPLICATE KEY UPDATE attempts=VALUES(attempts),window_started_at=IF(VALUES(attempts)=1,UTC_TIMESTAMP(),window_started_at),locked_until=VALUES(locked_until)')->execute([$attemptKey,$attempts,$lockedUntil]);
                event_log($row ? (int)$row['user_id'] : null, 'login_failed');
                json_response(['ok'=>false,'error'=>'Email or account password is incorrect, or the account is not verified.'], 401);
            }
            db()->prepare('DELETE FROM auth_attempts WHERE identifier_hash=?')->execute([$attemptKey]);
            if (password_needs_rehash($row['auth_password_hash'], auth_password_algorithm())) db()->prepare('UPDATE users SET auth_password_hash=? WHERE user_id=?')->execute([password_hash($password,auth_password_algorithm()),$row['user_id']]);
            $uaSummary = substr((string)($_SERVER['HTTP_USER_AGENT'] ?? ''),0,255);
            $known = db()->prepare('SELECT COUNT(*) FROM user_sessions WHERE user_id=?'); $known->execute([$row['user_id']]); $hadSessions=(int)$known->fetchColumn()>0;
            $sameDevice=db()->prepare('SELECT COUNT(*) FROM user_sessions WHERE user_id=? AND user_agent_summary=?');$sameDevice->execute([$row['user_id'],$uaSummary]);$knownDevice=(int)$sameDevice->fetchColumn()>0;
            session_regenerate_id(true);
            $_SESSION=['user_id'=>(int)$row['user_id'],'session_started'=>time(),'last_seen'=>time(),'csrf'=>bin2hex(random_bytes(32))];
            $sidHash=hash('sha256',session_id());
            db()->prepare('INSERT INTO user_sessions (user_id,session_token_hash,device_label,user_agent_summary,ip_prefix,expires_at) VALUES (?,?,?,?,?,DATE_ADD(UTC_TIMESTAMP(),INTERVAL 12 HOUR))')->execute([$row['user_id'],$sidHash,substr((string)($data['device_label']??'Browser'),0,120),$uaSummary,null]);
            event_log((int)$row['user_id'],$hadSessions&&!$knownDevice?'new_device_login':'login_succeeded');
            if ($hadSessions&&!$knownDevice) send_token_email($row['email'],'New sign-in to your KeyNest account',$config['app_url'] . '/');
            json_response(['ok'=>true,'user'=>['id'=>(int)$row['user_id'],'name'=>$row['full_name'],'email'=>$row['email']],'csrf'=>$_SESSION['csrf']]);
        }
        case 'logout': {
            $user=current_user(false); if ($user) event_log((int)$user['user_id'],'logout'); logout_session();
            json_response(['ok'=>true]);
        }
        case 'me': {
            $user=current_user(false);
            json_response(['ok'=>true,'user'=>$user ? ['id'=>(int)$user['user_id'],'name'=>$user['full_name'],'email'=>$user['email'],'role'=>$user['role']] : null,'csrf'=>csrf_token()]);
        }
        case 'forgot-account-password': {
            $email=mb_strtolower(trim((string)($data['email']??'')),'UTF-8');
            $ip=(string)($_SERVER['REMOTE_ADDR']??'unknown');
            $limited=rate_limited('password-reset-email',$email.'|'.$ip,5,900) || rate_limited('password-reset-ip',$ip,20,900);
            if ($limited) json_response(['ok'=>true,'message'=>'If this address belongs to an account, a reset link will be sent.']);
            $stmt=db()->prepare('SELECT user_id,email FROM users WHERE email_normalized=? LIMIT 1'); $stmt->execute([$email]); $row=$stmt->fetch();
            $result=['ok'=>true,'message'=>'If this address belongs to an account, a reset link will be sent.'];
            if ($row) {
                $token=bin2hex(random_bytes(32));
                db()->prepare('UPDATE account_reset_tokens SET used_at=UTC_TIMESTAMP() WHERE user_id=? AND used_at IS NULL')->execute([$row['user_id']]);
                db()->prepare('INSERT INTO account_reset_tokens (user_id,token_hash,expires_at) VALUES (?,?,DATE_ADD(UTC_TIMESTAMP(),INTERVAL 30 MINUTE))')->execute([$row['user_id'],hash('sha256',$token)]);
                $url=$config['app_url'].'/reset.html#token='.rawurlencode($token);
                if ($config['dev_show_tokens'] && $config['app_env']==='development') {
                    $result['development_reset_link']=$url;
                } else {
                    send_token_email($row['email'],'Reset your KeyNest account password',$url);
                }
            }
            json_response($result);
        }
        case 'reset-account-password': {
            $token=(string)($data['token']??''); $password=(string)($data['password']??'');
            if (!preg_match('/^[a-f0-9]{64}$/',$token) || strlen($password)<12 || strlen($password)>72) json_response(['ok'=>false,'error'=>'Provide a valid link and a password between 12 and 72 bytes.'],422);
            $stmt=db()->prepare('SELECT reset_id,user_id FROM account_reset_tokens WHERE token_hash=? AND used_at IS NULL AND expires_at>UTC_TIMESTAMP() LIMIT 1'); $stmt->execute([hash('sha256',$token)]); $row=$stmt->fetch();
            if (!$row) json_response(['ok'=>false,'error'=>'This reset link is invalid or expired.'],422);
            $pdo=db(); $pdo->beginTransaction();
            $pdo->prepare('UPDATE users SET auth_password_hash=? WHERE user_id=?')->execute([password_hash($password,auth_password_algorithm()),$row['user_id']]);
            $pdo->prepare('UPDATE account_reset_tokens SET used_at=UTC_TIMESTAMP() WHERE user_id=?')->execute([$row['user_id']]);
            $pdo->prepare('UPDATE user_sessions SET revoked_at=UTC_TIMESTAMP() WHERE user_id=? AND revoked_at IS NULL')->execute([$row['user_id']]);
            $pdo->commit(); event_log((int)$row['user_id'],'account_password_reset');
            json_response(['ok'=>true,'message'=>'Account password changed. Your vault remains protected by its Master Password or recovery key.']);
        }
        case 'vault': {
            $user=current_user();
            if ($method==='GET') {
                $s=db()->prepare('SELECT vault_id,kdf_algorithm,kdf_version,kdf_salt,kdf_parameters_json,aead_algorithm,wrapped_dek,wrap_nonce,vault_format_version FROM vault_settings WHERE user_id=?'); $s->execute([$user['user_id']]); $vault=$s->fetch();
                if ($vault) foreach (['kdf_salt','wrapped_dek','wrap_nonce'] as $f) $vault[$f]=base64_encode($vault[$f]);
                $r=db()->prepare('SELECT recovery_algorithm,recovery_salt,kdf_parameters_json,wrapped_dek,wrap_nonce FROM recovery_wraps WHERE user_id=? AND revoked_at IS NULL'); $r->execute([$user['user_id']]); $recovery=$r->fetch();
                if ($recovery) foreach (['recovery_salt','wrapped_dek','wrap_nonce'] as $f) $recovery[$f]=base64_encode($recovery[$f]);
                $i=db()->prepare('SELECT item_id,payload_ciphertext,nonce,payload_version,created_at,updated_at FROM vault_items WHERE user_id=? ORDER BY updated_at DESC'); $i->execute([$user['user_id']]); $items=$i->fetchAll();
                foreach ($items as &$item) { $item['payload_ciphertext']=base64_encode($item['payload_ciphertext']); $item['nonce']=base64_encode($item['nonce']); } unset($item);
                json_response(['ok'=>true,'user_id'=>(int)$user['user_id'],'vault'=>$vault ?: null,'recovery'=>$recovery ?: null,'items'=>$items]);
            }
            $vaultId=(string)($data['vault_id']??''); $salt=base64_decode((string)($data['kdf_salt']??''),true); $wrapped=base64_decode((string)($data['wrapped_dek']??''),true); $nonce=base64_decode((string)($data['wrap_nonce']??''),true); $params=$data['kdf_parameters']??null;
            if (!preg_match('/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/i',$vaultId) || !$salt || strlen($salt)!==16 || !$wrapped || strlen($wrapped)!==48 || !$nonce || strlen($nonce)!==12 || !is_array($params)) json_response(['ok'=>false,'error'=>'Vault setup data is invalid.'],422);
            $paramsJson=json_encode(['time'=>max(2,min(10,(int)($params['time']??3))),'mem'=>max(32768,min(262144,(int)($params['mem']??65536))),'parallelism'=>1]);
            $check=db()->prepare('SELECT user_id FROM vault_settings WHERE user_id=?'); $check->execute([$user['user_id']]);
            if ($check->fetch()) json_response(['ok'=>false,'error'=>'A vault is already set up.'],409);
            db()->prepare('INSERT INTO vault_settings (vault_id,user_id,kdf_algorithm,kdf_version,kdf_salt,kdf_parameters_json,aead_algorithm,wrapped_dek,wrap_nonce,vault_format_version) VALUES (?,?,?,?,?,?,?,?,?,1)')->execute([$vaultId,$user['user_id'],'Argon2id',1,$salt,$paramsJson,'AES-256-GCM',$wrapped,$nonce]);
            event_log((int)$user['user_id'],'vault_created'); json_response(['ok'=>true]);
        }
        case 'item-save': {
            $user=current_user(); $id=strtolower((string)($data['item_id']??'')); $cipher=base64_decode((string)($data['ciphertext']??''),true); $nonce=base64_decode((string)($data['nonce']??''),true);
            if (!preg_match('/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/',$id) || !$cipher || strlen($cipher)>1048576 || !$nonce || strlen($nonce)!==12) json_response(['ok'=>false,'error'=>'Encrypted item data is invalid.'],422);
            $q=db()->prepare('INSERT INTO vault_items (item_id,user_id,payload_ciphertext,nonce,payload_version) VALUES (?,?,?,?,1) ON DUPLICATE KEY UPDATE payload_ciphertext=IF(user_id=VALUES(user_id),VALUES(payload_ciphertext),payload_ciphertext),nonce=IF(user_id=VALUES(user_id),VALUES(nonce),nonce),updated_at=IF(user_id=VALUES(user_id),UTC_TIMESTAMP(),updated_at)');
            $q->execute([$id,$user['user_id'],$cipher,$nonce]);
            $owner=db()->prepare('SELECT user_id FROM vault_items WHERE item_id=?');$owner->execute([$id]); if ((int)$owner->fetchColumn()!==(int)$user['user_id']) json_response(['ok'=>false,'error'=>'Not found.'],404);
            json_response(['ok'=>true]);
        }
        case 'item-delete': {
            $user=current_user(); $id=strtolower((string)($data['item_id']??''));
            if (!preg_match('/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/',$id)) json_response(['ok'=>false,'error'=>'Invalid item.'],422);
            db()->prepare('DELETE FROM vault_items WHERE item_id=? AND user_id=?')->execute([$id,$user['user_id']]); json_response(['ok'=>true]);
        }
        case 'recovery-save': {
            $user=current_user(); $salt=base64_decode((string)($data['salt']??''),true); $wrapped=base64_decode((string)($data['wrapped_dek']??''),true); $nonce=base64_decode((string)($data['nonce']??''),true);
            if (!$salt || strlen($salt)!==16 || !$wrapped || strlen($wrapped)!==48 || !$nonce || strlen($nonce)!==12) json_response(['ok'=>false,'error'=>'Recovery setup data is invalid.'],422);
            $params=json_encode(['time'=>3,'mem'=>65536,'parallelism'=>1]);
            db()->prepare('INSERT INTO recovery_wraps (user_id,recovery_algorithm,recovery_salt,kdf_parameters_json,wrapped_dek,wrap_nonce) VALUES (?,?,?,?,?,?) ON DUPLICATE KEY UPDATE recovery_algorithm=VALUES(recovery_algorithm),recovery_salt=VALUES(recovery_salt),kdf_parameters_json=VALUES(kdf_parameters_json),wrapped_dek=VALUES(wrapped_dek),wrap_nonce=VALUES(wrap_nonce),revoked_at=NULL')->execute([$user['user_id'],'Argon2id',$salt,$params,$wrapped,$nonce]);
            json_response(['ok'=>true]);
        }
        case 'recovery-revoke': {
            $user=current_user(); db()->prepare('UPDATE recovery_wraps SET revoked_at=UTC_TIMESTAMP() WHERE user_id=?')->execute([$user['user_id']]); json_response(['ok'=>true]);
        }
        case 'sessions': {
            $user=current_user(); $stmt=db()->prepare('SELECT session_row_id,device_label,user_agent_summary,created_at,last_active_at,expires_at,session_token_hash FROM user_sessions WHERE user_id=? AND revoked_at IS NULL AND expires_at>UTC_TIMESTAMP() ORDER BY last_active_at DESC'); $stmt->execute([$user['user_id']]);
            $rows=$stmt->fetchAll(); $current=hash('sha256',session_id()); foreach($rows as &$row){$row['current']=hash_equals($current,$row['session_token_hash']);unset($row['session_token_hash']);}unset($row); json_response(['ok'=>true,'sessions'=>$rows]);
        }
        case 'session-revoke': {
            $user=current_user(); $id=(int)($data['session_id']??0); db()->prepare('UPDATE user_sessions SET revoked_at=UTC_TIMESTAMP() WHERE session_row_id=? AND user_id=?')->execute([$id,$user['user_id']]);
            if (hash_equals(hash('sha256',session_id()), (string)db()->query('SELECT session_token_hash FROM user_sessions WHERE session_row_id='.(int)$id)->fetchColumn())) logout_session();
            json_response(['ok'=>true]);
        }
        case 'events': {
            $user=current_user(); $stmt=db()->prepare('SELECT event_type,created_at,device_summary FROM security_events WHERE user_id=? ORDER BY created_at DESC LIMIT 100'); $stmt->execute([$user['user_id']]); json_response(['ok'=>true,'events'=>$stmt->fetchAll()]);
        }
        case 'profile': {
            $user=current_user();
            if ($method==='GET') json_response(['ok'=>true,'profile'=>['full_name'=>$user['full_name'],'email'=>$user['email']]]);
            $name=trim((string)($data['full_name']??'')); if(mb_strlen($name)<2||mb_strlen($name)>120) json_response(['ok'=>false,'error'=>'Name must be 2 to 120 characters.'],422);
            db()->prepare('UPDATE users SET full_name=? WHERE user_id=?')->execute([$name,$user['user_id']]); json_response(['ok'=>true]);
        }
        case 'admin-users': {
            $user=current_user(); require_admin($user); $stmt=db()->query('SELECT user_id,full_name,email,email_verified_at,account_status,role,created_at FROM users ORDER BY created_at DESC LIMIT 500'); json_response(['ok'=>true,'users'=>$stmt->fetchAll()]);
        }
        case 'admin-status': {
            $user=current_user(); require_admin($user); $target=(int)($data['user_id']??0); $status=(string)($data['status']??''); if($target===(int)$user['user_id']||!in_array($status,['active','suspended'],true)) json_response(['ok'=>false,'error'=>'Invalid account status change.'],422);
            db()->prepare('UPDATE users SET account_status=? WHERE user_id=? AND role<>?')->execute([$status,$target,'admin']); db()->prepare('UPDATE user_sessions SET revoked_at=UTC_TIMESTAMP() WHERE user_id=? AND revoked_at IS NULL')->execute([$target]);
            db()->prepare('INSERT INTO admin_audit_events (admin_user_id,target_user_id,action,metadata_json) VALUES (?,?,?,?)')->execute([$user['user_id'],$target,'account_status_changed',json_encode(['status'=>$status])]); event_log((int)$user['user_id'],'admin_account_status_changed',['target_user_id'=>$target]); json_response(['ok'=>true]);
        }
        case 'admin-events': {
            $user=current_user(); require_admin($user); $stmt=db()->query('SELECT e.event_type,e.created_at,e.ip_prefix,e.device_summary,u.email FROM security_events e LEFT JOIN users u ON u.user_id=e.user_id ORDER BY e.created_at DESC LIMIT 200'); json_response(['ok'=>true,'events'=>$stmt->fetchAll()]);
        }
        default: json_response(['ok'=>false,'error'=>'Endpoint not found.'],404);
    }
    json_response(['ok'=>false,'error'=>'Method not allowed.'],405);
} catch (Throwable $e) {
    error_log('KeyNest request failed: ' . get_class($e));
    json_response(['ok'=>false,'error'=>'The request could not be completed. Try again.'],500);
}
