<?php
declare(strict_types=1);
// ITCS333 A6 starter — login page. See README rubric.
require_once __DIR__ . '/../src/users.php';
require_once __DIR__ . '/../src/csrf.php';
session_start();

if (!empty($_SESSION['user_id'])) {
    header('Location: dashboard.php', true, 302);
    exit;
}

$error = null;
$username = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $token = $_POST['csrf_token'] ?? null;
    if (!csrf_validate(is_string($token) ? $token : null)) {
        http_response_code(403);
        exit('Invalid CSRF token');
    }

    $username = trim((string) ($_POST['username'] ?? ''));
    $password = (string) ($_POST['password'] ?? '');

    $user = user_find($username);
    if (
        $user !== null
        && is_string($user['password_hash'] ?? null)
        && password_verify($password, $user['password_hash'])
    ) {
        session_regenerate_id(true);
        $_SESSION['user_id'] = (int) $user['id'];
        $_SESSION['username'] = (string) $user['username'];

        header('Location: dashboard.php', true, 302);
        exit;
    }

    http_response_code(401);
    $error = 'Invalid username or password.';
}

$tokenValue = htmlspecialchars(csrf_token(), ENT_QUOTES, 'UTF-8');
?>
<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>Login</title></head>
<body>
  <h1>Login</h1>
  <?php if ($error !== null): ?>
    <p><?= htmlspecialchars($error, ENT_QUOTES, 'UTF-8') ?></p>
  <?php endif; ?>
  <form method="post" action="login.php">
    <input type="hidden" name="csrf_token" value="<?= $tokenValue ?>">
    <label>Username <input name="username" value="<?= htmlspecialchars($username, ENT_QUOTES, 'UTF-8') ?>" required></label><br>
    <label>Password <input type="password" name="password" required></label><br>
    <button type="submit">Login</button>
  </form>
</body></html>