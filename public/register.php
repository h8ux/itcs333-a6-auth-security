<?php
declare(strict_types=1);
// ITCS333 A6 starter — registration page. See README rubric.
require_once __DIR__ . '/../src/users.php';
require_once __DIR__ . '/../src/csrf.php';
session_start();

$errors = [];
$username = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $token = $_POST['csrf_token'] ?? null;
    if (!csrf_validate(is_string($token) ? $token : null)) {
        http_response_code(403);
        exit('Invalid CSRF token');
    }

    $username = trim((string) ($_POST['username'] ?? ''));
    $password = (string) ($_POST['password'] ?? '');

    if ($username === '' || strlen($username) > 50) {
        $errors[] = 'Username must be between 1 and 50 characters.';
    }

    if (strlen($password) < 6) {
        $errors[] = 'Password must be at least 6 characters.';
    }

    if ($errors === []) {
        if (user_create($username, $password)) {
            header('Location: login.php', true, 302);
            exit;
        }
        $errors[] = 'Could not register user (username may already exist).';
    }
}

$tokenValue = htmlspecialchars(csrf_token(), ENT_QUOTES, 'UTF-8');
?>
<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>Register</title></head>
<body>
  <h1>Register</h1>
  <?php foreach ($errors as $error): ?>
    <p><?= htmlspecialchars($error, ENT_QUOTES, 'UTF-8') ?></p>
  <?php endforeach; ?>
  <form method="post" action="register.php">
    <input type="hidden" name="csrf_token" value="<?= $tokenValue ?>">
    <label>Username <input name="username" value="<?= htmlspecialchars($username, ENT_QUOTES, 'UTF-8') ?>" required></label><br>
    <label>Password <input type="password" name="password" required></label><br>
    <button type="submit">Register</button>
  </form>
</body></html>