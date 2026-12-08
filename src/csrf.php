<?php
declare(strict_types=1);

/**
 * ITCS333 A6 starter — implement CSRF token helpers.
 * A token is stored in the session and required on state-changing POSTs.
 */

function ensure_session_started(): void
{
    if (session_status() === PHP_SESSION_ACTIVE) {
        return;
    }

    $isHttps = (
        (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off')
        || (isset($_SERVER['SERVER_PORT']) && (int) $_SERVER['SERVER_PORT'] === 443)
    );

    session_set_cookie_params([
        'lifetime' => 0,
        'path' => '/',
        'domain' => '',
        'secure' => $isHttps,
        'httponly' => true,
        'samesite' => 'Lax',
    ]);

    ini_set('session.use_strict_mode', '1');
    ini_set('session.use_only_cookies', '1');

    session_start();
}

function csrf_token(): string
{
    ensure_session_started();

    if (empty($_SESSION['_csrf_token']) || !is_string($_SESSION['_csrf_token'])) {
        $_SESSION['_csrf_token'] = bin2hex(random_bytes(32));
    }

    return $_SESSION['_csrf_token'];
}

function csrf_validate(?string $token): bool
{
    ensure_session_started();

    if (
        !is_string($token)
        || $token === ''
        || empty($_SESSION['_csrf_token'])
        || !is_string($_SESSION['_csrf_token'])
    ) {
        return false;
    }

    return hash_equals($_SESSION['_csrf_token'], $token);
}