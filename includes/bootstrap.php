<?php
// ================================
// Bootstrap File
// ================================
// Purpose: Centralized loader for DB, sessions, and authentication helpers
// Usage: Include at the top of all public pages
// ================================

// ------------------------
// 1. Start session safely
// ------------------------
if (session_status() === PHP_SESSION_NONE) {
    session_start();
}

// ------------------------
// 2. Load database connection
// ------------------------
require_once __DIR__ . '/../config/db.php'; // Loads $pdo (PDO connection)

// ------------------------
// 3. Load authentication helpers
// ------------------------
require_once __DIR__ . '/auth.php'; // require_login(), is_logged_in()

// ------------------------
// 4. CSRF token setup
// ------------------------
if (empty($_SESSION['csrf_token'])) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}

/**
 * csrf_token_input()
 * Generates a hidden input field with CSRF token for forms
 */
function csrf_token_input() {
    return '<input type="hidden" name="csrf_token" value="' . htmlspecialchars($_SESSION['csrf_token']) . '">';
}

/**
 * verify_csrf_token()
 * Validates CSRF token on POST submissions
 */
function verify_csrf_token($token) {
    return hash_equals($_SESSION['csrf_token'] ?? '', $token ?? '');
}

// ------------------------
// 5. Conditional page protection
// ------------------------
// Only auto-require login if $require_login = true
// Pages like login.php, register.php, reset_password.php should NOT set $require_login
if (isset($require_login) && $require_login === true) {
    require_login(); // redirects to login.php if user not logged in
}

