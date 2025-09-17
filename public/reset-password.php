<?php
declare(strict_types=1);

// Minimal error-display suppression
error_reporting(E_ALL);
ini_set('display_errors', '0');
ini_set('log_errors', '1');

if (session_status() !== PHP_SESSION_ACTIVE) {
    session_start();
}

// Security headers
header('X-Content-Type-Options: nosniff');
header('X-Frame-Options: DENY');
header('X-XSS-Protection: 1; mode=block');
header('Referrer-Policy: strict-origin-when-cross-origin');

// Try a few likely locations for db.php
$possibleDbPaths = [
    __DIR__ . '/../config/db.php',
    __DIR__ . '/config/db.php',
    __DIR__ . '/db.php'
];

$dbIncluded = false;
foreach ($possibleDbPaths as $p) {
    if (file_exists($p)) {
        require_once $p;
        $dbIncluded = true;
        break;
    }
}

$hasValidDb = isset($conn) && ($conn instanceof mysqli);

class PasswordResetHandler
{
    private $conn;

    public function __construct($connection = null)
    {
        $this->conn = $connection;
    }

    public function generateCSRFToken(): string
    {
        if (empty($_SESSION['csrf_token'])) {
            try {
                $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
            } catch (Throwable $e) {
                $_SESSION['csrf_token'] = bin2hex(openssl_random_pseudo_bytes(32));
            }
        }
        return (string)$_SESSION['csrf_token'];
    }

    public function validateCSRFToken(string $token): bool
    {
        return !empty($_SESSION['csrf_token']) && hash_equals($_SESSION['csrf_token'], $token);
    }

    public function resetPassword(string $login, string $newPassword, string $confirmPassword): array
    {
        if (!$this->conn) {
            return ['success' => false, 'message' => '⚠️ Server configuration error. Please contact the administrator.', 'field' => null];
        }

        // --- Input Validation ---
        if (empty($login)) {
            return ['success' => false, 'message' => '📧 Username or email is required.', 'field' => 'login'];
        }
        if (empty($newPassword)) {
            return ['success' => false, 'message' => '🔑 New password is required.', 'field' => 'new_password'];
        }
        if ($newPassword !== $confirmPassword) {
            return ['success' => false, 'message' => '❌ Passwords do not match.', 'field' => 'confirm_password'];
        }
        if (strlen($newPassword) < 8) {
            return ['success' => false, 'message' => '🔑 Password must be at least 8 characters.', 'field' => 'new_password'];
        }

        // --- Find User & Update Password with Prepared Statements ---
        $sql = "SELECT id FROM users WHERE (username = ? OR email = ?) AND deleted_at IS NULL LIMIT 1";
        $stmt = @$this->conn->prepare($sql);
        if (!$stmt) {
            error_log("Password reset prepare failed: " . $this->conn->error);
            return ['success' => false, 'message' => '⚠️ Server error. Please try again later.', 'field' => null];
        }
        $stmt->bind_param("ss", $login, $login);
        $stmt->execute();
        $result = $stmt->get_result();
        $user = $result->fetch_assoc();
        $stmt->close();

        if (!$user) {
            return ['success' => false, 'message' => '❌ No account found with that username or email!', 'field' => 'login'];
        }

        // Hash new password and update
        $password_hash = password_hash($newPassword, PASSWORD_DEFAULT);
        $updateSql = "UPDATE users SET password_hash = ?, updated_at = NOW() WHERE id = ?";
        $updateStmt = @$this->conn->prepare($updateSql);
        if (!$updateStmt) {
            error_log("Password update prepare failed: " . $this->conn->error);
            return ['success' => false, 'message' => '⚠️ Server error. Please try again later.', 'field' => null];
        }
        $updateStmt->bind_param("si", $password_hash, $user['id']);
        $updateStmt->execute();
        $updateStmt->close();

        return ['success' => true, 'message' => '✅ Password reset successful! You can now log in.', 'field' => null];
    }
}

// Initialize
$passwordResetHandler = new PasswordResetHandler($hasValidDb ? $conn : null);
$csrfToken = $passwordResetHandler->generateCSRFToken();
$result = ['success' => false, 'message' => '', 'field' => null];

// If DB include failed, set friendly message
if (!$dbIncluded || !$hasValidDb) {
    $result['message'] = '⚠️ Server misconfiguration: database not available. Please contact the administrator.';
    $result['success'] = false;
}

// Handle POST
if ($_SERVER['REQUEST_METHOD'] === 'POST' && empty($result['message'])) {
    $postedCsrf = trim((string)($_POST['csrf_token'] ?? ''));
    if (!$passwordResetHandler->validateCSRFToken($postedCsrf)) {
        $result = ['success' => false, 'message' => '🛡️ Security token mismatch. Please refresh and try again.', 'field' => null];
    } else {
        $login = trim((string)($_POST['login'] ?? ''));
        $newPassword = (string)($_POST['new_password'] ?? '');
        $confirmPassword = (string)($_POST['confirm_password'] ?? '');

        $result = $passwordResetHandler->resetPassword($login, $newPassword, $confirmPassword);
        
        if ($result['success']) {
            $_SESSION['flash_message'] = $result['message'];
            header('Location: login.php');
            exit;
        }
    }
}
?>
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>Reset Password - Your App</title>
<meta name="description" content="Reset your account password">
<script src="https://cdn.tailwindcss.com"></script>
<style>
@keyframes fadeIn{from{opacity:0}to{opacity:1}}@keyframes slideUp{from{transform:translateY(10px);opacity:0}to{transform:translateY(0);opacity:1}}.password-strength{height:4px;border-radius:2px;transition:all .3s}
</style>
</head>
<body class="bg-gradient-to-br from-slate-50 via-blue-50 to-indigo-100 min-h-screen flex items-center justify-center p-4">
    <div class="absolute inset-0 overflow-hidden pointer-events-none">
        <div class="absolute -top-40 -right-40 w-80 h-80 bg-gradient-to-br from-blue-400/20 to-indigo-600/20 rounded-full blur-3xl"></div>
        <div class="absolute -bottom-40 -left-40 w-80 h-80 bg-gradient-to-tr from-purple-400/20 to-pink-600/20 rounded-full blur-3xl"></div>
    </div>
    
    <div class="relative bg-white/80 backdrop-blur-sm shadow-2xl rounded-3xl p-8 w-full max-w-md animate-fade-in">
        <div class="text-center mb-8">
            <div class="inline-flex items-center justify-center w-16 h-16 bg-gradient-to-r from-blue-500 to-indigo-600 rounded-2xl mb-4">
                <svg class="w-8 h-8 text-white" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                    <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M12 15v2m-6 4h12a2 2 0 002-2v-6a2 2 0 00-2-2H6a2 2 0 00-2 2v6a2 2 0 002 2zm10-10V7a4 4 0 00-8 0v4h8z"></path>
                </svg>
            </div>
            <h1 class="text-3xl font-bold text-gray-900 mb-2">Reset Password</h1>
            <p class="text-gray-600">Enter your new password below</p>
        </div>

        <?php if (!empty($result['message'])): ?>
            <div class="mb-6 animate-slide-up" role="alert">
                <div class="p-4 rounded-xl border-l-4 <?= $result['success'] ? 'bg-green-50 border-green-400 text-green-700' : 'bg-red-50 border-red-400 text-red-700' ?>">
                    <div class="flex items-center">
                        <span class="text-sm font-medium"><?= htmlspecialchars((string)$result['message'], ENT_QUOTES, 'UTF-8') ?></span>
                    </div>
                </div>
            </div>
        <?php endif; ?>

        <form method="POST" id="resetPasswordForm" novalidate class="space-y-6">
            <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrfToken, ENT_QUOTES, 'UTF-8') ?>">

            <div class="space-y-2">
                <label for="login" class="block text-sm font-semibold text-gray-800">
                    Username or Email <span class="text-red-500" aria-label="required">*</span>
                </label>
                <div class="relative">
                    <input
                        type="text"
                        id="login"
                        name="login"
                        value="<?= htmlspecialchars((string)($_POST['login'] ?? ''), ENT_QUOTES, 'UTF-8') ?>"
                        placeholder="Enter your username or email"
                        autocomplete="username"
                        required
                        aria-describedby="login-error"
                        class="w-full px-4 py-3.5 pl-11 bg-gray-50 border border-gray-200 rounded-xl focus:ring-2 focus:ring-blue-500 focus:border-transparent focus:bg-white transition-all duration-200 <?= ($result['field'] ?? '') === 'login' ? 'border-red-300 focus:ring-red-500' : '' ?>"
                    >
                    <div class="absolute inset-y-0 left-0 pl-3 flex items-center pointer-events-none">
                        <svg class="h-5 w-5 text-gray-400" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M16 7a4 4 0 11-8 0 4 4 0 018 0zM12 14a7 7 0 00-7 7h14a7 7 0 00-7-7z"></path></svg>
                    </div>
                </div>
                <div id="login-error" class="text-red-600 text-sm hidden" role="alert"></div>
            </div>

            <div class="space-y-2">
                <label for="new_password" class="block text-sm font-semibold text-gray-800">
                    New Password <span class="text-red-500" aria-label="required">*</span>
                </label>
                <div class="relative">
                    <input
                        type="password"
                        id="new_password"
                        name="new_password"
                        placeholder="Create a new password"
                        autocomplete="new-password"
                        required
                        minlength="8"
                        aria-describedby="new-password-error"
                        class="w-full px-4 py-3.5 pl-11 pr-12 bg-gray-50 border border-gray-200 rounded-xl focus:ring-2 focus:ring-blue-500 focus:border-transparent focus:bg-white transition-all duration-200 <?= ($result['field'] ?? '') === 'new_password' ? 'border-red-300 focus:ring-red-500' : '' ?>"
                    >
                    <div class="absolute inset-y-0 left-0 pl-3 flex items-center pointer-events-none">
                        <svg class="h-5 w-5 text-gray-400" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M12 15v2m-6 4h12a2 2 0 002-2v-6a2 2 0 00-2-2H6a2 2 0 00-2 2v6a2 2 0 002 2zm10-10V7a4 4 0 00-8 0v4h8z"></path></svg>
                    </div>
                </div>
                <div id="new-password-error" class="text-red-600 text-sm hidden" role="alert"></div>
            </div>

            <div class="space-y-2">
                <label for="confirm_password" class="block text-sm font-semibold text-gray-800">
                    Confirm Password <span class="text-red-500" aria-label="required">*</span>
                </label>
                <div class="relative">
                    <input
                        type="password"
                        id="confirm_password"
                        name="confirm_password"
                        placeholder="Re-enter your new password"
                        autocomplete="new-password"
                        required
                        minlength="8"
                        aria-describedby="confirm-password-error"
                        class="w-full px-4 py-3.5 pl-11 pr-12 bg-gray-50 border border-gray-200 rounded-xl focus:ring-2 focus:ring-blue-500 focus:border-transparent focus:bg-white transition-all duration-200 <?= ($result['field'] ?? '') === 'confirm_password' ? 'border-red-300 focus:ring-red-500' : '' ?>"
                    >
                    <div class="absolute inset-y-0 left-0 pl-3 flex items-center pointer-events-none">
                        <svg class="h-5 w-5 text-gray-400" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M12 15v2m-6 4h12a2 2 0 002-2v-6a2 2 0 00-2-2H6a2 2 0 00-2 2v6a2 2 0 002 2zm10-10V7a4 4 0 00-8 0v4h8z"></path></svg>
                    </div>
                </div>
                <div id="confirm-password-error" class="text-red-600 text-sm hidden" role="alert"></div>
            </div>

            <button type="submit" id="submitButton" class="w-full bg-gradient-to-r from-blue-500 to-indigo-600 text-white font-semibold py-3.5 rounded-xl hover:from-blue-600 hover:to-indigo-700 focus:outline-none focus:ring-2 focus:ring-blue-500 focus:ring-offset-2 transform hover:scale-[0.98] active:scale-[0.97] transition-all duration-200 disabled:opacity-50 disabled:cursor-not-allowed">
                <span id="buttonText">Reset Password</span>
                <svg id="loadingSpinner" class="hidden inline w-5 h-5 ml-2 text-white animate-spin" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                    <circle class="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" stroke-width="4"></circle>
                    <path class="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4zm2 5.291A7.962 7.962 0 014 12H0c0 3.042 1.135 5.824 3 7.938l3-2.647z"></path>
                </svg>
            </button>
        </form>

        <p class="mt-8 text-sm text-center">
            Back to <a href="login.php" class="text-blue-600 hover:underline font-semibold">Login</a>
        </p>
    </div>

<script>
document.addEventListener('DOMContentLoaded', function() {
    const form = document.getElementById('resetPasswordForm');
    const loginInput = document.getElementById('login');
    const newPasswordInput = document.getElementById('new_password');
    const confirmPasswordInput = document.getElementById('confirm_password');
    const submitButton = document.getElementById('submitButton');
    const buttonText = document.getElementById('buttonText');
    const loadingSpinner = document.getElementById('loadingSpinner');

    function validateField(field, errorId, validationFn) {
        const errorElement = document.getElementById(errorId);
        const isValid = validationFn();
        if (!isValid) {
            field.classList.add('border-red-300', 'focus:ring-red-500');
            field.classList.remove('border-gray-200', 'focus:ring-blue-500');
            errorElement.textContent = validationFn.errorMessage || 'Invalid input.';
            errorElement.classList.remove('hidden');
        } else {
            field.classList.remove('border-red-300', 'focus:ring-red-500');
            field.classList.add('border-gray-200', 'focus:ring-blue-500');
            errorElement.classList.add('hidden');
        }
        return isValid;
    }

    const checkLogin = () => {
        const isValid = loginInput.value.trim() !== '';
        checkLogin.errorMessage = isValid ? '' : 'Username or email is required.';
        return isValid;
    };

    const checkNewPassword = () => {
        const isValid = newPasswordInput.value.length >= 8;
        checkNewPassword.errorMessage = isValid ? '' : 'Password must be at least 8 characters.';
        return isValid;
    };

    const checkConfirmPassword = () => {
        const isValid = confirmPasswordInput.value === newPasswordInput.value && confirmPasswordInput.value.length >= 8;
        checkConfirmPassword.errorMessage = isValid ? '' : 'Passwords do not match.';
        return isValid;
    };

    if (loginInput) loginInput.addEventListener('blur', () => validateField(loginInput, 'login-error', checkLogin));
    if (newPasswordInput) newPasswordInput.addEventListener('input', () => validateField(newPasswordInput, 'new-password-error', checkNewPassword));
    if (confirmPasswordInput) confirmPasswordInput.addEventListener('input', () => validateField(confirmPasswordInput, 'confirm-password-error', checkConfirmPassword));

    if (form) {
        form.addEventListener('submit', function(e) {
            const isLoginValid = validateField(loginInput, 'login-error', checkLogin);
            const isNewPasswordValid = validateField(newPasswordInput, 'new-password-error', checkNewPassword);
            const isConfirmPasswordValid = validateField(confirmPasswordInput, 'confirm-password-error', checkConfirmPassword);

            if (!isLoginValid || !isNewPasswordValid || !isConfirmPasswordValid) {
                e.preventDefault();
                return false;
            }

            submitButton.disabled = true;
            buttonText.textContent = 'Resetting...';
            loadingSpinner.classList.remove('hidden');
        });
    }
});

// Auto-hide success messages
setTimeout(function() {
    const alerts = document.querySelectorAll('[role="alert"]');
    alerts.forEach(alert => {
        if (alert.textContent.includes('✅')) {
            alert.style.transition = 'opacity 0.5s ease';
            alert.style.opacity = '0';
            setTimeout(() => alert.remove(), 500);
        }
    });
}, 3000);
</script>
</body>
</html>
