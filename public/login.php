<?php
declare(strict_types=1);

// Minimal error-display suppression to avoid warnings showing in-browser in production.
error_reporting(E_ALL);
ini_set('display_errors', '0');
ini_set('log_errors', '1');

if (session_status() !== PHP_SESSION_ACTIVE) {
    session_start();
}

// Security headers (send early)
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

class LoginHandler
{
    private $conn;
    private $maxAttempts = 5;
    private $lockoutTime = 300; // 5 minutes in seconds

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

    private function getLoginIdentifier(string $usernameOrEmail): string
    {
        // Hash the combination of the IP address and login identifier for privacy
        return hash('sha256', $_SERVER['REMOTE_ADDR'] . $usernameOrEmail);
    }

    private function getLoginAttempts(string $identifier): array
    {
        if (!$this->conn) {
            return ['attempt_count' => 0, 'last_attempt_at' => null];
        }

        $sql = "SELECT attempt_count, last_attempt_at FROM login_attempts WHERE identifier = ? LIMIT 1";
        $stmt = @$this->conn->prepare($sql);
        if (!$stmt) {
            error_log("Login attempts prepare failed: " . $this->conn->error);
            return ['attempt_count' => 0, 'last_attempt_at' => null];
        }

        $stmt->bind_param("s", $identifier);
        $stmt->execute();
        $result = $stmt->get_result();
        $attempts = $result->fetch_assoc();
        $stmt->close();

        return $attempts ?: ['attempt_count' => 0, 'last_attempt_at' => null];
    }

    private function recordLoginAttempt(string $identifier): void
    {
        if (!$this->conn) {
            return;
        }

        $attempts = $this->getLoginAttempts($identifier);
        $sql = "INSERT INTO login_attempts (identifier, attempt_count, last_attempt_at) VALUES (?, 1, NOW()) ON DUPLICATE KEY UPDATE attempt_count = attempt_count + 1, last_attempt_at = NOW()";
        $stmt = @$this->conn->prepare($sql);
        if (!$stmt) {
            error_log("Record login attempt prepare failed: " . $this->conn->error);
            return;
        }

        $stmt->bind_param("s", $identifier);
        $stmt->execute();
        $stmt->close();
    }

    public function login(string $login, string $password): array
    {
        if (!$this->conn) {
            return [
                'success' => false,
                'message' => '⚠️ Server configuration error. Please contact the administrator.',
                'field' => null
            ];
        }

        // Check for lockout
        $identifier = $this->getLoginIdentifier($login);
        $attempts = $this->getLoginAttempts($identifier);
        $timeSinceLastAttempt = time() - strtotime((string)($attempts['last_attempt_at'] ?? 'now'));
        if ($attempts['attempt_count'] >= $this->maxAttempts && $timeSinceLastAttempt < $this->lockoutTime) {
            $remainingTime = $this->lockoutTime - $timeSinceLastAttempt;
            return [
                'success' => false,
                'message' => '⏳ Too many failed login attempts. Please try again in ' . gmdate("i \m\i\\n s \s\e\c", $remainingTime) . '.',
                'field' => null
            ];
        }
        
        // Find user
        $sql = "SELECT id, username, password_hash, status FROM users WHERE (username = ? OR email = ?) AND deleted_at IS NULL LIMIT 1";
        $stmt = @$this->conn->prepare($sql);
        if (!$stmt) {
            error_log("Login prepare failed: " . $this->conn->error);
            return ['success' => false, 'message' => '⚠️ Server error. Please try again later.', 'field' => null];
        }
        $stmt->bind_param('ss', $login, $login);
        $stmt->execute();
        $result = $stmt->get_result();
        $user = $result->fetch_assoc();
        $stmt->close();

        if (!$user) {
            $this->recordLoginAttempt($identifier);
            return ['success' => false, 'message' => '❌ Invalid username or password.', 'field' => null];
        }

        // Verify password
        if (!password_verify($password, $user['password_hash'])) {
            $this->recordLoginAttempt($identifier);
            return ['success' => false, 'message' => '❌ Invalid username or password.', 'field' => null];
        }

        // Check user status
        if ($user['status'] !== 'active') {
            $this->recordLoginAttempt($identifier);
            return ['success' => false, 'message' => '🔒 Your account is ' . htmlspecialchars($user['status']) . '.', 'field' => null];
        }

        // Login successful
        $this->clearLoginAttempts($identifier);
        $_SESSION['user_id'] = $user['id'];
        $_SESSION['username'] = $user['username'];
        $this->updateLastLogin($user['id']);

        return ['success' => true, 'message' => '✅ Login successful!', 'user' => $user];
    }

    private function updateLastLogin(int $userId): void
    {
        if (!$this->conn) {
            return;
        }
        $sql = "UPDATE users SET last_login_at = NOW() WHERE id = ?";
        $stmt = @$this->conn->prepare($sql);
        if ($stmt) {
            $stmt->bind_param("i", $userId);
            $stmt->execute();
            $stmt->close();
        }
    }

    private function clearLoginAttempts(string $identifier): void
    {
        if (!$this->conn) {
            return;
        }
        $sql = "DELETE FROM login_attempts WHERE identifier = ?";
        $stmt = @$this->conn->prepare($sql);
        if ($stmt) {
            $stmt->bind_param("s", $identifier);
            $stmt->execute();
            $stmt->close();
        }
    }
}

// Initialize
$loginHandler = new LoginHandler($hasValidDb ? $conn : null);
$csrfToken = $loginHandler->generateCSRFToken();
$result = ['success' => false, 'message' => '', 'field' => null];

// If DB include failed, set friendly message
if (!$dbIncluded || !$hasValidDb) {
    $result['message'] = '⚠️ Server misconfiguration: database not available. Please contact the administrator.';
    $result['success'] = false;
}

// Handle POST
if ($_SERVER['REQUEST_METHOD'] === 'POST' && empty($result['message'])) {
    $postedCsrf = trim((string)($_POST['csrf_token'] ?? ''));
    if (!$loginHandler->validateCSRFToken($postedCsrf)) {
        $result = ['success' => false, 'message' => '🛡️ Security token mismatch. Please refresh and try again.', 'field' => null];
    } else {
        $login = trim((string)($_POST['login'] ?? ''));
        $password = (string)($_POST['password'] ?? '');

        if (empty($login)) {
            $result = ['success' => false, 'message' => '📧 Username or email is required.', 'field' => 'login'];
        } elseif (empty($password)) {
            $result = ['success' => false, 'message' => '🔑 Password is required.', 'field' => 'password'];
        } else {
            $result = $loginHandler->login($login, $password);
        }

        if ($result['success']) {
            $_SESSION['flash_message'] = $result['message'];
            header('Location: protected.php'); // Redirect to the protected dashboard page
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
<title>Sign In - Your App</title>
<meta name="description" content="Sign in to your account">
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
                    <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M11 16l-4-4m0 0l4-4m-4 4h14m-5 4v-4m0 0V8a2 2 0 012-2h2a2 2 0 012 2v4m-5 4z"></path>
                </svg>
            </div>
            <h1 class="text-3xl font-bold text-gray-900 mb-2">Sign In</h1>
            <p class="text-gray-600">Welcome back! Sign in to your account</p>
        </div>

        <?php if (!empty($result['message']) || !empty($_SESSION['flash_message'])): ?>
            <div class="mb-6 animate-slide-up" role="alert">
                <div class="p-4 rounded-xl border-l-4 <?= ($result['success'] ?? false) || (strpos($_SESSION['flash_message'] ?? '', '✅') === 0) ? 'bg-green-50 border-green-400 text-green-700' : 'bg-red-50 border-red-400 text-red-700' ?>">
                    <div class="flex items-center">
                        <span class="text-sm font-medium">
                            <?= htmlspecialchars((string)($result['message'] ?? $_SESSION['flash_message'] ?? ''), ENT_QUOTES, 'UTF-8') ?>
                        </span>
                    </div>
                </div>
            </div>
            <?php unset($_SESSION['flash_message']); ?>
        <?php endif; ?>

        <form method="POST" id="loginForm" novalidate class="space-y-6">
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
                <label for="password" class="block text-sm font-semibold text-gray-800">
                    Password <span class="text-red-500" aria-label="required">*</span>
                </label>
                <div class="relative">
                    <input
                        type="password"
                        id="password"
                        name="password"
                        placeholder="Enter your password"
                        autocomplete="current-password"
                        required
                        minlength="8"
                        aria-describedby="password-error"
                        class="w-full px-4 py-3.5 pl-11 pr-12 bg-gray-50 border border-gray-200 rounded-xl focus:ring-2 focus:ring-blue-500 focus:border-transparent focus:bg-white transition-all duration-200 <?= ($result['field'] ?? '') === 'password' ? 'border-red-300 focus:ring-red-500' : '' ?>"
                    >
                    <div class="absolute inset-y-0 left-0 pl-3 flex items-center pointer-events-none">
                        <svg class="h-5 w-5 text-gray-400" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M12 15v2m-6 4h12a2 2 0 002-2v-6a2 2 0 00-2-2H6a2 2 0 00-2 2v6a2 2 0 002 2zm10-10V7a4 4 0 00-8 0v4h8z"></path></svg>
                    </div>
                </div>
                <div id="password-error" class="text-red-600 text-sm hidden" role="alert"></div>
            </div>
            
            <p class="text-sm text-right">
                <a href="reset_password.php" class="font-semibold text-blue-600 hover:text-blue-700 hover:underline transition-colors">Forgot your password?</a>
            </p>

            <button type="submit" id="submitButton" class="w-full bg-gradient-to-r from-blue-500 to-indigo-600 text-white font-semibold py-3.5 rounded-xl hover:from-blue-600 hover:to-indigo-700 focus:outline-none focus:ring-2 focus:ring-blue-500 focus:ring-offset-2 transform hover:scale-[0.98] active:scale-[0.97] transition-all duration-200 disabled:opacity-50 disabled:cursor-not-allowed">
                <span id="buttonText">Sign In</span>
                <svg id="loadingSpinner" class="hidden inline w-5 h-5 ml-2 text-white animate-spin" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                    <circle class="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" stroke-width="4"></circle>
                    <path class="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4zm2 5.291A7.962 7.962 0 014 12H0c0 3.042 1.135 5.824 3 7.938l3-2.647z"></path>
                </svg>
            </button>
        </form>

        <div class="mt-8 space-y-4">
            <div class="relative">
                <div class="absolute inset-0 flex items-center"><div class="w-full border-t border-gray-200"></div></div>
                <div class="relative flex justify-center text-sm"><span class="px-2 bg-white text-gray-500">or</span></div>
            </div>

            <div class="text-center space-y-3 text-sm">
                <p class="text-gray-600">Don't have an account? <a href="register.php" class="text-blue-600 hover:text-blue-700 font-semibold hover:underline transition-colors">Sign Up</a></p>
            </div>
        </div>
    </div>

<script>
document.addEventListener('DOMContentLoaded', function() {
    const form = document.getElementById('loginForm');
    const loginInput = document.getElementById('login');
    const passwordInput = document.getElementById('password');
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

    const checkPassword = () => {
        const isValid = passwordInput.value.trim() !== '';
        checkPassword.errorMessage = isValid ? '' : 'Password is required.';
        return isValid;
    };

    if (loginInput) loginInput.addEventListener('blur', () => validateField(loginInput, 'login-error', checkLogin));
    if (passwordInput) passwordInput.addEventListener('blur', () => validateField(passwordInput, 'password-error', checkPassword));

    if (form) {
        form.addEventListener('submit', function(e) {
            const isLoginValid = validateField(loginInput, 'login-error', checkLogin);
            const isPasswordValid = validateField(passwordInput, 'password-error', checkPassword);

            if (!isLoginValid || !isPasswordValid) {
                e.preventDefault();
                return false;
            }

            submitButton.disabled = true;
            buttonText.textContent = 'Signing in...';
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
