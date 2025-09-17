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

class RegistrationHandler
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

    public function register(string $username, string $email, string $password): array
    {
        if (!$this->conn) {
            return [
                'success' => false,
                'message' => '⚠️ Server configuration error. Please contact the administrator.',
                'field' => null
            ];
        }

        // --- Input Validation ---
        if (empty($username)) {
            return ['success' => false, 'message' => '👤 Username is required.', 'field' => 'username'];
        }
        if (strlen($username) < 3) {
            return ['success' => false, 'message' => '👤 Username must be at least 3 characters.', 'field' => 'username'];
        }
        if (!preg_match("/^[a-zA-Z0-9_]+$/", $username)) {
            return ['success' => false, 'message' => '❌ Username can only contain letters, numbers, and underscores.', 'field' => 'username'];
        }
        if (empty($email)) {
            return ['success' => false, 'message' => '📧 Email is required.', 'field' => 'email'];
        }
        if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
            return ['success' => false, 'message' => '❌ Invalid email format.', 'field' => 'email'];
        }
        if (empty($password)) {
            return ['success' => false, 'message' => '🔑 Password is required.', 'field' => 'password'];
        }
        if (strlen($password) < 8) {
            return ['success' => false, 'message' => '🔑 Password must be at least 8 characters.', 'field' => 'password'];
        }

        // --- Check for existing user with Prepared Statements ---
        $sql = "SELECT id FROM users WHERE username = ? OR email = ? LIMIT 1";
        $stmt = @$this->conn->prepare($sql);
        if (!$stmt) {
            error_log("Registration prepare failed: " . $this->conn->error);
            return ['success' => false, 'message' => '⚠️ Server error. Please try again later.', 'field' => null];
        }
        $stmt->bind_param('ss', $username, $email);
        $stmt->execute();
        $stmt->store_result();
        if ($stmt->num_rows > 0) {
            $stmt->close();
            return ['success' => false, 'message' => '❌ Username or email already exists!', 'field' => null];
        }
        $stmt->close();
        
        // --- Hash Password & Insert User ---
        $password_hash = password_hash($password, PASSWORD_DEFAULT);
        $sql = "INSERT INTO users (username, email, password_hash, created_at, updated_at) VALUES (?, ?, ?, NOW(), NOW())";
        $stmt = @$this->conn->prepare($sql);
        if (!$stmt) {
            error_log("Registration insert prepare failed: " . $this->conn->error);
            return ['success' => false, 'message' => '⚠️ Server error. Please try again later.', 'field' => null];
        }
        $stmt->bind_param("sss", $username, $email, $password_hash);
        if ($stmt->execute()) {
            return ['success' => true, 'message' => '✅ Registration successful! Please log in.', 'user_id' => $stmt->insert_id];
        } else {
            error_log("Registration insert failed: " . $this->conn->error);
            return ['success' => false, 'message' => '⚠️ Server error. Please try again later.', 'field' => null];
        }
    }
}

// Initialize
$registrationHandler = new RegistrationHandler($hasValidDb ? $conn : null);
$csrfToken = $registrationHandler->generateCSRFToken();
$result = ['success' => false, 'message' => '', 'field' => null];

// If DB include failed, set friendly message
if (!$dbIncluded || !$hasValidDb) {
    $result['message'] = '⚠️ Server misconfiguration: database not available. Please contact the administrator.';
    $result['success'] = false;
}

// Handle POST
if ($_SERVER['REQUEST_METHOD'] === 'POST' && empty($result['message'])) {
    $postedCsrf = trim((string)($_POST['csrf_token'] ?? ''));
    if (!$registrationHandler->validateCSRFToken($postedCsrf)) {
        $result = ['success' => false, 'message' => '🛡️ Security token mismatch. Please refresh and try again.', 'field' => null];
    } else {
        $username = trim((string)($_POST['username'] ?? ''));
        $email = trim((string)($_POST['email'] ?? ''));
        $password = (string)($_POST['password'] ?? '');
        $confirmPassword = (string)($_POST['confirm_password'] ?? '');

        if ($password !== $confirmPassword) {
            $result = ['success' => false, 'message' => '❌ Passwords do not match.', 'field' => 'confirm_password'];
        } else {
            $result = $registrationHandler->register($username, $email, $password);
            if ($result['success']) {
                $_SESSION['flash_message'] = $result['message'];
                header('Location: login.php');
                exit;
            }
        }
    }
}

?>
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>Sign Up - Your App</title>
<meta name="description" content="Create a new account to access your dashboard">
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
                    <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M18 9v3m0 0v3m0-3h3m-3 0h-3m-2-5a4 4 0 11-8 0 4 4 0 018 0zM12 14a7 7 0 00-7 7h14a7 7 0 00-7-7z"></path>
                </svg>
            </div>
            <h1 class="text-3xl font-bold text-gray-900 mb-2">Create an Account</h1>
            <p class="text-gray-600">Sign up to get started with your new account</p>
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

        <form method="POST" id="registerForm" novalidate class="space-y-6">
            <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrfToken, ENT_QUOTES, 'UTF-8') ?>">

            <div class="space-y-2">
                <label for="username" class="block text-sm font-semibold text-gray-800">
                    Username <span class="text-red-500" aria-label="required">*</span>
                </label>
                <div class="relative">
                    <input
                        type="text"
                        id="username"
                        name="username"
                        value="<?= htmlspecialchars((string)($_POST['username'] ?? ''), ENT_QUOTES, 'UTF-8') ?>"
                        placeholder="Choose a username"
                        autocomplete="username"
                        required
                        aria-describedby="username-error"
                        class="w-full px-4 py-3.5 pl-11 bg-gray-50 border border-gray-200 rounded-xl focus:ring-2 focus:ring-blue-500 focus:border-transparent focus:bg-white transition-all duration-200 <?= ($result['field'] ?? '') === 'username' ? 'border-red-300 focus:ring-red-500' : '' ?>"
                    >
                    <div class="absolute inset-y-0 left-0 pl-3 flex items-center pointer-events-none">
                        <svg class="h-5 w-5 text-gray-400" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M16 7a4 4 0 11-8 0 4 4 0 018 0zM12 14a7 7 0 00-7 7h14a7 7 0 00-7-7z"></path></svg>
                    </div>
                </div>
                <div id="username-error" class="text-red-600 text-sm hidden" role="alert"></div>
            </div>

            <div class="space-y-2">
                <label for="email" class="block text-sm font-semibold text-gray-800">
                    Email Address <span class="text-red-500" aria-label="required">*</span>
                </label>
                <div class="relative">
                    <input
                        type="email"
                        id="email"
                        name="email"
                        value="<?= htmlspecialchars((string)($_POST['email'] ?? ''), ENT_QUOTES, 'UTF-8') ?>"
                        placeholder="you@example.com"
                        autocomplete="email"
                        required
                        aria-describedby="email-error"
                        class="w-full px-4 py-3.5 pl-11 bg-gray-50 border border-gray-200 rounded-xl focus:ring-2 focus:ring-blue-500 focus:border-transparent focus:bg-white transition-all duration-200 <?= ($result['field'] ?? '') === 'email' ? 'border-red-300 focus:ring-red-500' : '' ?>"
                    >
                    <div class="absolute inset-y-0 left-0 pl-3 flex items-center pointer-events-none">
                        <svg class="h-5 w-5 text-gray-400" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M16 12a4 4 0 10-8 0 4 4 0 008 0zm0 0v1a3 3 0 003 3h4M4 16a3 3 0 013-3h4"></path></svg>
                    </div>
                </div>
                <div id="email-error" class="text-red-600 text-sm hidden" role="alert"></div>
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
                        placeholder="Create a strong password"
                        autocomplete="new-password"
                        required
                        minlength="8"
                        aria-describedby="password-error"
                        class="w-full px-4 py-3.5 pl-11 pr-12 bg-gray-50 border border-gray-200 rounded-xl focus:ring-2 focus:ring-blue-500 focus:border-transparent focus:bg-white transition-all duration-200 <?= ($result['field'] ?? '') === 'password' ? 'border-red-300 focus:ring-red-500' : '' ?>"
                    >
                    <div class="absolute inset-y-0 left-0 pl-3 flex items-center pointer-events-none">
                        <svg class="h-5 w-5 text-gray-400" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M12 15v2m-6 4h12a2 2 0 002-2v-6a2 2 0 00-2-2H6a2 2 0 00-2 2v6a2 2 0 002 2zm10-10V7a4 4 0 00-8 0v4h8z"></path></svg>
                    </div>
                    <button type="button" id="togglePassword" class="absolute inset-y-0 right-0 pr-3 flex items-center text-gray-400 hover:text-gray-600 focus:outline-none focus:text-gray-600 transition-colors" aria-label="Toggle password visibility">
                        <svg id="eyeIcon" class="h-5 w-5" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M15 12a3 3 0 11-6 0 3 3 0 016 0z"></path><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M2.458 12C3.732 7.943 7.523 5 12 5c4.478 0 8.268 2.943 9.542 7-1.274 4.057-5.064 7-9.542 7-4.477 0-8.268-2.943-9.542-7z"></path></svg>
                        <svg id="eyeOffIcon" class="h-5 w-5 hidden" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M13.875 18.825A10.05 10.05 0 0112 19c-4.478 0-8.268-2.943-9.543-7a9.97 9.97 0 011.563-3.029m5.858.908a3 3 0 114.243 4.243M9.878 9.878l4.242 4.242M9.878 9.878L3 3m6.878 6.878L21 21"></path></svg>
                    </button>
                </div>
                <div id="password-error" class="text-red-600 text-sm hidden" role="alert"></div>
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
                        placeholder="Re-enter your password"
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
                <span id="buttonText">Create Account</span>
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
                <p class="text-gray-600">Already have an account? <a href="login.php" class="text-blue-600 hover:text-blue-700 font-semibold hover:underline transition-colors">Sign In</a></p>
            </div>
        </div>
    </div>

<script>
document.addEventListener('DOMContentLoaded', function() {
    const form = document.getElementById('registerForm');
    const usernameInput = document.getElementById('username');
    const emailInput = document.getElementById('email');
    const passwordInput = document.getElementById('password');
    const confirmPasswordInput = document.getElementById('confirm_password');
    const toggleButton = document.getElementById('togglePassword');
    const submitButton = document.getElementById('submitButton');
    const buttonText = document.getElementById('buttonText');
    const loadingSpinner = document.getElementById('loadingSpinner');
    const eyeIcon = document.getElementById('eyeIcon');
    const eyeOffIcon = document.getElementById('eyeOffIcon');

    if (toggleButton) {
        toggleButton.addEventListener('click', function() {
            const isPassword = passwordInput.type === 'password';
            passwordInput.type = isPassword ? 'text' : 'password';
            confirmPasswordInput.type = isPassword ? 'text' : 'password';
            eyeIcon.classList.toggle('hidden', isPassword);
            eyeOffIcon.classList.toggle('hidden', !isPassword);
        });
    }

    function validateField(field, errorId, validationFn) {
        const errorElement = document.getElementById(errorId);
        const isValid = validationFn();
        if (!isValid) {
            field.classList.add('border-red-300', 'focus:ring-red-500');
            field.classList.remove('border-gray-200', 'focus:ring-blue-500');
            errorElement.classList.remove('hidden');
        } else {
            field.classList.remove('border-red-300', 'focus:ring-red-500');
            field.classList.add('border-gray-200', 'focus:ring-blue-500');
            errorElement.classList.add('hidden');
        }
        return isValid;
    }

    if (usernameInput) {
        usernameInput.addEventListener('blur', function() {
            validateField(usernameInput, 'username-error', function() {
                if (usernameInput.value.trim() === '') {
                    document.getElementById('username-error').textContent = 'Username is required';
                    return false;
                }
                if (usernameInput.value.length < 3) {
                    document.getElementById('username-error').textContent = 'Username must be at least 3 characters';
                    return false;
                }
                return true;
            });
        });
    }

    if (emailInput) {
        emailInput.addEventListener('blur', function() {
            validateField(emailInput, 'email-error', function() {
                if (emailInput.value.trim() === '') {
                    document.getElementById('email-error').textContent = 'Email is required';
                    return false;
                }
                const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
                if (!emailRegex.test(emailInput.value.trim())) {
                    document.getElementById('email-error').textContent = 'Invalid email format';
                    return false;
                }
                return true;
            });
        });
    }

    function checkPassword() {
        if (passwordInput.value === '') {
            document.getElementById('password-error').textContent = 'Password is required';
            return false;
        }
        if (passwordInput.value.length < 8) {
            document.getElementById('password-error').textContent = 'Password must be at least 8 characters';
            return false;
        }
        return true;
    }

    function checkConfirmPassword() {
        if (confirmPasswordInput.value === '') {
            document.getElementById('confirm-password-error').textContent = 'Please confirm your password';
            return false;
        }
        if (passwordInput.value !== confirmPasswordInput.value) {
            document.getElementById('confirm-password-error').textContent = 'Passwords do not match';
            return false;
        }
        return true;
    }

    if (passwordInput) {
        passwordInput.addEventListener('input', function() {
            validateField(passwordInput, 'password-error', checkPassword);
            validateField(confirmPasswordInput, 'confirm-password-error', checkConfirmPassword);
        });
    }

    if (confirmPasswordInput) {
        confirmPasswordInput.addEventListener('input', function() {
            validateField(confirmPasswordInput, 'confirm-password-error', checkConfirmPassword);
        });
    }

    if (form) {
        form.addEventListener('submit', function(e) {
            submitButton.disabled = true;
            buttonText.textContent = 'Registering...';
            loadingSpinner.classList.remove('hidden');

            const isUsernameValid = validateField(usernameInput, 'username-error', () => usernameInput.value.trim().length >= 3 && /^[a-zA-Z0-9_]+$/.test(usernameInput.value.trim()));
            const isEmailValid = validateField(emailInput, 'email-error', () => emailInput.value.trim() !== '' && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(emailInput.value.trim()));
            const isPasswordValid = validateField(passwordInput, 'password-error', checkPassword);
            const isConfirmPasswordValid = validateField(confirmPasswordInput, 'confirm-password-error', checkConfirmPassword);

            if (!isUsernameValid || !isEmailValid || !isPasswordValid || !isConfirmPasswordValid) {
                e.preventDefault();
                submitButton.disabled = false;
                buttonText.textContent = 'Create Account';
                loadingSpinner.classList.add('hidden');
            }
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



