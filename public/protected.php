<?php
declare(strict_types=1);

session_start();

// Require login
if (empty($_SESSION['user_id'])) {
    $_SESSION['flash']['error'] = 'Please log in to access the dashboard.';
    header('Location: login.php');
    exit;
}

// Flash helper
function getFlash(string $key): ?string {
    if (!empty($_SESSION['flash'][$key])) {
        $msg = $_SESSION['flash'][$key];
        unset($_SESSION['flash'][$key]);
        return $msg;
    }
    return null;
}

$username = htmlspecialchars($_SESSION['username'] ?? 'Guest');
?>
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <title>Dashboard</title>
  <script src="https://cdn.tailwindcss.com"></script>
</head>
<body class="min-h-screen bg-gray-100 flex items-center justify-center">
  <div class="w-full max-w-lg bg-white p-8 rounded-xl shadow-md">
    <h1 class="text-2xl font-bold mb-4">Welcome, <?= $username ?>!</h1>

    <?php if ($msg = getFlash('success')): ?>
      <div class="bg-green-100 text-green-700 px-4 py-2 mb-4 rounded"><?= htmlspecialchars($msg) ?></div>
    <?php endif; ?>

    <p class="mb-4">This is your protected dashboard page. Only logged-in users can see this.</p>

<div class="flex gap-4">
  <a href="logout.php"
     class="inline-block bg-red-600 hover:bg-red-700 text-white font-semibold px-4 py-2 rounded-lg transition">
     Log Out
  </a>

  <a href="services.php"
     class="inline-block bg-green-600 hover:bg-green-700 text-white font-semibold px-4 py-2 rounded-lg transition">
     Proceed to Our Services
  </a>
</div>

  </div>
</body>
</html>




