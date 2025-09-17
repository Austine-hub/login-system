# Secure PHP Login System

This is a secure, object-oriented PHP authentication system featuring user registration, login, logout, and password reset functionality. It is designed with modern security practices in mind, including prepared statements to prevent SQL injection, CSRF tokens for form protection, and password hashing.

---

### Key Features
* **User Registration**: Allows new users to create an account with a unique username or email.
* **Secure Login**: Authenticates users against the database using password hashing.
* **Brute-Force Protection**: Implements a login attempt lockout mechanism based on a user's login identifier to prevent malicious attacks.
* **Password Reset**: Provides a mechanism for users to reset their password.
* **Session Management**: Securely manages user sessions to protect access to private pages.
* **CSRF Protection**: All forms are protected with a Cross-Site Request Forgery (CSRF) token.

---

### Prerequisites
* A web server with **PHP 8.0+**
* **MySQL** or a compatible database (like MariaDB)
* **Composer** (optional, for managing dependencies in larger projects)

---

### Installation

1.  **Clone the repository:**

    ```sh
    git clone [https://github.com/your-username/your-repo-name.git](https://github.com/your-username/your-repo-name.git)
    cd your-repo-name
    ```

2.  **Database Setup:**
    Create a new database for your application (e.g., `myapp`). Then, run the following SQL commands to create the necessary `users` and `login_attempts` tables.

    ```sql
    --
    -- Table structure for table `users`
    --
    CREATE TABLE `users` (
      `id` bigint(20) UNSIGNED NOT NULL AUTO_INCREMENT,
      `username` varchar(100) COLLATE utf8mb4_unicode_ci NOT NULL,
      `password_hash` varchar(255) COLLATE utf8mb4_unicode_ci NOT NULL,
      `email` varchar(320) COLLATE utf8mb4_unicode_ci DEFAULT NULL,
      `status` enum('active','inactive','suspended','deleted') COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT 'active',
      `deleted_at` timestamp NULL DEFAULT NULL,
      `created_at` timestamp NOT NULL DEFAULT current_timestamp(),
      `updated_at` timestamp NOT NULL DEFAULT current_timestamp() ON UPDATE current_timestamp(),
      `last_login_at` timestamp NULL DEFAULT NULL,
      PRIMARY KEY (`id`),
      UNIQUE KEY `username` (`username`),
      UNIQUE KEY `email` (`email`),
      KEY `idx_username_status` (`username`,`status`),
      KEY `idx_email_status` (`email`,`status`),
      KEY `idx_status_created` (`status`,`created_at`)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

    --
    -- Table structure for table `login_attempts`
    --
    CREATE TABLE `login_attempts` (
      `identifier` varchar(255) NOT NULL,
      `attempt_count` int(11) NOT NULL DEFAULT 0,
      `last_attempt_at` datetime NOT NULL,
      PRIMARY KEY (`identifier`)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
    ```
    [cite_start](Note: The `login_attempts` table schema was derived from the `login_attempts.pdf` [cite: 5] [cite_start]and `users` table schema from `users.pdf` [cite: 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63, 64, 65, 66, 67, 68, 69, 70, 71, 72, 73, 74, 75, 76, 77, 78, 79, 80, 81, 82, 83, 84, 85, 86, 87, 88, 89, 90, 91, 92, 93, 94, 95, 96, 97, 98, 99, 100, 101, 102, 103, 104, 105, 106, 107, 108, 109, 110, 111, 112, 113, 114, 115, 116, 117, 118, 119, 120, 121, 122, 123, 124, 125, 126, 127, 128, 129]).

3.  **Configure Database Connection:**
    Create a new file named `db.php` inside the `config/` directory. This file is intentionally not included in the repository for security reasons. Add your database credentials to the file as follows:

    ```php
    <?php
    $host = 'localhost';
    $user = 'your_username';
    $password = 'your_password';
    $database = 'myapp';

    $conn = new mysqli($host, $user, $password, $database);

    if ($conn->connect_error) {
        die("Connection failed: " . $conn->connect_error);
    }
    ```
    *Replace the placeholder values with your actual database credentials.*

---

### Usage

1.  Open your browser and navigate to the project's public directory.
2.  Start with `register.php` to create a new user account.
3.  Log in using `login.php` with your new credentials. You will be redirected to the `protected.php` dashboard upon a successful login.
4.  To log out, click the "Log Out" link on the `protected.php` page.