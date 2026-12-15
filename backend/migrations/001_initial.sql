CREATE TABLE IF NOT EXISTS users (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    username VARCHAR(255) NOT NULL UNIQUE,
    email VARCHAR(255) NOT NULL UNIQUE,
    password_hash VARCHAR(255) NOT NULL DEFAULT '',
    role ENUM('admin','user') NOT NULL DEFAULT 'user',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    deleted_at TIMESTAMP NULL,
    INDEX idx_username (username),
    INDEX idx_email (email),
    INDEX idx_deleted_at (deleted_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

INSERT INTO users (username, email, password_hash, role) VALUES
    ('admin', 'admin@example.com', '$2a$12$D3KPEJni6WxcMxKqIj4EI.dBojikLnY51Nx/vuKlRqqJSpjW8L89K', 'admin'),
    ('user1', 'user1@example.com', '$2a$12$D3KPEJni6WxcMxKqIj4EI.dBojikLnY51Nx/vuKlRqqJSpjW8L89K', 'user'),
    ('user2', 'user2@example.com', '$2a$12$D3KPEJni6WxcMxKqIj4EI.dBojikLnY51Nx/vuKlRqqJSpjW8L89K', 'user')
ON DUPLICATE KEY UPDATE username=username;
