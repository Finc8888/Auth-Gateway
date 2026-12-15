CREATE TABLE IF NOT EXISTS user_permissions (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    user_id BIGINT NOT NULL,
    permission VARCHAR(50) NOT NULL,
    granted_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    UNIQUE KEY uk_user_perm (user_id, permission),
    INDEX idx_user_id (user_id),
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Admin gets all permissions
INSERT INTO user_permissions (user_id, permission)
SELECT id, 'dashboard' FROM users WHERE role = 'admin' AND deleted_at IS NULL
ON DUPLICATE KEY UPDATE permission=permission;

INSERT INTO user_permissions (user_id, permission)
SELECT id, 'chat' FROM users WHERE role = 'admin' AND deleted_at IS NULL
ON DUPLICATE KEY UPDATE permission=permission;

INSERT INTO user_permissions (user_id, permission)
SELECT id, 'jobs' FROM users WHERE role = 'admin' AND deleted_at IS NULL
ON DUPLICATE KEY UPDATE permission=permission;

INSERT INTO user_permissions (user_id, permission)
SELECT id, 'blog' FROM users WHERE role = 'admin' AND deleted_at IS NULL
ON DUPLICATE KEY UPDATE permission=permission;

INSERT INTO user_permissions (user_id, permission)
SELECT id, 'admin' FROM users WHERE role = 'admin' AND deleted_at IS NULL
ON DUPLICATE KEY UPDATE permission=permission;

-- Existing regular users get dashboard permission
INSERT INTO user_permissions (user_id, permission)
SELECT id, 'dashboard' FROM users WHERE role = 'user' AND deleted_at IS NULL
ON DUPLICATE KEY UPDATE permission=permission;
