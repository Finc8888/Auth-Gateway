-- Idempotent: add password_hash and role if missing (for DBs created with old 001)
SET @col_exists = (SELECT COUNT(*) FROM information_schema.columns
    WHERE table_schema = DATABASE() AND table_name = 'users' AND column_name = 'password_hash');
SET @sql = IF(@col_exists = 0,
    'ALTER TABLE users ADD COLUMN password_hash VARCHAR(255) NOT NULL DEFAULT \'\'',
    'SELECT 1');
PREPARE stmt FROM @sql;
EXECUTE stmt;
DEALLOCATE PREPARE stmt;

SET @col_exists = (SELECT COUNT(*) FROM information_schema.columns
    WHERE table_schema = DATABASE() AND table_name = 'users' AND column_name = 'role');
SET @sql = IF(@col_exists = 0,
    'ALTER TABLE users ADD COLUMN role ENUM(\'admin\',\'user\') NOT NULL DEFAULT \'user\'',
    'SELECT 1');
PREPARE stmt FROM @sql;
EXECUTE stmt;
DEALLOCATE PREPARE stmt;

UPDATE users SET role = 'admin' WHERE username = 'admin' AND role = 'user';

UPDATE users SET password_hash = '$2a$12$D3KPEJni6WxcMxKqIj4EI.dBojikLnY51Nx/vuKlRqqJSpjW8L89K'
WHERE password_hash = '';
