# Auth Gateway

Централизованный сервис аутентификации и управления пользователями. Обеспечивает SSO для всех локальных проектов через Caddy `forward_auth`.

## Стек

- **Go 1.23** (stdlib, без фреймворков)
- **MySQL 8**
- **JWT** (HS256, HttpOnly cookies)
- **bcrypt** (хэширование паролей)

## Архитектура

- JWT хранится в HttpOnly cookie `auth_token` (SameSite=Lax)
- Caddy Gateway вызывает `forward_auth /api/auth/verify` на каждый запрос
- При успешной валидации downstream-сервисы получают заголовки `X-Auth-User` и `X-Auth-Role`
- RBAC: роли `admin` (полный доступ + админка) и `user` (Dashboard + проекты)

## API

### Публичные эндпоинты

```
POST /api/auth/register    — Регистрация {username, email, password}
POST /api/auth/login       — Логин {email, password}
GET  /api/auth/verify      — Проверка JWT (для forward_auth)
POST /api/auth/logout      — Выход (удаление сессии + очистка cookie)
GET  /api/auth/me          — Данные текущего пользователя
```

### Админские эндпоинты (role: admin)

```
GET    /api/admin/users           — Список пользователей
POST   /api/admin/users/create    — Создать пользователя
DELETE /api/admin/users/:id       — Soft delete пользователя
PATCH  /api/admin/users/:id/role  — Изменить роль {role: "admin"|"user"}
GET    /api/admin/stats           — Статистика
GET    /api/admin/audit           — Аудит-лог
```

## База данных

| Таблица | Назначение |
|---------|-----------|
| `users` | Пользователи (username, email, password_hash, role, soft delete) |
| `sessions` | Активные сессии (token_hash, IP, user_agent, expires_at) |
| `audit_log` | Лог действий (login, logout, register, CRUD пользователей) |

### Миграции

- `001_initial.sql` — исходная схема
- `002_add_auth.sql` — password_hash, role
- `003_sessions.sql` — таблица сессий
- `004_audit_log.sql` — аудит-лог

## Фронтенд

Admin Panel — SPA для управления пользователями (требует role: admin):
- Логин
- Список пользователей с переключением ролей
- Аудит-лог
- Статистика

## Seed-данные

| Пользователь | Email | Пароль | Роль |
|-------------|-------|--------|------|
| admin | admin@example.com | changeme123 | admin |

## Запуск

### Standalone (только Auth Gateway)

```bash
cp .env.example .env
# Отредактировать .env — обязательно задать JWT_SECRET
docker-compose up -d --build
```

### В составе Unified Platform

Auth Gateway запускается как сервис в `Productivity/docker-compose.yaml`:

```bash
cd ../Productivity
make up      # core: Dashboard + Auth Gateway
make up-all  # все проекты
```

## Переменные окружения

См. `.env.example`:

| Переменная | Описание |
|-----------|----------|
| `DB_ROOT_PASSWORD` | Пароль root MySQL |
| `DB_USER` | Пользователь БД |
| `DB_PASSWORD` | Пароль пользователя БД |
| `DB_NAME` | Имя базы данных |
| `JWT_SECRET` | Секрет для подписи JWT (мин. 32 символа) |
| `ENVIRONMENT` | `production` / `development` |
| `DOMAIN` | Домен (`localhost` для локальной разработки) |

## Структура проекта

```
backend/
├── cmd/server/main.go          # Точка входа
├── internal/
│   ├── auth/jwt.go             # JWT подпись и валидация
│   ├── config/config.go        # Конфигурация из env
│   ├── database/database.go    # Подключение к MySQL
│   ├── handlers/
│   │   ├── auth.go             # Auth endpoints
│   │   └── admin.go            # Admin endpoints
│   ├── middleware/middleware.go # RequireAuth, RequireRole
│   └── models/user.go          # Модели данных
├── migrations/                 # SQL миграции
├── Dockerfile
├── go.mod / go.sum
frontend/
├── src/                        # Admin Panel SPA
├── public/
├── build.js
└── Dockerfile
```
