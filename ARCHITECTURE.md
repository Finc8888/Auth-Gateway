# ARCHITECTURE.md — Auth Gateway (Economicon)

> Централизованный сервис аутентификации и управления пользователями для платформы Productivity Dashboard.

---

## 1. Обзор системы

Auth Gateway — это монолитный Go-сервис, выполняющий роль единого центра аутентификации для всех проектов платформы. Сервис предоставляет REST API для регистрации, авторизации, управления пользователями и аудита действий.

**Стек:** Go 1.23 (stdlib `net/http`) · MySQL 8.0 · Vanilla JS SPA · Caddy 2 · Docker

---

## 2. Диаграмма компонентов (C4 — Container Level)

```
┌─────────────────────────────────────────────────────────────┐
│                     Auth Gateway System                      │
│                                                              │
│  ┌──────────────────┐       ┌──────────────────────────┐    │
│  │   Admin Panel     │       │   Auth API (Go :8080)    │    │
│  │   (JS SPA)        │──────▶│                          │    │
│  │   Caddy :80       │       │  /api/auth/*  (public)   │    │
│  └──────────────────┘       │  /api/admin/* (protected) │    │
│                              │  /api/health  (probe)     │    │
│                              └────────────┬─────────────┘    │
│                                           │                  │
│                                           ▼                  │
│                              ┌──────────────────────────┐    │
│                              │     MySQL 8.0             │    │
│                              │  ┌────────┐ ┌──────────┐ │    │
│                              │  │ users  │ │ sessions │ │    │
│                              │  └────────┘ └──────────┘ │    │
│                              │  ┌───────────┐           │    │
│                              │  │ audit_log │           │    │
│                              │  └───────────┘           │    │
│                              └──────────────────────────┘    │
└─────────────────────────────────────────────────────────────┘
```

---

## 3. Архитектура бэкенда

### 3.1 Структура пакетов

```
backend/
├── cmd/server/
│   └── main.go              # Точка входа, роутинг, graceful shutdown
├── internal/
│   ├── auth/
│   │   └── jwt.go           # JWT: sign, parse, hash (HS256)
│   ├── config/
│   │   └── config.go        # Конфигурация из ENV
│   ├── database/
│   │   └── database.go      # MySQL подключение, миграции
│   ├── handlers/
│   │   ├── auth.go          # Register, Login, Verify, Logout, Me
│   │   ├── admin.go         # CRUD пользователей, статистика, аудит
│   │   └── api.go           # Health, публичный API
│   ├── middleware/
│   │   └── middleware.go    # CORS, Logger, RateLimit, RequireAuth, RequireRole
│   └── models/
│       └── user.go          # User struct, bcrypt SetPassword/CheckPassword
└── migrations/
    ├── 001_initial.sql      # users + seed data
    ├── 002_add_auth.sql     # password_hash, role (idempotent)
    ├── 003_sessions.sql     # sessions table
    └── 004_audit_log.sql    # audit_log table
```

### 3.2 Диаграмма зависимостей пакетов

```mermaid
graph TD
    MAIN["cmd/server/main.go"] --> CONFIG["internal/config"]
    MAIN --> DATABASE["internal/database"]
    MAIN --> HANDLERS["internal/handlers"]
    MAIN --> MIDDLEWARE["internal/middleware"]

    HANDLERS --> MODELS["internal/models"]
    HANDLERS --> AUTH["internal/auth"]
    HANDLERS --> CONFIG

    MIDDLEWARE --> AUTH
    MIDDLEWARE --> CONFIG

    MODELS --> |"bcrypt"| CRYPTO["golang.org/x/crypto"]
    AUTH --> |"jwt"| JWT["golang-jwt/jwt/v5"]
    DATABASE --> |"mysql"| DRIVER["go-sql-driver/mysql"]
```

### 3.3 Цепочка middleware

```mermaid
flowchart LR
    REQ["HTTP Request"] --> CORS["CORS"]
    CORS --> LOG["Logger"]
    LOG --> RATE["RateLimit<br/>100 req/min/IP"]
    RATE --> MUX["ServeMux"]

    MUX -->|"/api/auth/*"| PUB["Public Handlers"]
    MUX -->|"/api/admin/*"| RAUTH["RequireAuth"]
    RAUTH --> RROLE["RequireRole(admin)"]
    RROLE --> ADM["Admin Handlers"]
```

---

## 4. Модель данных (ER-диаграмма)

```mermaid
erDiagram
    users {
        BIGINT id PK "AUTO_INCREMENT"
        VARCHAR username UK "NOT NULL, 3-50 символов"
        VARCHAR email UK "NOT NULL, уникальный"
        VARCHAR password_hash "NOT NULL, bcrypt cost=12"
        ENUM role "admin | user (default: user)"
        TIMESTAMP created_at "DEFAULT CURRENT_TIMESTAMP"
        TIMESTAMP updated_at "ON UPDATE CURRENT_TIMESTAMP"
        TIMESTAMP deleted_at "NULL — soft delete"
    }

    sessions {
        BIGINT id PK "AUTO_INCREMENT"
        BIGINT user_id FK "→ users.id ON DELETE CASCADE"
        VARCHAR token_hash UK "SHA-256 хэш JWT, 64 символа"
        VARCHAR ip "45 символов, IPv4/IPv6"
        VARCHAR user_agent "512 символов"
        TIMESTAMP expires_at "NOT NULL, индекс"
        TIMESTAMP created_at "DEFAULT CURRENT_TIMESTAMP"
    }

    audit_log {
        BIGINT id PK "AUTO_INCREMENT"
        BIGINT user_id "NULL для анонимных действий"
        VARCHAR action "50 символов: login, logout, register, login_failed"
        VARCHAR target "255 символов: email или ресурс"
        VARCHAR ip "45 символов"
        TIMESTAMP created_at "DEFAULT CURRENT_TIMESTAMP, индекс"
    }

    users ||--o{ sessions : "has active"
    users ||--o{ audit_log : "generates"
```

### 4.1 Индексы

| Таблица | Индекс | Тип | Назначение |
|---------|--------|-----|-----------|
| `users` | `username` | UNIQUE | Уникальность имени |
| `users` | `email` | UNIQUE | Уникальность email |
| `users` | `deleted_at` | INDEX | Фильтрация активных |
| `sessions` | `token_hash` | UNIQUE | Быстрый поиск сессии |
| `sessions` | `user_id` | INDEX | FK + поиск сессий пользователя |
| `sessions` | `expires_at` | INDEX | Очистка истекших |
| `audit_log` | `user_id` | INDEX | Фильтрация по пользователю |
| `audit_log` | `action` | INDEX | Фильтрация по типу |
| `audit_log` | `created_at` | INDEX | Сортировка по времени |

---

## 5. API-контракт

### 5.1 Публичные эндпоинты

```
GET  /api/health                    → { status: "healthy" }

POST /api/auth/register             → 201 { token, user }
     Body: { username, email, password }
     Cookie: auth_token (HttpOnly, SameSite=Lax, 24h)

POST /api/auth/login                → 200 { token, user }
     Body: { email, password }
     Cookie: auth_token

GET  /api/auth/verify               → 200 { status: "ok" }
     Headers: X-Auth-User, X-Auth-Role, X-Auth-Username
     Sliding refresh: если TTL < 2ч → новый токен

POST /api/auth/logout               → 200 { message }
     Удаляет сессию, очищает cookie

GET  /api/auth/me                   → 200 { id, username, email, role }
```

### 5.2 Защищённые эндпоинты (RequireAuth + RequireRole("admin"))

```
GET    /api/admin/users             → 200 [{ id, username, email, role, created_at, deleted_at }]
POST   /api/admin/users/create      → 201 { user }
       Body: { username, email, password, role }
DELETE /api/admin/users/{id}        → 200 { message }  (soft delete)
PATCH  /api/admin/users/{id}/role   → 200 { message }
       Body: { role: "admin" | "user" }
GET    /api/admin/stats             → 200 { total_users, active_users, active_sessions }
GET    /api/admin/audit             → 200 [{ id, user_id, username, action, target, ip, created_at }]
```

---

## 6. Потоки аутентификации

> **Регистрация и вход для всех проектов** (Gladys Chat, Job Statistics, Gladys Blog) осуществляется
> централизованно через **Dashboard UI** (Productivity Dashboard). Auth Gateway — единый источник
> истинности для пользователей. Downstream-проекты хранят `auth_user_id` для привязки данных к пользователю.

### 6.1 Регистрация / Вход

```mermaid
sequenceDiagram
    actor U as Пользователь
    participant F as Frontend
    participant A as Auth API
    participant DB as MySQL

    U->>F: Заполняет форму
    F->>A: POST /api/auth/login {email, password}
    A->>DB: SELECT * FROM users WHERE email = ?
    A->>A: bcrypt.Compare(password, hash)
    alt Пароль верный
        A->>A: jwt.Sign(user, secret) → token
        A->>A: sha256(token) → token_hash
        A->>DB: INSERT INTO sessions (user_id, token_hash, ip, user_agent, expires_at)
        A->>DB: INSERT INTO audit_log (user_id, action='login', target=email, ip)
        A-->>F: 200 + Set-Cookie: auth_token=JWT
        F-->>U: Показать Dashboard
    else Пароль неверный
        A->>DB: INSERT INTO audit_log (action='login_failed', target=email, ip)
        A-->>F: 401 { error: "Invalid credentials" }
        F-->>U: Показать ошибку
    end
```

### 6.2 Верификация токена (forward_auth)

```mermaid
sequenceDiagram
    participant C as Caddy Gateway
    participant A as Auth API
    participant DB as MySQL

    C->>A: GET /api/auth/verify (Cookie: auth_token)
    A->>A: jwt.Parse(token, secret) → claims
    alt Токен валиден
        A->>A: sha256(token) → hash
        A->>DB: SELECT * FROM sessions WHERE token_hash = ? AND expires_at > NOW()
        alt Сессия существует
            A-->>C: 200 + X-Auth-User + X-Auth-Role
            Note over A: Если TTL < 2ч → sliding refresh
        else Сессия не найдена
            A-->>C: 401
        end
    else Токен невалиден/истёк
        A-->>C: 401
    end
```

---

## 7. Безопасность

```mermaid
mindmap
  root((Безопасность))
    Пароли
      bcrypt cost=12
      Минимум 6 символов
      Хэш в БД, не plaintext
    JWT
      HS256 подпись
      24ч TTL
      Sliding refresh < 2ч
      SHA-256 хэш в sessions
    Cookie
      HttpOnly
      SameSite=Lax
      Path=/
    RBAC
      admin → полный доступ
      user → Dashboard + проекты
    Rate Limiting
      100 req/min/IP
      In-memory счётчик
    Soft Delete
      deleted_at вместо DELETE
      Каскадное удаление сессий
    Аудит
      Все auth-действия
      IP + User-Agent
```

---

## 8. Архитектура фронтенда (Admin Panel)

### 8.1 Структура модулей

```
frontend/
├── src/
│   ├── index.js       # Bootstrap: authMe → login | admin panel
│   ├── api.js         # API-клиент: fetch + credentials: include
│   └── admin.js       # SPA: tabs (Users, Audit, Stats)
├── public/
│   ├── index.html     # SPA entry point
│   └── style.css      # Dark theme, responsive
└── build.js           # esbuild: bundle + minify
```

### 8.2 Диаграмма состояний UI

```mermaid
stateDiagram-v2
    [*] --> CheckAuth: Загрузка страницы
    CheckAuth --> Login: Нет токена / 401
    CheckAuth --> AccessDenied: role != admin
    CheckAuth --> AdminPanel: role == admin

    Login --> CheckAuth: Успешный вход
    AccessDenied --> Login: Выход

    state AdminPanel {
        [*] --> UsersTab
        UsersTab --> AuditTab: Клик "Аудит-лог"
        AuditTab --> StatsTab: Клик "Статистика"
        StatsTab --> UsersTab: Клик "Пользователи"
    }

    AdminPanel --> Login: Выход
```

---

## 9. Диаграмма развёртывания

```mermaid
flowchart TB
    subgraph Docker["Docker Compose"]
        subgraph BE["auth-gateway"]
            GO["Go Binary<br/>:8080"]
        end

        subgraph FE["auth-admin"]
            CADDY_FE["Caddy<br/>:80<br/>Static SPA"]
        end

        subgraph DB["auth-db"]
            MYSQL["MySQL 8.0<br/>:3306"]
        end
    end

    subgraph Networks
        GW_NET["gateway network"]
        AUTH_NET["auth-internal network"]
    end

    GO -->|"auth-internal"| MYSQL
    GO -.->|"gateway"| GW_NET
    CADDY_FE -.->|"gateway"| GW_NET

    style BE fill:#3b1f2b,stroke:#ef4444,color:#e2e8f0
    style FE fill:#1a2e1a,stroke:#22c55e,color:#e2e8f0
    style DB fill:#1e3a5f,stroke:#3b82f6,color:#e2e8f0
```

### 9.1 Конфигурация контейнеров

| Контейнер | Образ | Порт | Сеть | Healthcheck |
|-----------|-------|------|------|-------------|
| `auth-gateway` | Build `./backend` (Go 1.23-alpine) | 8080 | gateway, auth-internal | `wget /api/health` |
| `auth-admin` | Build `./frontend` (Node → Caddy) | 80 | gateway | — |
| `auth-db` | `mysql:8.0` | 3306 | auth-internal | `mysqladmin ping` |

### 9.2 Переменные окружения

| Переменная | Значение по умолчанию | Описание |
|------------|----------------------|----------|
| `PORT` | `8080` | Порт API-сервера |
| `DB_HOST` | `mysql` | Хост MySQL |
| `DB_PORT` | `3306` | Порт MySQL |
| `DB_USER` | — | Пользователь БД |
| `DB_PASSWORD` | — | Пароль БД |
| `DB_NAME` | `appdb` | Имя базы данных |
| `JWT_SECRET` | — | Секрет для подписи JWT (min 32 символа) |

---

## 10. Внешние зависимости

| Зависимость | Версия | Назначение |
|-------------|--------|-----------|
| `go-sql-driver/mysql` | 1.8.1 | MySQL драйвер |
| `golang-jwt/jwt/v5` | 5.3.1 | JWT подпись и валидация |
| `golang.org/x/crypto` | 0.38.0 | bcrypt хэширование |
| `esbuild` | ^0.20.0 | Сборка фронтенда |

---

## 11. Стратегия миграций

Миграции выполняются двумя способами:

1. **При старте Go-сервера:** `database.RunMigrations()` читает все `.sql` файлы из `migrations/` и выполняет последовательно
2. **При инициализации MySQL:** Docker монтирует `migrations/` в `/docker-entrypoint-initdb.d`

Миграции **идемпотентны** — используют `CREATE TABLE IF NOT EXISTS` и проверки через `information_schema` для `ALTER TABLE`.

```mermaid
flowchart LR
    M1["001_initial.sql<br/>users + seed"] --> M2["002_add_auth.sql<br/>password_hash, role"]
    M2 --> M3["003_sessions.sql<br/>sessions table"]
    M3 --> M4["004_audit_log.sql<br/>audit_log table"]
```

---

## 12. Downstream-проекты (интеграция)

Auth Gateway — единый центр аутентификации. Все проекты, доступные через Dashboard UI, используют его для регистрации и входа.

| Проект | Связь с Auth DB | Статус |
|--------|----------------|--------|
| **Gladys Chat** | `users.auth_user_id` → Auth `users.id` | Реализовано (миграция `002_centralize_auth.sql`) |
| **Job Statistics** | `users.auth_user_id` → Auth `users.id` | Реализовано (миграция `003_add_users.sql`) |
| **Gladys Blog** | Не требуется (статический контент) | Доступ контролируется через `forward_auth` |

### RBAC в Job Statistics

Справочные данные (Companies, Skills, Locations) — мутации только для `admin`.
Пользовательские данные (Jobs) — изолированы по `user_id`, user видит/редактирует только свои.
При удалении пользователя вакансии остаются с `user_id = NULL` (ON DELETE SET NULL).

Caddy Gateway передаёт `X-Auth-User` и `X-Auth-Role` во все downstream-сервисы через `forward_auth`.
