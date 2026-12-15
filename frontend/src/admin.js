import {
  authLogout,
  fetchAdminUsers,
  createUser,
  deleteUser,
  updateUserRole,
  resetUserPassword,
  fetchStats,
  fetchAuditLog,
  grantPermission,
  revokePermission,
  escHtml,
} from './api.js';

const ALL_PERMISSIONS = [
  { id: 'dashboard',        label: 'Dashboard' },
  { id: 'blog',             label: 'Blog' },
  { id: 'jobs',             label: 'Jobs' },
  { id: 'chat',             label: 'Chat' },
  { id: 'sketchbook',       label: 'Sketchbook' },
  { id: 'admin',            label: 'Admin' },
  { id: 'widget_settings',  label: 'Виджеты' },
];

// Core permissions that cannot be revoked from admin users
const ADMIN_PROTECTED_PERMS = new Set(['dashboard', 'admin', 'widget_settings']);

let currentTab = 'users';
let appEl = null;
let currentUser = null;
let hideDeleted = true;

export function renderAdminPanel(app, user) {
  appEl = app;
  currentUser = user;
  currentTab = 'users';
  renderShell();
  renderTab();
}

function isGatewayMode() {
  return window.location.pathname.startsWith('/admin');
}

function renderShell() {
  const logoLink = isGatewayMode()
    ? '<a href="/" title="Gladys Dashboard" style="display:inline-flex"><img src="/img/logo.png" alt="Gladys" style="width:32px;height:32px;border-radius:6px;object-fit:cover"></a>' : '';

  appEl.innerHTML = `
    <div class="admin-header">
      <div class="admin-header-left">
        ${logoLink}
        <h1 class="admin-title" style="font-family:'Orbitron',sans-serif;background:linear-gradient(135deg,#06b6d4,#a78bfa);-webkit-background-clip:text;-webkit-text-fill-color:transparent;letter-spacing:1px">Админ-панель</h1>
      </div>
      <div class="admin-header-right">
        <span class="admin-user">${escHtml(currentUser.username)}</span>
        <span class="badge badge-admin">admin</span>
        <button class="btn-logout" id="logout-btn">Выйти</button>
      </div>
    </div>
    <div class="admin-nav">
      <button class="nav-tab active" data-tab="users">Пользователи</button>
      <button class="nav-tab" data-tab="audit">Аудит-лог</button>
      <button class="nav-tab" data-tab="stats">Статистика</button>
    </div>
    <div class="admin-content" id="admin-content"></div>
  `;

  document.getElementById('logout-btn').addEventListener('click', async () => {
    await authLogout();
    location.reload();
  });

  appEl.querySelectorAll('.nav-tab').forEach((btn) => {
    btn.addEventListener('click', () => {
      currentTab = btn.dataset.tab;
      appEl.querySelectorAll('.nav-tab').forEach((b) => b.classList.remove('active'));
      btn.classList.add('active');
      renderTab();
    });
  });
}

function renderTab() {
  const content = document.getElementById('admin-content');
  if (!content) return;

  switch (currentTab) {
    case 'users':
      renderUsersTab(content);
      break;
    case 'audit':
      renderAuditTab(content);
      break;
    case 'stats':
      renderStatsTab(content);
      break;
  }
}

// --- Users Tab ---

async function renderUsersTab(container) {
  container.innerHTML = `
    <div class="section-block">
      <h2 class="section-title">Добавить пользователя</h2>
      <div id="create-error" class="alert alert-error" style="display:none;"></div>
      <div id="create-success" class="alert alert-success" style="display:none;"></div>
      <form id="create-user-form" class="create-form">
        <div class="form-row-inline">
          <input class="form-input" type="text" id="cu-username" placeholder="Имя пользователя" required />
          <input class="form-input" type="email" id="cu-email" placeholder="Email" required />
          <div class="password-wrap" style="flex:1">
              <input class="form-input" type="password" id="cu-password" placeholder="Пароль" required />
              <button type="button" class="password-toggle" data-target="cu-password" title="Показать/скрыть пароль">
                <svg class="eye-icon" viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></svg>
                <svg class="eye-off-icon" viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2" style="display:none"><path d="M17.94 17.94A10.07 10.07 0 0112 20c-7 0-11-8-11-8a18.45 18.45 0 015.06-5.94M9.9 4.24A9.12 9.12 0 0112 4c7 0 11 8 11 8a18.5 18.5 0 01-2.16 3.19m-6.72-1.07a3 3 0 11-4.24-4.24"/><line x1="1" y1="1" x2="23" y2="23"/></svg>
              </button>
            </div>
          <select class="form-input form-select" id="cu-role">
            <option value="user">user</option>
            <option value="admin">admin</option>
          </select>
          <button class="form-btn btn-primary" type="submit">Создать</button>
        </div>
      </form>
    </div>
    <div class="section-block">
      <h2 class="section-title">Пользователи</h2>
      <div id="users-table-wrap" class="table-wrap">
        <p class="loading-text">Загрузка...</p>
      </div>
    </div>
  `;

  document.getElementById('create-user-form').addEventListener('submit', handleCreateUser);

  document.querySelectorAll('.password-toggle').forEach(btn => {
    btn.addEventListener('click', () => {
      const input = document.getElementById(btn.dataset.target);
      const isHidden = input.type === 'password';
      input.type = isHidden ? 'text' : 'password';
      btn.querySelector('.eye-icon').style.display = isHidden ? 'none' : '';
      btn.querySelector('.eye-off-icon').style.display = isHidden ? '' : 'none';
    });
  });

  loadUsersTable();
}

async function handleCreateUser(e) {
  e.preventDefault();
  const username = document.getElementById('cu-username').value.trim();
  const email = document.getElementById('cu-email').value.trim();
  const password = document.getElementById('cu-password').value;
  const role = document.getElementById('cu-role').value;
  const errorEl = document.getElementById('create-error');
  const successEl = document.getElementById('create-success');

  errorEl.style.display = 'none';
  successEl.style.display = 'none';

  if (!username || !email || !password) {
    errorEl.textContent = 'Заполните все поля';
    errorEl.style.display = 'block';
    return;
  }

  try {
    await createUser(username, email, password, role);
    successEl.textContent = `Пользователь ${username} создан`;
    successEl.style.display = 'block';
    document.getElementById('cu-username').value = '';
    document.getElementById('cu-email').value = '';
    document.getElementById('cu-password').value = '';
    document.getElementById('cu-role').value = 'user';
    loadUsersTable();
  } catch (err) {
    errorEl.textContent = err.message;
    errorEl.style.display = 'block';
  }
}

async function loadUsersTable() {
  const wrap = document.getElementById('users-table-wrap');
  if (!wrap) return;

  try {
    const users = await fetchAdminUsers();
    if (!users || users.length === 0) {
      wrap.innerHTML = '<p class="loading-text">Нет пользователей</p>';
      return;
    }

    const filtered = hideDeleted ? users.filter(u => !u.deleted_at) : users;
    const deletedCount = users.filter(u => !!u.deleted_at).length;

    wrap.innerHTML = `
      ${deletedCount > 0 ? `<label class="toggle-deleted">
        <input type="checkbox" id="toggle-deleted" ${hideDeleted ? '' : 'checked'} />
        <span>Показать удалённых (${deletedCount})</span>
      </label>` : ''}
      <table class="data-table">
        <thead>
          <tr>
            <th>ID</th>
            <th>Имя</th>
            <th>Email</th>
            <th>Роль</th>
            <th>Разрешения</th>
            <th>Создан</th>
            <th>Статус</th>
            <th>Действия</th>
          </tr>
        </thead>
        <tbody>
          ${filtered.map((u) => {
            const isDeleted = !!u.deleted_at;
            const isAdmin = u.role === 'admin';
            const isSelf = !!u.is_self;
            const roleClass = isAdmin ? 'badge-admin' : 'badge-user';
            const statusClass = isDeleted ? 'badge-deleted' : 'badge-active';
            const statusText = isDeleted ? 'Удалён' : 'Активен';
            const newRole = isAdmin ? 'user' : 'admin';
            return `
              <tr class="${isDeleted ? 'row-deleted' : ''}">
                <td>${u.id}</td>
                <td>${escHtml(u.username)}${isSelf ? ' <span class="badge badge-self">вы</span>' : ''}</td>
                <td>${escHtml(u.email)}</td>
                <td><span class="badge ${roleClass}">${escHtml(u.role)}</span></td>
                <td>
                  <div class="perm-checkboxes" data-user-id="${u.id}" data-user-role="${u.role}">
                    <div class="perm-bulk-actions">
                      <button class="perm-bulk-btn" data-bulk="all" ${isDeleted ? 'disabled' : ''}>Все</button>
                      <button class="perm-bulk-btn" data-bulk="none" ${isDeleted ? 'disabled' : ''}>Снять</button>
                    </div>
                    ${ALL_PERMISSIONS.filter(p => p.id !== 'admin').map(p => {
                      const has = u.permissions && u.permissions.includes(p.id);
                      const isProtected = isAdmin && ADMIN_PROTECTED_PERMS.has(p.id);
                      return `<label class="perm-cb-label ${isProtected ? 'perm-locked' : ''}" title="${isProtected ? 'Защищено для admin' : escHtml(p.label)}">
                        <input type="checkbox" class="perm-cb" data-perm="${p.id}" ${has ? 'checked' : ''} ${isDeleted || isProtected ? 'disabled' : ''} />
                        <span>${escHtml(p.label)}</span>
                        ${isProtected ? '<svg class="lock-icon" viewBox="0 0 24 24" width="12" height="12" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0110 0v4"/></svg>' : ''}
                      </label>`;
                    }).join('')}
                  </div>
                </td>
                <td>${new Date(u.created_at).toLocaleDateString('ru-RU')}</td>
                <td><span class="badge ${statusClass}">${statusText}</span></td>
                <td class="actions-cell">
                  ${!isDeleted ? `
                    <button class="btn-sm btn-primary" data-action="password" data-id="${u.id}" data-email="${escHtml(u.email)}" title="Сбросить пароль: пользователь будет разлогинен">
                      Пароль
                    </button>
                    <button class="btn-sm btn-primary" data-action="role" data-id="${u.id}" data-role="${newRole}" ${isSelf ? 'disabled title="Нельзя менять свою роль"' : ''}>
                      ${newRole === 'admin' ? 'Сделать admin' : 'Сделать user'}
                    </button>
                    <button class="btn-sm btn-danger" data-action="delete" data-id="${u.id}" ${isSelf ? 'disabled title="Нельзя удалить себя"' : ''}>
                      Удалить
                    </button>
                  ` : '<span class="text-muted">—</span>'}
                </td>
              </tr>
            `;
          }).join('')}
        </tbody>
      </table>
    `;

    wrap.querySelectorAll('[data-action="role"]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        try {
          await updateUserRole(btn.dataset.id, btn.dataset.role);
          loadUsersTable();
        } catch (err) {
          alert(err.message);
        }
      });
    });

    wrap.querySelectorAll('[data-action="password"]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const email = btn.dataset.email;
        const newPass = prompt(`Новый пароль для ${email} (мин. 6 символов):`);
        if (newPass === null) return;
        if (newPass.length < 6) { alert('Пароль слишком короткий (мин. 6 символов)'); return; }
        if (!confirm(`Сбросить пароль для ${email}?\n\nВсе сессии пользователя будут завершены — ему нужно будет войти заново.`)) return;
        btn.disabled = true;
        try {
          await resetUserPassword(btn.dataset.id, newPass);
          alert(`Пароль для ${email} изменён. Все сессии пользователя завершены.`);
        } catch (err) {
          alert(err.message);
        }
        btn.disabled = false;
      });
    });

    wrap.querySelectorAll('[data-action="delete"]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        if (!confirm('Удалить пользователя?')) return;
        try {
          await deleteUser(btn.dataset.id);
          loadUsersTable();
        } catch (err) {
          alert(err.message);
        }
      });
    });

    // Permission checkboxes
    wrap.querySelectorAll('.perm-cb').forEach((cb) => {
      cb.addEventListener('change', async () => {
        const userId = cb.closest('.perm-checkboxes').dataset.userId;
        const perm = cb.dataset.perm;
        cb.disabled = true;
        try {
          if (cb.checked) {
            await grantPermission(userId, perm);
          } else {
            await revokePermission(userId, perm);
          }
        } catch (err) {
          cb.checked = !cb.checked; // revert
          alert(err.message);
        }
        cb.disabled = false;
      });
    });

    // Bulk select/deselect all permissions
    wrap.querySelectorAll('.perm-bulk-btn').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const container = btn.closest('.perm-checkboxes');
        const userId = container.dataset.userId;
        const userRole = container.dataset.userRole;
        const checkAll = btn.dataset.bulk === 'all';
        const checkboxes = container.querySelectorAll('.perm-cb');
        btn.disabled = true;
        for (const cb of checkboxes) {
          // Skip protected permissions for admin users
          if (userRole === 'admin' && ADMIN_PROTECTED_PERMS.has(cb.dataset.perm)) continue;
          if (cb.checked === checkAll) continue;
          cb.disabled = true;
          try {
            if (checkAll) {
              await grantPermission(userId, cb.dataset.perm);
            } else {
              await revokePermission(userId, cb.dataset.perm);
            }
            cb.checked = checkAll;
          } catch (err) {
            alert(err.message);
          }
          cb.disabled = false;
        }
        btn.disabled = false;
      });
    });

    // Toggle deleted users visibility
    const toggleEl = document.getElementById('toggle-deleted');
    if (toggleEl) {
      toggleEl.addEventListener('change', () => {
        hideDeleted = !toggleEl.checked;
        loadUsersTable();
      });
    }
  } catch (err) {
    wrap.innerHTML = `<div class="alert alert-error">${escHtml(err.message)}</div>`;
  }
}

// --- Audit Tab ---

async function renderAuditTab(container) {
  container.innerHTML = `
    <div class="section-block">
      <h2 class="section-title">Аудит-лог</h2>
      <div id="audit-table-wrap" class="table-wrap">
        <p class="loading-text">Загрузка...</p>
      </div>
    </div>
  `;

  try {
    const logs = await fetchAuditLog();
    const wrap = document.getElementById('audit-table-wrap');
    if (!wrap) return;

    if (!logs || logs.length === 0) {
      wrap.innerHTML = '<p class="loading-text">Нет записей</p>';
      return;
    }

    wrap.innerHTML = `
      <table class="data-table">
        <thead>
          <tr>
            <th>Время</th>
            <th>Пользователь</th>
            <th>Действие</th>
            <th>Цель</th>
            <th>IP</th>
          </tr>
        </thead>
        <tbody>
          ${logs.map((entry) => `
            <tr>
              <td>${entry.created_at ? new Date(entry.created_at).toLocaleString('ru-RU') : '—'}</td>
              <td>${escHtml(entry.username || '—')}</td>
              <td>${escHtml(entry.action)}</td>
              <td>${escHtml(entry.target || '—')}</td>
              <td>${escHtml(entry.ip || '—')}</td>
            </tr>
          `).join('')}
        </tbody>
      </table>
    `;
  } catch (err) {
    const wrap = document.getElementById('audit-table-wrap');
    if (wrap) wrap.innerHTML = `<div class="alert alert-error">${escHtml(err.message)}</div>`;
  }
}

// --- Stats Tab ---

async function renderStatsTab(container) {
  container.innerHTML = `
    <div class="section-block">
      <h2 class="section-title">Статистика</h2>
      <div id="stats-cards" class="stats-grid">
        <p class="loading-text">Загрузка...</p>
      </div>
    </div>
  `;

  try {
    const stats = await fetchStats();
    const wrap = document.getElementById('stats-cards');
    if (!wrap) return;

    wrap.innerHTML = `
      <div class="stat-card">
        <div class="stat-value">${stats.total_users ?? 0}</div>
        <div class="stat-label">Всего пользователей</div>
      </div>
      <div class="stat-card">
        <div class="stat-value">${stats.active_users ?? 0}</div>
        <div class="stat-label">Активных</div>
      </div>
      <div class="stat-card">
        <div class="stat-value">${stats.active_sessions ?? 0}</div>
        <div class="stat-label">Сессий</div>
      </div>
    `;
  } catch (err) {
    const wrap = document.getElementById('stats-cards');
    if (wrap) wrap.innerHTML = `<div class="alert alert-error">${escHtml(err.message)}</div>`;
  }
}
