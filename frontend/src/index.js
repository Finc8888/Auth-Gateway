import { authMe, authLogin, authLogout, escHtml } from './api.js';
import { renderAdminPanel } from './admin.js';

const app = document.getElementById('app');

async function init() {
  const user = await authMe();

  if (!user) {
    renderLogin();
    return;
  }

  if (user.role !== 'admin') {
    renderAccessDenied(user);
    return;
  }

  renderAdminPanel(app, user);
}

function renderLogin() {
  app.innerHTML = `
    <div class="login-container">
      <div class="login-card">
        <h1 class="login-title">Auth Gateway</h1>
        <p class="login-subtitle">Вход в админ-панель</p>
        <div id="login-error" class="alert alert-error" style="display:none;"></div>
        <form id="login-form" autocomplete="on">
          <div class="form-row">
            <label class="form-label" for="email">Email</label>
            <input class="form-input" type="email" id="email" name="email"
                   placeholder="admin@example.com" required autocomplete="email" />
          </div>
          <div class="form-row">
            <label class="form-label" for="password">Пароль</label>
            <div class="password-wrap">
              <input class="form-input" type="password" id="password" name="password"
                     placeholder="Введите пароль" required autocomplete="current-password" />
              <button type="button" class="password-toggle" data-target="password" title="Показать/скрыть пароль">
                <svg class="eye-icon" viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="2">
                  <path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/>
                  <circle cx="12" cy="12" r="3"/>
                </svg>
                <svg class="eye-off-icon" viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="2" style="display:none">
                  <path d="M17.94 17.94A10.07 10.07 0 0112 20c-7 0-11-8-11-8a18.45 18.45 0 015.06-5.94M9.9 4.24A9.12 9.12 0 0112 4c7 0 11 8 11 8a18.5 18.5 0 01-2.16 3.19m-6.72-1.07a3 3 0 11-4.24-4.24"/>
                  <line x1="1" y1="1" x2="23" y2="23"/>
                </svg>
              </button>
            </div>
          </div>
          <button class="form-btn btn-primary" type="submit" id="login-btn">Войти</button>
        </form>
      </div>
    </div>
  `;

  document.querySelectorAll('.password-toggle').forEach(btn => {
    btn.addEventListener('click', () => {
      const input = document.getElementById(btn.dataset.target);
      const isHidden = input.type === 'password';
      input.type = isHidden ? 'text' : 'password';
      btn.querySelector('.eye-icon').style.display = isHidden ? 'none' : '';
      btn.querySelector('.eye-off-icon').style.display = isHidden ? '' : 'none';
    });
  });

  document.getElementById('login-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const email = document.getElementById('email').value.trim();
    const password = document.getElementById('password').value;
    const errorEl = document.getElementById('login-error');
    const btn = document.getElementById('login-btn');

    if (!email || !password) {
      errorEl.textContent = 'Заполните все поля';
      errorEl.style.display = 'block';
      return;
    }

    btn.disabled = true;
    btn.textContent = 'Вход...';
    errorEl.style.display = 'none';

    try {
      await authLogin(email, password);
      init();
    } catch (err) {
      errorEl.textContent = err.message;
      errorEl.style.display = 'block';
      btn.disabled = false;
      btn.textContent = 'Войти';
    }
  });
}

function renderAccessDenied(user) {
  app.innerHTML = `
    <div class="login-container">
      <div class="login-card">
        <h1 class="login-title">Доступ запрещён</h1>
        <p class="login-subtitle">Только для администраторов.</p>
        <p class="login-subtitle">Вы вошли как <strong>${escHtml(user.username)}</strong> (роль: ${escHtml(user.role)})</p>
        <button class="form-btn btn-danger" id="logout-btn" style="margin-top:1.5rem;">Выйти</button>
      </div>
    </div>
  `;

  document.getElementById('logout-btn').addEventListener('click', async () => {
    await authLogout();
    init();
  });
}

init();
