const API_BASE = '/api';

function escHtml(str) {
  const div = document.createElement('div');
  div.textContent = str;
  return div.innerHTML;
}

export { escHtml };

export async function authRegister(username, email, password) {
  const r = await fetch(`${API_BASE}/auth/register`, {
    method: 'POST', credentials: 'include',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username, email, password }),
  });
  if (!r.ok) { const e = await r.json(); throw new Error(e.error || 'Ошибка регистрации'); }
  return r.json();
}

export async function authLogin(email, password) {
  const r = await fetch(`${API_BASE}/auth/login`, {
    method: 'POST', credentials: 'include',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email, password }),
  });
  if (!r.ok) { const e = await r.json(); throw new Error(e.error || 'Ошибка входа'); }
  return r.json();
}

export async function authLogout() {
  await fetch(`${API_BASE}/auth/logout`, { method: 'POST', credentials: 'include' });
}

export async function authMe() {
  const r = await fetch(`${API_BASE}/auth/me`, { credentials: 'include' });
  if (!r.ok) return null;
  return r.json();
}

export async function fetchAdminUsers() {
  const r = await fetch(`${API_BASE}/admin/users`, { credentials: 'include' });
  if (!r.ok) throw new Error('Нет доступа');
  return r.json();
}

export async function createUser(username, email, password, role) {
  const r = await fetch(`${API_BASE}/admin/users/create`, {
    method: 'POST', credentials: 'include',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username, email, password, role }),
  });
  if (!r.ok) { const e = await r.json(); throw new Error(e.error || 'Ошибка'); }
  return r.json();
}

export async function deleteUser(id) {
  const r = await fetch(`${API_BASE}/admin/users/${id}`, {
    method: 'DELETE', credentials: 'include',
  });
  if (!r.ok) throw new Error('Ошибка удаления');
  return r.json();
}

export async function updateUserRole(id, role) {
  const r = await fetch(`${API_BASE}/admin/users/${id}/role`, {
    method: 'PATCH', credentials: 'include',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ role }),
  });
  if (!r.ok) { const e = await r.json(); throw new Error(e.error || 'Ошибка'); }
  return r.json();
}

export async function fetchStats() {
  const r = await fetch(`${API_BASE}/admin/stats`, { credentials: 'include' });
  if (!r.ok) throw new Error('Нет доступа');
  return r.json();
}

export async function fetchAuditLog() {
  const r = await fetch(`${API_BASE}/admin/audit`, { credentials: 'include' });
  if (!r.ok) throw new Error('Нет доступа');
  return r.json();
}

export async function grantPermission(userId, permission) {
  const r = await fetch(`${API_BASE}/admin/users/${userId}/permissions`, {
    method: 'POST', credentials: 'include',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ permission }),
  });
  if (!r.ok) { const e = await r.json(); throw new Error(e.error || 'Ошибка'); }
  return r.json();
}

export async function revokePermission(userId, permission) {
  const r = await fetch(`${API_BASE}/admin/users/${userId}/permissions/${permission}`, {
    method: 'DELETE', credentials: 'include',
  });
  if (!r.ok) { const e = await r.json(); throw new Error(e.error || 'Ошибка'); }
  return r.json();
}

export async function resetUserPassword(userId, password) {
  const r = await fetch(`${API_BASE}/admin/users/${userId}/password`, {
    method: 'PATCH', credentials: 'include',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ password }),
  });
  if (!r.ok) { const e = await r.json(); throw new Error(e.error || 'Ошибка'); }
  return r.json();
}
