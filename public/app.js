const API = '/api/products';
const $ = (sel) => document.querySelector(sel);

const grid = $('#grid');
const formDialog = $('#formDialog');
const form = $('#productForm');
const deleteDialog = $('#deleteDialog');
const deleteForm = $('#deleteForm');

let products = [];
let editingId = null;
let deletingId = null;
let total = 0;
let oauthConfig = null;
let currentUser = null;

const TOKEN_STORE = 'shopdesk.accessToken';
const ID_TOKEN_STORE = 'shopdesk.idToken';
const PKCE_VERIFIER_STORE = 'shopdesk.pkceVerifier';
const PKCE_STATE_STORE = 'shopdesk.pkceState';

const getToken = () => { try { return sessionStorage.getItem(TOKEN_STORE) || ''; } catch { return ''; } };
const setTokens = (access, idToken) => {
  try {
    if (access) sessionStorage.setItem(TOKEN_STORE, access);
    else sessionStorage.removeItem(TOKEN_STORE);
    if (idToken) sessionStorage.setItem(ID_TOKEN_STORE, idToken);
    else sessionStorage.removeItem(ID_TOKEN_STORE);
  } catch { /* private mode */ }
};

const escapeHtml = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const money = (n) => `₹${Number(n).toLocaleString('en-IN', { maximumFractionDigits: 2 })}`;

function toast(msg) {
  const t = $('#toast');
  t.textContent = msg;
  t.hidden = false;
  clearTimeout(toast.timer);
  toast.timer = setTimeout(() => (t.hidden = true), 3000);
}

function base64UrlEncode(bytes) {
  let binary = '';
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function randomString(len = 48) {
  const arr = new Uint8Array(len);
  crypto.getRandomValues(arr);
  return base64UrlEncode(arr);
}

async function sha256Challenge(verifier) {
  const data = new TextEncoder().encode(verifier);
  const digest = await crypto.subtle.digest('SHA-256', data);
  return base64UrlEncode(new Uint8Array(digest));
}

async function startLogin() {
  if (!oauthConfig) oauthConfig = await (await fetch('/api/auth/config')).json();
  const verifier = randomString(48);
  const state = randomString(24);
  const challenge = await sha256Challenge(verifier);
  sessionStorage.setItem(PKCE_VERIFIER_STORE, verifier);
  sessionStorage.setItem(PKCE_STATE_STORE, state);

  const params = new URLSearchParams({
    response_type: 'code',
    client_id: oauthConfig.client_id,
    redirect_uri: `${window.location.origin}/`,
    scope: 'openid profile products:read products:create products:update products:delete',
    code_challenge: challenge,
    code_challenge_method: 'S256',
    state,
  });
  window.location.assign(`${oauthConfig.authorization_endpoint}?${params}`);
}

async function handleOAuthCallback() {
  const params = new URLSearchParams(window.location.search);
  const code = params.get('code');
  const state = params.get('state');
  const err = params.get('error');
  if (err) {
    window.history.replaceState({}, '', '/');
    throw new Error(params.get('error_description') || err);
  }
  if (!code) return false;

  const expectedState = sessionStorage.getItem(PKCE_STATE_STORE);
  const verifier = sessionStorage.getItem(PKCE_VERIFIER_STORE);
  sessionStorage.removeItem(PKCE_STATE_STORE);
  sessionStorage.removeItem(PKCE_VERIFIER_STORE);
  window.history.replaceState({}, '', '/');

  if (!expectedState || state !== expectedState || !verifier) {
    throw new Error('OAuth state/PKCE verification failed. Please sign in again.');
  }

  const body = new URLSearchParams({
    grant_type: 'authorization_code',
    client_id: oauthConfig.client_id,
    code,
    redirect_uri: `${window.location.origin}/`,
    code_verifier: verifier,
  });

  const res = await fetch(oauthConfig.token_endpoint, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body,
  });
  const tokenData = await res.json().catch(() => ({}));
  if (!res.ok || !tokenData.access_token) {
    throw new Error(tokenData.error_description || tokenData.error || 'Token exchange failed');
  }
  setTokens(tokenData.access_token, tokenData.id_token || '');
  return true;
}

function signOut() {
  const idToken = sessionStorage.getItem(ID_TOKEN_STORE) || '';
  setTokens('', '');
  currentUser = null;
  updateAuthUI();
  if (oauthConfig?.logout_endpoint && idToken) {
    const params = new URLSearchParams({
      id_token_hint: idToken,
      post_logout_redirect_uri: `${window.location.origin}/`,
    });
    window.location.assign(`${oauthConfig.logout_endpoint}?${params}`);
  }
}

async function request(url, options = {}) {
  const token = getToken();
  const headers = { 'Content-Type': 'application/json', ...options.headers };
  if (token) headers['Authorization'] = `Bearer ${token}`;

  const res = await fetch(url, { ...options, headers });
  const body = await res.json().catch(() => ({}));
  if (res.status === 401) {
    setTokens('', '');
    currentUser = null;
    updateAuthUI();
    throw new Error(body.error || 'Session expired or unauthorized (401)');
  }
  if (!res.ok) throw new Error(body.error || `Request failed (${res.status})`);
  if (res.headers.has('X-Total-Count')) total = Number(res.headers.get('X-Total-Count'));
  return body;
}

function hasScope(scope) {
  return Boolean(currentUser?.scopes?.includes(scope));
}

function updateAuthUI() {
  const signedIn = Boolean(currentUser);
  $('#loginBtn').hidden = signedIn;
  $('#logoutBtn').hidden = !signedIn;
  $('#userBadge').hidden = !signedIn;
  $('#authPrompt').hidden = signedIn;
  $('#catalogSection').hidden = !signedIn;
  $('#addBtn').hidden = !signedIn || !hasScope('products:create');

  if (signedIn) {
    $('#userBadge').textContent = `${currentUser.username} (${currentUser.scopes.join(', ') || 'no scopes'})`;
  }
}

async function load() {
  const params = new URLSearchParams();
  if ($('#search').value) params.set('search', $('#search').value);
  if ($('#categoryFilter').value) params.set('category', $('#categoryFilter').value);
  products = await request(`${API}?${params}`);
  render();
  if (!params.toString()) refreshCategories(products);
}

function refreshCategories(all) {
  const cats = [...new Set(all.map((p) => p.category))].sort();
  const current = $('#categoryFilter').value;
  $('#categoryFilter').innerHTML = '<option value="">All categories</option>' +
    cats.map((c) => `<option ${c === current ? 'selected' : ''}>${escapeHtml(c)}</option>`).join('');
  $('#categories').innerHTML = cats.map((c) => `<option value="${escapeHtml(c)}">`).join('');
}

function render() {
  const shown = `${products.length} product${products.length === 1 ? '' : 's'}`;
  $('#count').textContent = total > products.length ? `${shown} (of ${total})` : shown;
  $('#empty').hidden = products.length > 0;
  const canEdit = hasScope('products:update');
  const canDelete = hasScope('products:delete');
  grid.innerHTML = products.map((p) => `
    <article class="card">
      <span class="tag">${escapeHtml(p.category)}</span>
      <h3>${escapeHtml(p.name)}</h3>
      <p class="desc">${escapeHtml(p.description || '')}</p>
      <div class="meta">
        <span>${money(p.price)}</span>
        <span class="${p.stock < 10 ? 'low' : ''}">${p.stock} in stock</span>
      </div>
      <div class="actions">
        ${canEdit ? `<button class="btn small" data-edit="${p.id}">Edit</button>` : ''}
        ${canDelete ? `<button class="btn small danger" data-delete="${p.id}">Delete</button>` : ''}
      </div>
    </article>`).join('');
}

function openForm(product) {
  editingId = product?.id ?? null;
  $('#formTitle').textContent = product ? 'Edit product' : 'Add product';
  form.reset();
  for (const key of ['name', 'category', 'price', 'stock', 'description']) {
    if (product) form.elements[key].value = product[key] ?? '';
  }
  $('#formError').hidden = true;
  formDialog.showModal();
}

form.addEventListener('submit', async (e) => {
  e.preventDefault();
  const f = form.elements;
  const payload = {
    name: f.name.value,
    category: f.category.value,
    price: Number(f.price.value),
    stock: Number(f.stock.value),
    description: f.description.value,
  };
  try {
    if (editingId) await request(`${API}/${editingId}`, { method: 'PUT', body: JSON.stringify(payload) });
    else await request(API, { method: 'POST', body: JSON.stringify(payload) });
    formDialog.close();
    toast(editingId ? 'Product updated' : 'Product created');
    await load();
  } catch (err) {
    $('#formError').textContent = err.message;
    $('#formError').hidden = false;
  }
});

deleteForm.addEventListener('submit', async (e) => {
  e.preventDefault();
  try {
    await request(`${API}/${deletingId}`, { method: 'DELETE' });
    deleteDialog.close();
    toast('Product deleted');
    await load();
  } catch (err) {
    $('#deleteError').textContent = err.message;
    $('#deleteError').hidden = false;
  }
});

grid.addEventListener('click', (e) => {
  const editId = e.target.dataset.edit;
  const deleteId = e.target.dataset.delete;
  if (editId) openForm(products.find((p) => p.id === editId));
  if (deleteId) {
    deletingId = deleteId;
    deleteForm.reset();
    $('#deleteName').textContent = products.find((p) => p.id === deleteId)?.name ?? '';
    $('#deleteError').hidden = true;
    deleteDialog.showModal();
  }
});

document.querySelectorAll('[data-close]').forEach((b) => b.addEventListener('click', () => b.closest('dialog').close()));
$('#addBtn').addEventListener('click', () => openForm(null));
$('#loginBtn').addEventListener('click', () => startLogin().catch((err) => toast(err.message)));
$('#promptLoginBtn').addEventListener('click', () => startLogin().catch((err) => toast(err.message)));
$('#logoutBtn').addEventListener('click', signOut);

let searchTimer;
$('#search').addEventListener('input', () => { clearTimeout(searchTimer); searchTimer = setTimeout(load, 250); });
$('#categoryFilter').addEventListener('change', load);

async function bootstrap() {
  oauthConfig = await (await fetch('/api/auth/config')).json();
  await handleOAuthCallback();
  if (getToken()) {
    currentUser = await request('/api/auth/me');
    updateAuthUI();
    await load();
  } else {
    updateAuthUI();
  }
}

bootstrap().catch((err) => {
  updateAuthUI();
  toast(err.message);
});
