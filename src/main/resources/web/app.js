'use strict';
const $ = id => document.getElementById(id);
let entries = [];
let analysisVersion = 0;
let analysisTimer;
let idleTimer;

function showLogin() {
  clearTimeout(idleTimer);
  clearTimeout(analysisTimer);
  analysisVersion++;
  entries = [];
  $('entries').replaceChildren();
  $('entryForm').reset();
  $('master').value = '';
  $('app').hidden = true;
  $('loginScreen').hidden = false;
  $('strength').textContent = 'Пароль енгізіңіз';
  $('duplicate').textContent = '';
}

async function api(path, method = 'GET', fields) {
  const response = await fetch('/api/' + path, {
    method,
    credentials: 'same-origin',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded', 'X-CipherVault': '1' },
    body: fields ? new URLSearchParams(fields) : undefined
  });
  const text = await response.text();
  if (!response.ok) {
    if (response.status === 401) showLogin();
    throw new Error(text);
  }
  if (!$('app').hidden) {
    clearTimeout(idleTimer);
    idleTimer = setTimeout(() => logout(), 15 * 60 * 1000);
  }
  return text;
}

$('unlockForm').addEventListener('submit', async event => {
  event.preventDefault();
  $('unlockButton').disabled = true;
  $('loginMessage').textContent = '';
  try {
    await api('unlock', 'POST', { password: $('master').value });
    $('master').value = '';
    $('loginScreen').hidden = true;
    $('app').hidden = false;
    await loadEntries();
  } catch (error) { $('loginMessage').textContent = error.message; }
  finally { $('unlockButton').disabled = false; }
});

async function loadEntries() {
  entries = JSON.parse(await api('entries'));
  $('entries').replaceChildren();
  $('count').textContent = '(' + entries.length + ')';
  if (!entries.length) $('entries').textContent = 'Әзірге жазба жоқ';
  entries.forEach((entry, index) => {
    const row = document.createElement('div');
    row.className = 'entry';
    const site = document.createElement('div');
    const title = document.createElement('b');
    title.textContent = entry.site;
    site.append(title);
    if (entry.note) {
      const note = document.createElement('small');
      note.textContent = entry.note;
      site.append(note);
    }
    const login = document.createElement('span');
    login.textContent = entry.login;
    const secret = document.createElement('span');
    secret.className = 'secret';
    secret.textContent = '••••••••';
    const actions = document.createElement('div');
    actions.className = 'actions';
    const toggle = document.createElement('button');
    toggle.className = 'secondary';
    toggle.textContent = 'Көру';
    let shown = false;
    toggle.addEventListener('click', () => {
      shown = !shown;
      secret.textContent = shown ? entry.password : '••••••••';
      toggle.textContent = shown ? 'Жасыру' : 'Көру';
    });
    const remove = document.createElement('button');
    remove.className = 'danger';
    remove.textContent = 'Өшіру';
    remove.addEventListener('click', async () => {
      if (!confirm('Жазбаны өшіреміз бе?')) return;
      try { await api('entries?id=' + index, 'DELETE'); await loadEntries(); }
      catch (error) { $('listMessage').textContent = error.message; }
    });
    actions.append(toggle, remove);
    row.append(site, login, secret, actions);
    $('entries').append(row);
  });
}

$('entryForm').addEventListener('submit', async event => {
  event.preventDefault();
  $('saveButton').disabled = true;
  $('saveMessage').className = 'message';
  try {
    await api('entries', 'POST', { site: $('site').value, login: $('loginName').value,
      password: $('password').value, note: $('note').value });
    $('entryForm').reset();
    analysisVersion++;
    clearTimeout(analysisTimer);
    $('strength').textContent = 'Пароль енгізіңіз';
    $('duplicate').textContent = '';
    $('saveMessage').textContent = 'Сәтті сақталды';
    $('saveMessage').className = 'message success';
    await loadEntries();
  } catch (error) { $('saveMessage').textContent = error.message; }
  finally { $('saveButton').disabled = false; }
});

async function analyze() {
  const version = ++analysisVersion;
  try {
    const result = JSON.parse(await api('analyze', 'POST', { password: $('password').value }));
    if (version !== analysisVersion) return;
    $('strength').textContent = 'Пароль күші: ' + result.score + '/4';
    $('duplicate').textContent = result.duplicate ? 'Бұл пароль қоймада қолданылған' : '';
  } catch (error) { $('duplicate').textContent = error.message; }
}

$('password').addEventListener('input', () => {
  analysisVersion++;
  clearTimeout(analysisTimer);
  analysisTimer = setTimeout(analyze, 250);
});
$('generate').addEventListener('click', async () => {
  try { $('password').value = await api('generate'); await analyze(); }
  catch (error) { $('saveMessage').textContent = error.message; }
});
async function logout() {
  try { await api('logout', 'POST'); }
  catch (error) { $('loginMessage').textContent = error.message; }
  finally { showLogin(); }
}
$('logout').addEventListener('click', logout);
