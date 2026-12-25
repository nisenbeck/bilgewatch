// The login page. The hash of the address has a one-time code, or the page that the user wanted to open.
const login = document.getElementById('login'), code = document.getElementById('code');
let next = '', asked = ''; // asked: the user who must type a code

function show() {
  const m = location.hash.match(/^#code=([^/]*)\/?(.*)$/);
  if (location.hash.startsWith('#/')) next = location.hash;
  login.hidden = !!m; code.hidden = !m;
  document.title = (m ? 'Set your password' : 'Sign in') + ' · Bilgewatch';
  if (m?.[1]) {
    code.elements.code.value = decodeURIComponent(m[1]);
    code.elements.name.value = decodeURIComponent(m[2]); // A password manager saves the password with this name.
    code.elements.name.parentElement.hidden = !m[2];
    history.replaceState(null, '', '#code='); // The code must not stay in the history of the browser.
  }
  if (m) code.elements[code.elements.code.value ? 'password' : 'code'].focus();
}

function connect(form, path, values) {
  const say = form.querySelector('[role=alert]'), button = form.querySelector('button');
  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    say.textContent = '';
    const f = form.elements;
    if (f.again && f.again.value !== f.password.value) { say.textContent = 'The two passwords are different.'; return; }
    button.disabled = true;
    try {
      const r = await fetch(path, { method: 'POST', body: JSON.stringify(values(f)) });
      if (r.ok && (await r.clone().json()).code) { // The password is correct, and this user has a second factor.
        f.code.parentElement.hidden = false; f.code.required = true; asked = f.name.value; button.disabled = false; f.code.focus(); return;
      }
      if (r.ok) { location.replace('./' + next); return; }
      if (form === login) f.code.value = '';
      say.textContent = (r.headers.get('content-type') || '').includes('json') ? (await r.json()).error : r.status === 429 ? 'There were too many attempts. Wait some minutes.' : `Bilgewatch does not answer correctly (${r.status}).`;
    } catch { say.textContent = 'Bilgewatch does not answer now. Try again in some seconds.'; }
    button.disabled = false;
    if (asked) f.code.focus();
  });
  // Without HTTPS, the browser does not keep the session, and the password is readable on the network.
  if (!isSecureContext) { button.disabled = true; say.textContent = 'This page needs HTTPS. Open it with an address that starts with https://.'; }
}
connect(login, 'api/login', (f) => ({ name: f.name.value, password: f.password.value, code: f.code.value }));
login.elements.name.addEventListener('input', () => { // A different user possibly has no second factor.
  const f = login.elements;
  if (!asked || f.name.value === asked) return;
  f.code.parentElement.hidden = true; f.code.required = false; f.code.value = asked = '';
});
connect(code, 'api/code', (f) => ({ code: f.code.value, password: f.password.value }));
addEventListener('hashchange', show);
show();
