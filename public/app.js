const app = document.querySelector('#app');
const state = { view: 'login', session: null, admin: null, tools: [] };

async function api(url, options = {}) {
  const response = await fetch(url, { credentials: 'same-origin', ...options, headers: { ...(options.body instanceof FormData ? {} : { 'Content-Type': 'application/json' }), ...(options.headers || {}) } });
  const contentType = response.headers.get('content-type') || '';
  const data = contentType.includes('application/json') ? await response.json() : {};
  if (!response.ok) { const error = new Error(data.error || 'خطا در ارتباط با سرور'); error.data = data; throw error; }
  return data;
}
function element(tag, properties = {}, children = []) {
  const node = document.createElement(tag);
  Object.entries(properties).forEach(([key, value]) => {
    if (key === 'className') node.className = value;
    else if (key === 'text') node.textContent = value;
    else if (key.startsWith('on')) node.addEventListener(key.slice(2).toLowerCase(), value);
    else if (value !== undefined && value !== null) node.setAttribute(key, value);
  });
  children.flat().filter(Boolean).forEach((child) => node.append(child));
  return node;
}
function clear() { app.replaceChildren(); }
function notice(text, error = false) { return element('div', { className: `message${error ? ' error' : ''}`, text }); }
function statusBadge(status) { return element('span', { className: `status ${status}`, text: status.replaceAll('_', ' ') }); }
function formField(label, attrs) { return element('label', { className: 'field' }, [element('span', { text: label }), element('input', attrs)]); }
function primaryButton(text, cls = 'btn green') { return element('button', { className: cls, type: 'submit', text }); }

function renderAuth(tab = 'login', message = '', isError = false) {
  clear();
  const loginForm = element('form', { className: 'form' });
  loginForm.append(formField('نام کاربری', { name: 'username', autocomplete: 'username', required: '' }), formField('رمز عبور', { name: 'password', type: 'password', autocomplete: 'current-password', required: '' }), primaryButton('ورود به پنل'));
  loginForm.addEventListener('submit', async (event) => {
    event.preventDefault();
    const output = loginForm.querySelector('.message') || notice(''); loginForm.append(output); output.className = 'message'; output.textContent = 'در حال بررسی…';
    try { await api('/api/auth/login', { method: 'POST', body: JSON.stringify(Object.fromEntries(new FormData(loginForm))) }); await boot(); }
    catch (error) { if (error.data?.next === 'payment') renderPayment(error.message); else { output.className = 'message error'; output.textContent = error.message; } }
  });
  const registerForm = element('form', { className: 'form' });
  registerForm.append(formField('نام و نام خانوادگی', { name: 'fullName', autocomplete: 'name', required: '' }), formField('نام کاربری انگلیسی', { name: 'username', autocomplete: 'username', required: '', pattern: '[A-Za-z0-9_.-]{3,32}' }), formField('شماره همراه', { name: 'phone', autocomplete: 'tel', required: '', inputmode: 'tel' }), formField('رمز عبور (حداقل ۱۰ کاراکتر، حرف و عدد)', { name: 'password', type: 'password', autocomplete: 'new-password', required: '' }), formField('تکرار رمز عبور', { name: 'confirmPassword', type: 'password', autocomplete: 'new-password', required: '' }), primaryButton('ساخت حساب و ادامه پرداخت'));
  registerForm.addEventListener('submit', async (event) => {
    event.preventDefault();
    const output = registerForm.querySelector('.message') || notice(''); registerForm.append(output); output.className = 'message'; output.textContent = 'در حال ثبت‌نام…';
    try { const result = await api('/api/auth/register', { method: 'POST', body: JSON.stringify(Object.fromEntries(new FormData(registerForm))) }); renderPayment(result.message); }
    catch (error) { output.className = 'message error'; output.textContent = error.message; }
  });
  const content = tab === 'login' ? loginForm : registerForm;
  const tabs = element('div', { className: 'tabs' });
  const loginTab = element('button', { className: tab === 'login' ? 'active' : '', type: 'button', text: 'ورود کاربران', onclick: () => renderAuth('login') });
  const registerTab = element('button', { className: tab === 'register' ? 'active' : '', type: 'button', text: 'ثبت‌نام', onclick: () => renderAuth('register') });
  tabs.append(loginTab, registerTab);
  const card = element('section', { className: 'auth-card' }, [element('h2', { text: tab === 'login' ? 'ورود امن' : 'ایجاد حساب' }), element('p', { className: 'muted', text: tab === 'login' ? 'فقط حساب‌های فعال‌شده پس از تأیید پرداخت وارد پنل می‌شوند.' : 'پس از ساخت حساب، رسید پرداخت را ثبت کنید تا بررسی شود.' }), tabs, content, message ? notice(message, isError) : null, element('button', { className: 'btn small', type: 'button', text: 'ورود ادمین', onclick: renderAdminLogin }), element('p', { className: 'muted', text: 'ورود با چهره در این سامانه وجود ندارد. داده‌های پرداخت فقط برای بررسی ادمین نگه‌داری می‌شوند.' })]);
  const art = element('section', { className: 'auth-art' }, [element('div', { className: 'brand', text: '◉ GOD’S EYE' }), element('div', {}, [element('div', { className: 'tag', text: 'DEFENSIVE SECURITY CONSOLE' }), element('h1', {}, [document.createTextNode('امنیت از '), element('span', { className: 'cyan', text: 'دیدن' }), document.createTextNode(' شروع می‌شود.')]), element('p', { className: 'lead', text: 'کنسول مدیریت امنیت و عملیات برای دارایی‌های مجاز. ابزارهای سمت سرور فقط‌خواندنی هستند و تنها ادمین به آن‌ها دسترسی دارد.' })]), element('p', { className: 'legal', text: 'با ثبت‌نام، جریان بررسی دستی پرداخت فعال می‌شود. مبلغ لایسنس ۸۰٬۰۰۰ تومان است و پرداخت کمتر از مبلغ تعیین‌شده فعال نخواهد شد.' })]);
  app.append(element('div', { className: 'auth-layout' }, [art, element('div', { className: 'auth-card-wrap' }, [card])]));
}

function renderAdminLogin() {
  clear();
  const form = element('form', { className: 'form' });
  form.append(formField('نام کاربری ادمین', { name: 'username', autocomplete: 'username', required: '', value: 'admin-2' }), formField('رمز عبور ادمین', { name: 'password', type: 'password', autocomplete: 'current-password', required: '' }), primaryButton('ورود به بک‌اند ادمین'));
  form.addEventListener('submit', async (event) => {
    event.preventDefault(); const output = form.querySelector('.message') || notice(''); form.append(output); output.className = 'message'; output.textContent = 'در حال ورود…';
    try { await api('/api/admin/login', { method: 'POST', body: JSON.stringify(Object.fromEntries(new FormData(form))) }); await boot(); }
    catch (error) { output.className = 'message error'; output.textContent = error.message; }
  });
  const card = element('section', { className: 'auth-card' }, [element('div', { className: 'tag', text: 'ADMINISTRATOR ACCESS' }), element('h2', { text: 'ورود ادمین' }), element('p', { className: 'muted', text: 'این بخش برای بررسی پرداخت‌ها، مدیریت کاربران و ابزارهای دفاعی محلی سرور است.' }), form, element('button', { className: 'btn small', type: 'button', text: 'بازگشت به ورود کاربران', onclick: () => renderAuth('login') })]);
  app.append(element('div', { className: 'auth-layout' }, [element('section', { className: 'auth-art' }, [element('div', { className: 'brand', text: '◉ GOD’S EYE' }), element('div', {}, [element('div', { className: 'tag', text: 'BACKEND CONTROL' }), element('h1', {}, [document.createTextNode('کنترل '), element('span', { className: 'cyan', text: 'دفاعی' }), document.createTextNode(' سرور')]), element('p', { className: 'lead', text: 'تمام عملیات از محیط سرور و با لاگ ممیزی اجرا می‌شوند.' })])]), element('div', { className: 'auth-card-wrap' }, [card])]));
}

function renderPayment(message = '') {
  clear();
  const form = element('form', { className: 'form' });
  form.append(formField('چهار رقم آخر کارت پرداختی', { name: 'cardLast4', inputmode: 'numeric', maxlength: '4', pattern: '[0-9]{4}', required: '' }), element('label', { className: 'field' }, [element('span', { text: 'تصویر رسید پرداخت (PNG / JPG / WEBP، حداکثر ۴ مگابایت)' }), element('input', { name: 'receipt', type: 'file', accept: 'image/png,image/jpeg,image/webp', required: '' })]), primaryButton('ثبت رسید و ارسال برای بررسی'));
  form.addEventListener('submit', async (event) => {
    event.preventDefault(); const output = form.querySelector('.message') || notice(''); form.append(output); output.className = 'message'; output.textContent = 'در حال ارسال امن رسید…';
    try { const result = await api('/api/payments/submit', { method: 'POST', body: new FormData(form) }); renderPending(result.message); }
    catch (error) { output.className = 'message error'; output.textContent = error.message; }
  });
  const info = element('section', { className: 'payment-info' }, [element('div', { className: 'brand', text: '◉ GOD’S EYE' }), element('h1', { text: 'تکمیل خرید لایسنس' }), element('div', { className: 'price', text: '۸۰٬۰۰۰ تومان' }), element('p', { className: 'lead', text: 'ابتدا به درگاه بروید، پرداخت را کامل کنید و سپس رسید را از همین صفحه بفرستید. پرداخت کمتر از مبلغ فوق باعث فعال‌سازی سرویس نمی‌شود.' }), element('a', { className: 'btn green', href: 'https://daramet.com/amricano', target: '_blank', rel: 'noopener', text: 'رفتن به درگاه پرداخت' })]);
  app.append(element('main', { className: 'payment-gate' }, [element('section', { className: 'payment-card' }, [info, element('section', { className: 'payment-form' }, [element('h2', { text: 'ثبت رسید' }), element('p', { className: 'muted', text: message || 'رسید شما فقط در اختیار ادمین مجاز خواهد بود.' }), form])])]));
}
function renderPending(message) {
  clear();
  const box = element('section', { className: 'auth-card' }, [element('div', { className: 'tag', text: 'PAYMENT UNDER REVIEW' }), element('h2', { text: 'درخواست شما ثبت شد' }), element('p', { className: 'lead', text: message || 'رسید پرداخت برای بررسی ارسال شد. پس از تأیید ادمین، با نام کاربری و رمز خود وارد شوید.' }), element('button', { className: 'btn green', text: 'بازگشت به ورود', onclick: () => renderAuth('login') })]);
  app.append(element('main', { className: 'payment-gate' }, [box]));
}

function topbar(title, subtitle, role) {
  const logout = element('button', { className: 'btn small', type: 'button', text: 'خروج', onclick: async () => { await api('/api/auth/logout', { method: 'POST', body: '{}' }); renderAuth('login'); } });
  return element('header', { className: 'topbar' }, [element('div', {}, [element('div', { className: 'brand', text: '◉ GOD’S EYE' }), element('div', { className: 'tag', text: subtitle })]), element('div', { className: 'top-actions' }, [element('span', { className: 'user-chip', text: `${role} · ${title}` }), logout])]);
}
function stat(value, label) { return element('div', { className: 'stat' }, [element('div', { className: 'stat-value', text: String(value) }), element('div', { className: 'stat-label', text: label })]); }

async function renderUserDashboard(session) {
  clear();
  const user = session.user;
  const license = session.license;
  const changePassword = element('form', { className: 'form' });
  changePassword.append(formField('رمز فعلی', { name: 'currentPassword', type: 'password', required: '' }), formField('رمز جدید', { name: 'nextPassword', type: 'password', required: '' }), primaryButton('تغییر رمز'));
  changePassword.addEventListener('submit', async (event) => { event.preventDefault(); const output = changePassword.querySelector('.message') || notice(''); changePassword.append(output); try { const result = await api('/api/auth/change-password', { method: 'POST', body: JSON.stringify(Object.fromEntries(new FormData(changePassword))) }); output.className = 'message'; output.textContent = result.message; changePassword.reset(); } catch (error) { output.className = 'message error'; output.textContent = error.message; } });
  const dashboard = element('main', { className: 'dashboard' }, [element('section', { className: 'dashboard-header' }, [element('h1', { text: `خوش آمدی، ${user.fullName}` }), element('p', { className: 'muted', text: 'لایسنس شما فعال است. برای مدیریت زیرساخت و ابزارهای امنیتی، ادمین سازمان از پنل عملیاتی استفاده می‌کند.' })]), element('section', { className: 'stats' }, [stat('فعال', 'وضعیت لایسنس'), stat('۸۰٬۰۰۰', 'هزینه لایسنس (تومان)'), stat(new Date(user.activatedAt).toLocaleDateString('fa-IR'), 'تاریخ فعال‌سازی'), stat('محافظت‌شده', 'وضعیت نشست')]), element('section', { className: 'layout' }, [element('section', { className: 'card' }, [element('div', { className: 'card-title', text: 'ACCOUNT / LICENSE' }), element('div', { className: 'notice', text: 'دسترسی حساب شما پس از تأیید پرداخت فعال است. عملیات حساس و ابزارهای سطح سرور فقط توسط ادمین مجاز و از داخل همان سرور اجرا می‌شوند.' }), element('p', { className: 'muted', text: `کلید لایسنس: ${license.licenseKey}` })]), element('section', { className: 'card' }, [element('div', { className: 'card-title', text: 'CHANGE PASSWORD' }), changePassword])])]);
  app.append(topbar(user.username, 'LICENSED USER', 'کاربر'), dashboard);
}

function table(headers, rows) {
  const head = element('thead'); const headRow = element('tr'); headers.forEach((header) => headRow.append(element('th', { text: header }))); head.append(headRow);
  const body = element('tbody'); rows.forEach((row) => body.append(row));
  return element('div', { className: 'table-wrap' }, [element('table', { className: 'table' }, [head, body])]);
}
function td(child) { const cell = element('td'); if (typeof child === 'string') cell.textContent = child; else if (child) cell.append(child); return cell; }
function row(cells) { const tr = element('tr'); cells.forEach((cell) => tr.append(td(cell))); return tr; }
function renderToolOutput(container, result) { container.className = `terminal${result.ok ? '' : ' error'}`; container.textContent = `[${result.tool.title}] ${new Date(result.ranAt).toLocaleString('fa-IR')}\n\n${result.output}`; }

async function renderAdminDashboard() {
  clear();
  const dashboard = element('main', { className: 'dashboard' });
  const heading = element('section', { className: 'dashboard-header' }, [element('h1', { text: 'مرکز عملیات ادمین' }), element('p', { className: 'muted', text: 'تمام ابزارها فقط روی همین سرور اجرا می‌شوند، فرمان دلخواه یا هدف بیرونی نمی‌پذیرند و هر اجرا در لاگ ممیزی ثبت می‌شود.' })]);
  const nav = element('div', { className: 'admin-nav' });
  const content = element('section');
  const buttons = { overview: element('button', { className: 'btn small green', text: 'نمای کلی' }), payments: element('button', { className: 'btn small', text: 'پرداخت‌ها' }), users: element('button', { className: 'btn small', text: 'کاربران' }), tools: element('button', { className: 'btn small', text: 'ابزارهای سرور' }), audit: element('button', { className: 'btn small', text: 'لاگ ممیزی' }) };
  Object.values(buttons).forEach((button) => nav.append(button));
  dashboard.append(heading, nav, content); app.append(topbar('admin-2', 'SERVER-SIDE DEFENSIVE OPERATIONS', 'ادمین'), dashboard);
  async function overview() {
    const data = await api('/api/admin/dashboard'); content.replaceChildren();
    const count = new Map(data.counts.map((item) => [item.status, item.count]));
    const stats = element('section', { className: 'stats' }, [stat(data.pendingPayments, 'رسید منتظر بررسی'), stat(count.get('active') || 0, 'کاربران فعال'), stat(data.toolCount, 'ابزار اجرایی واقعی'), stat(data.host.uptimeHours + 'h', 'uptime سرور')]);
    const eventCard = element('section', { className: 'card' }, [element('div', { className: 'card-title', text: 'RECENT AUDIT EVENTS' })]);
    if (!data.recentEvents.length) eventCard.append(element('div', { className: 'empty', text: 'رویدادی وجود ندارد.' }));
    data.recentEvents.forEach((event) => eventCard.append(element('div', { className: 'event' }, [element('b', { text: event.action }), document.createTextNode(` · ${event.actor_type || 'system'} · ${event.ip || '—'} `), element('time', { text: new Date(event.created_at).toLocaleString('fa-IR') })])));
    const host = element('pre', { className: 'terminal', text: JSON.stringify(data.host, null, 2) });
    content.append(stats, element('div', { className: 'layout' }, [eventCard, element('section', { className: 'card' }, [element('div', { className: 'card-title', text: 'HOST OVERVIEW' }), host])]));
  }
  async function payments() {
    const data = await api('/api/admin/payments'); content.replaceChildren();
    const card = element('section', { className: 'card' }, [element('div', { className: 'card-title', text: 'PENDING PAYMENT PROOFS' })]);
    if (!data.items.length) card.append(element('div', { className: 'empty', text: 'رسید در انتظار بررسی نیست.' }));
    const rows = data.items.map((item) => {
      const actions = element('div', { className: 'actions-row' });
      const receipt = element('a', { className: 'btn small', href: `/api/admin/receipts/${item.id}`, target: '_blank', rel: 'noopener', text: 'مشاهده رسید' });
      const approve = element('button', { className: 'btn small green', text: 'تأیید' });
      const reject = element('button', { className: 'btn small red', text: 'رد' });
      async function review(status) { const note = window.prompt('یادداشت ادمین (اختیاری):') || ''; try { await api(`/api/admin/payments/${item.id}`, { method: 'PATCH', body: JSON.stringify({ status, note }) }); await payments(); } catch (error) { window.alert(error.message); } }
      approve.addEventListener('click', () => review('approved')); reject.addEventListener('click', () => review('rejected')); actions.append(receipt, approve, reject);
      return row([item.username || 'کاربر قدیمی', item.name, item.phone, `****${item.cardLast4}`, `${Number(item.amount).toLocaleString('fa-IR')} تومان`, statusBadge(item.status), actions]);
    });
    card.append(table(['کاربر', 'نام', 'موبایل', 'کارت', 'مبلغ', 'وضعیت', 'عملیات'], rows)); content.append(card);
  }
  async function users() {
    const data = await api('/api/admin/users'); content.replaceChildren();
    const card = element('section', { className: 'card' }, [element('div', { className: 'card-title', text: 'USERS' })]);
    const rows = data.items.map((item) => {
      const actions = element('div', { className: 'actions-row' });
      if (item.status === 'active') {
        const suspend = element('button', { className: 'btn small red', text: 'تعلیق' });
        suspend.addEventListener('click', async () => {
          if (!window.confirm(`حساب ${item.username} تعلیق شود؟`)) return;
          await api(`/api/admin/users/${item.id}/status`, { method: 'PATCH', body: JSON.stringify({ status: 'suspended' }) });
          users();
        });
        actions.append(suspend);
      } else if (item.status === 'suspended') {
        const activate = element('button', { className: 'btn small green', text: 'فعال‌سازی' });
        activate.addEventListener('click', async () => {
          await api(`/api/admin/users/${item.id}/status`, { method: 'PATCH', body: JSON.stringify({ status: 'active' }) });
          users();
        });
        actions.append(activate);
      }
      return row([item.fullName, item.username, item.phone, statusBadge(item.status), new Date(item.createdAt).toLocaleDateString('fa-IR'), actions]);
    });
    card.append(table(['نام', 'نام کاربری', 'موبایل', 'وضعیت', 'ثبت‌نام', 'مدیریت'], rows));
    content.append(card);
  }
  async function toolsView() {
    const data = await api('/api/admin/tools'); state.tools = data.items; content.replaceChildren();
    const card = element('section', { className: 'card' }, [element('div', { className: 'card-title', text: 'SAFE LOCAL SERVER TOOLS' }), element('p', { className: 'muted', text: 'این ابزارها فقط فرمان‌های ثابت و فقط‌خواندنی را روی Ubuntu همین سرور اجرا می‌کنند. خروجی اهداف خارجی یا ورودی کاربر را اجرا نمی‌کند.' })]);
    const output = element('pre', { className: 'terminal', text: 'برای اجرا یکی از ابزارها را انتخاب کنید.' }); const grid = element('div', { className: 'tools' });
    data.items.forEach((tool) => { const button = element('button', { className: 'tool', type: 'button' }, [element('b', { text: tool.title }), element('small', { text: tool.description })]); button.addEventListener('click', async () => { output.className = 'terminal'; output.textContent = 'در حال اجرای بررسی روی سرور…'; try { renderToolOutput(output, await api(`/api/admin/tools/${tool.id}/run`, { method: 'POST', body: '{}' })); } catch (error) { output.className = 'terminal error'; output.textContent = error.message; } }); grid.append(button); });
    card.append(grid, output); content.append(card);
  }
  async function auditView() {
    const data = await api('/api/admin/audit-events'); content.replaceChildren(); const card = element('section', { className: 'card' }, [element('div', { className: 'card-title', text: 'AUDIT LOG' })]);
    card.append(table(['زمان', 'عامل', 'عملیات', 'IP', 'جزئیات'], data.items.map((item) => row([new Date(item.created_at).toLocaleString('fa-IR'), `${item.actor_type}:${item.actor_id || '—'}`, item.action, item.ip || '—', item.detail || '—'])))); content.append(card);
  }
  buttons.overview.addEventListener('click', overview); buttons.payments.addEventListener('click', payments); buttons.users.addEventListener('click', users); buttons.tools.addEventListener('click', toolsView); buttons.audit.addEventListener('click', auditView);
  try { await overview(); } catch (error) { content.append(notice(error.message, true)); }
}

async function boot() {
  try { const session = await api('/api/auth/me'); state.session = session; if (session.role === 'admin') await renderAdminDashboard(); else await renderUserDashboard(session); }
  catch { renderAuth('login'); }
}
boot();
