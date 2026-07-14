import 'dotenv/config';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';
import express from 'express';
import helmet from 'helmet';
import rateLimit from 'express-rate-limit';
import jwt from 'jsonwebtoken';
import bcrypt from 'bcryptjs';
import multer from 'multer';
import cookieParser from 'cookie-parser';
import Database from 'better-sqlite3';

const execFileAsync = promisify(execFile);
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const dataDir = path.join(__dirname, 'data');
const uploadDir = path.join(__dirname, 'uploads');
fs.mkdirSync(dataDir, { recursive: true });
fs.mkdirSync(uploadDir, { recursive: true });

const app = express();
const db = new Database(path.join(dataDir, 'god-eye.db'));
const PORT = Number(process.env.PORT || 3000);
const LICENSE_PRICE = 80000;
const ADMIN_USERNAME = process.env.ADMIN_USERNAME || 'admin-2';
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD;
const JWT_SECRET = process.env.JWT_SECRET;
const production = process.env.NODE_ENV === 'production';

if (!JWT_SECRET || JWT_SECRET.length < 32 || JWT_SECRET.includes('replace-this')) throw new Error('JWT_SECRET must contain at least 32 random characters.');
if (!ADMIN_PASSWORD || ADMIN_PASSWORD.length < 10 || ADMIN_PASSWORD.includes('replace-with')) throw new Error('Set ADMIN_PASSWORD to a strong value in .env.');

db.pragma('journal_mode = WAL');
db.pragma('foreign_keys = ON');
db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    full_name TEXT NOT NULL,
    username TEXT NOT NULL UNIQUE COLLATE NOCASE,
    phone TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'awaiting_payment',
    created_at TEXT NOT NULL,
    activated_at TEXT
  );
  CREATE TABLE IF NOT EXISTS license_requests (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    phone TEXT NOT NULL,
    card_last4 TEXT NOT NULL,
    receipt TEXT,
    status TEXT NOT NULL DEFAULT 'pending',
    created_at TEXT NOT NULL,
    user_id TEXT,
    amount INTEGER NOT NULL DEFAULT 80000,
    admin_note TEXT,
    reviewed_at TEXT,
    reviewed_by TEXT,
    FOREIGN KEY(user_id) REFERENCES users(id)
  );
  CREATE TABLE IF NOT EXISTS licenses (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL UNIQUE,
    license_key TEXT NOT NULL UNIQUE,
    status TEXT NOT NULL DEFAULT 'active',
    issued_at TEXT NOT NULL,
    expires_at TEXT,
    FOREIGN KEY(user_id) REFERENCES users(id)
  );
  CREATE TABLE IF NOT EXISTS audit_events (
    id TEXT PRIMARY KEY,
    actor_type TEXT NOT NULL,
    actor_id TEXT,
    action TEXT NOT NULL,
    subject_type TEXT,
    subject_id TEXT,
    ip TEXT,
    detail TEXT,
    created_at TEXT NOT NULL
  );
`);

function hasColumn(table, column) {
  return db.prepare(`PRAGMA table_info(${table})`).all().some((item) => item.name === column);
}
function ensureColumn(table, column, definition) {
  if (!hasColumn(table, column)) db.exec(`ALTER TABLE ${table} ADD COLUMN ${column} ${definition}`);
}
ensureColumn('license_requests', 'user_id', 'TEXT');
ensureColumn('license_requests', 'amount', 'INTEGER NOT NULL DEFAULT 80000');
ensureColumn('license_requests', 'admin_note', 'TEXT');
ensureColumn('license_requests', 'reviewed_at', 'TEXT');
ensureColumn('license_requests', 'reviewed_by', 'TEXT');
db.exec(`
  CREATE INDEX IF NOT EXISTS idx_license_user ON license_requests(user_id, created_at DESC);
  CREATE INDEX IF NOT EXISTS idx_license_status ON license_requests(status, created_at DESC);
  CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_events(created_at DESC);
`);

app.set('trust proxy', process.env.TRUST_PROXY === '1');
app.use(helmet({
  crossOriginResourcePolicy: { policy: 'same-origin' },
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      imgSrc: ["'self'", 'data:'],
      styleSrc: ["'self'", 'https://fonts.googleapis.com'],
      fontSrc: ["'self'", 'https://fonts.gstatic.com'],
      scriptSrc: ["'self'"],
      connectSrc: ["'self'"],
      objectSrc: ["'none'"],
      baseUri: ["'self'"],
      frameAncestors: ["'none'"]
    }
  }
}));
app.use(express.json({ limit: '100kb' }));
app.use(cookieParser());
app.use('/api', rateLimit({ windowMs: 15 * 60 * 1000, limit: 180, standardHeaders: true, legacyHeaders: false }));
app.use(express.static(path.join(__dirname, 'public'), { extensions: ['html'], index: false }));

const authLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 8, skipSuccessfulRequests: true, standardHeaders: true, legacyHeaders: false });
const adminPasswordHash = bcrypt.hashSync(ADMIN_PASSWORD, 12);
const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 4 * 1024 * 1024, files: 1 },
  fileFilter: (_req, file, callback) => callback(null, /^image\/(png|jpe?g|webp)$/.test(file.mimetype))
});

const now = () => new Date().toISOString();
const clean = (value, max = 120) => String(value || '').trim().replace(/[<>]/g, '').slice(0, max);
const normalPhone = (value) => String(value || '').replace(/[\s()-]/g, '');
const passwordOk = (value) => typeof value === 'string' && value.length >= 10 && /[A-Za-z]/.test(value) && /\d/.test(value);
const usernameOk = (value) => /^[A-Za-z0-9_.-]{3,32}$/.test(value || '');
const uuid = () => crypto.randomUUID();

function audit(req, actorType, actorId, action, subjectType = null, subjectId = null, detail = null) {
  db.prepare('INSERT INTO audit_events VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)').run(
    uuid(), actorType, actorId, action, subjectType, subjectId, req.ip, detail ? JSON.stringify(detail).slice(0, 2000) : null, now()
  );
}
function publicUser(row) {
  return { id: row.id, fullName: row.full_name, username: row.username, phone: row.phone, status: row.status, createdAt: row.created_at, activatedAt: row.activated_at };
}
function publicLicense(row) {
  return row ? { id: row.id, licenseKey: row.license_key, status: row.status, issuedAt: row.issued_at, expiresAt: row.expires_at } : null;
}
function signSession(payload, expiresIn = '8h') { return jwt.sign(payload, JWT_SECRET, { expiresIn, issuer: 'gods-eye' }); }
function setCookie(res, name, value, maxAge) {
  res.cookie(name, value, { httpOnly: true, secure: production, sameSite: 'strict', maxAge, path: '/' });
}
function clearCookie(res, name) { res.clearCookie(name, { httpOnly: true, secure: production, sameSite: 'strict', path: '/' }); }
function tokenFrom(req, name) { return req.cookies?.[name]; }
function verifyToken(token) { return jwt.verify(token, JWT_SECRET, { issuer: 'gods-eye' }); }
function requireAuth(req, res, next) {
  try { req.auth = verifyToken(tokenFrom(req, 'ge_session')); return next(); }
  catch { return res.status(401).json({ error: 'برای ادامه وارد حساب شوید.' }); }
}
function requireAdmin(req, res, next) {
  try {
    const payload = verifyToken(tokenFrom(req, 'ge_session'));
    if (payload.role !== 'admin') throw new Error('role');
    req.auth = payload;
    return next();
  } catch { return res.status(401).json({ error: 'دسترسی ادمین لازم است.' }); }
}
function requirePaymentAccess(req, res, next) {
  try {
    const payload = verifyToken(tokenFrom(req, 'ge_payment'));
    if (payload.scope !== 'payment') throw new Error('scope');
    req.paymentAccess = payload;
    return next();
  } catch { return res.status(401).json({ error: 'نشست پرداخت معتبر نیست. دوباره وارد شوید.' }); }
}
function imageType(buffer) {
  if (buffer.subarray(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]))) return 'png';
  if (buffer.subarray(0, 3).equals(Buffer.from([0xff, 0xd8, 0xff]))) return 'jpg';
  if (buffer.subarray(0, 4).toString('ascii') === 'RIFF' && buffer.subarray(8, 12).toString('ascii') === 'WEBP') return 'webp';
  return null;
}

async function command(command, args, timeoutMs = 8000) {
  try {
    const { stdout, stderr } = await execFileAsync(command, args, {
      timeout: timeoutMs, maxBuffer: 512 * 1024, windowsHide: true, env: { ...process.env, LC_ALL: 'C', LANG: 'C' }
    });
    return { ok: true, output: (stdout || stderr || 'بدون خروجی').trim().slice(0, 150000) };
  } catch (error) {
    if (error.killed) return { ok: false, output: `اجرای ابزار بیش از ${timeoutMs / 1000} ثانیه طول کشید و متوقف شد.` };
    return { ok: false, output: (error.stderr || error.stdout || 'این ابزار روی سرور حاضر در دسترس نیست.').toString().trim().slice(0, 150000) };
  }
}
function hostOverview() {
  const cpus = os.cpus();
  const memoryTotal = os.totalmem();
  const memoryFree = os.freemem();
  return {
    ok: true,
    output: JSON.stringify({
      hostname: os.hostname(), platform: `${os.platform()} ${os.release()}`, uptimeHours: Number((os.uptime() / 3600).toFixed(2)),
      cpu: cpus[0]?.model || 'unknown', cores: cpus.length, loadAverage: os.loadavg(),
      memory: { totalMiB: Math.round(memoryTotal / 1048576), usedMiB: Math.round((memoryTotal - memoryFree) / 1048576) },
      node: process.version, network: Object.values(os.networkInterfaces()).flat().filter((entry) => entry && !entry.internal).map((entry) => ({ address: entry.address, family: entry.family }))
    }, null, 2)
  };
}
function appIntegrity() {
  const files = ['server.mjs', 'package.json', path.join('public', 'app.js'), path.join('public', 'app.css')];
  return {
    ok: true,
    output: JSON.stringify(files.map((file) => {
      const fullPath = path.join(__dirname, file);
      const stat = fs.statSync(fullPath);
      return { file, bytes: stat.size, sha256: crypto.createHash('sha256').update(fs.readFileSync(fullPath)).digest('hex') };
    }), null, 2)
  };
}
function appStorage() {
  const files = fs.readdirSync(uploadDir, { withFileTypes: true }).filter((entry) => entry.isFile() && entry.name !== '.gitkeep');
  const uploadBytes = files.reduce((total, entry) => total + fs.statSync(path.join(uploadDir, entry.name)).size, 0);
  const dbPath = path.join(dataDir, 'god-eye.db');
  return { ok: true, output: JSON.stringify({ databaseBytes: fs.existsSync(dbPath) ? fs.statSync(dbPath).size : 0, receiptFiles: files.length, receiptBytes: uploadBytes, auditEvents: db.prepare('SELECT COUNT(*) AS count FROM audit_events').get().count }, null, 2) };
}
const tools = [
  { id: 'host-overview', title: 'سلامت میزبان', description: 'CPU، حافظه، uptime و رابط‌های شبکهٔ خود سرور', run: hostOverview },
  { id: 'uptime', title: 'بار و uptime', description: 'وضعیت بار لحظه‌ای خود سرور', run: () => command('uptime', []) },
  { id: 'memory-report', title: 'گزارش حافظه', description: 'حافظهٔ آزاد و swap سرور', run: () => command('free', ['-h']) },
  { id: 'disk-report', title: 'فضای دیسک', description: 'گزارش پارتیشن‌های سرور', run: () => command('df', ['-hT']) },
  { id: 'inode-report', title: 'ظرفیت inode', description: 'مصرف inode پارتیشن‌های سرور', run: () => command('df', ['-i']) },
  { id: 'listening-ports', title: 'پورت‌های محلی', description: 'فقط پورت‌های در حال گوش‌دادن روی همین سرور', run: () => command('ss', ['-lntup']) },
  { id: 'socket-summary', title: 'خلاصه سوکت‌ها', description: 'آمار اتصال‌های شبکهٔ محلی', run: () => command('ss', ['-s']) },
  { id: 'failed-units', title: 'سرویس‌های ناموفق', description: 'واحدهای failed در systemd', run: () => command('systemctl', ['--failed', '--no-legend', '--plain']) },
  { id: 'running-services', title: 'سرویس‌های در حال اجرا', description: 'فهرست سرویس‌های running در systemd', run: () => command('systemctl', ['list-units', '--type=service', '--state=running', '--no-pager', '--no-legend']) },
  { id: 'firewall', title: 'وضعیت فایروال UFW', description: 'قوانین فایروال محلی', run: () => command('ufw', ['status', 'verbose']) },
  { id: 'nft-rules', title: 'قوانین nftables', description: 'قوانین فایروال nftables محلی', run: () => command('nft', ['list', 'ruleset']) },
  { id: 'fail2ban', title: 'وضعیت Fail2ban', description: 'وضعیت دفاع در برابر تلاش ورود ناموفق', run: () => command('fail2ban-client', ['status']) },
  { id: 'docker', title: 'کانتینرهای Docker', description: 'کانتینرهای موجود روی این میزبان', run: () => command('docker', ['ps', '--format', '{{.Names}}\t{{.Status}}\t{{.Ports}}']) },
  { id: 'docker-version', title: 'نسخه Docker', description: 'نسخه کلاینت و سرور Docker', run: () => command('docker', ['version', '--format', '{{.Server.Version}}']) },
  { id: 'nginx-config', title: 'اعتبارسنجی Nginx', description: 'بررسی ایمن پیکربندی Nginx', run: () => command('nginx', ['-t']) },
  { id: 'nginx-status', title: 'وضعیت Nginx', description: 'وضعیت سرویس Nginx', run: () => command('systemctl', ['is-active', 'nginx']) },
  { id: 'nginx-errors', title: 'خطاهای اخیر Nginx', description: 'رخدادهای سرویس Nginx در ۲۴ ساعت اخیر', run: () => command('journalctl', ['-u', 'nginx', '--since', '24 hours ago', '--no-pager', '-n', '80']) },
  { id: 'ssh-policy', title: 'سیاست SSH', description: 'پیکربندی موثر SSH روی همین سرور', run: () => command('sshd', ['-T']) },
  { id: 'ssh-events', title: 'رویدادهای SSH', description: 'لاگ سرویس SSH در ۲۴ ساعت اخیر', run: () => command('journalctl', ['-u', 'ssh', '--since', '24 hours ago', '--no-pager', '-n', '100']) },
  { id: 'kernel-baseline', title: 'سخت‌سازی هسته', description: 'گزینه‌های کلیدی شبکه در sysctl', run: () => command('sysctl', ['net.ipv4.conf.all.rp_filter', 'net.ipv4.tcp_syncookies', 'net.ipv4.conf.all.accept_redirects', 'kernel.randomize_va_space']) },
  { id: 'package-updates', title: 'به‌روزرسانی‌های معوق', description: 'فهرست پکیج‌های قابل به‌روزرسانی', run: () => command('apt', ['list', '--upgradable']) },
  { id: 'top-processes', title: 'فرایندهای پرمصرف', description: 'فرایندهای با مصرف CPU بالا', run: () => command('ps', ['-eo', 'pid,user,comm,%cpu,%mem', '--sort=-%cpu']) },
  { id: 'process-states', title: 'حالت فرایندها', description: 'فرایندها و وضعیت اجرا برای بررسی zombie', run: () => command('ps', ['-eo', 'pid,ppid,stat,comm']) },
  { id: 'network-interfaces', title: 'رابط‌های شبکه', description: 'آدرس و وضعیت رابط‌های محلی', run: () => command('ip', ['-brief', 'address']) },
  { id: 'network-routes', title: 'مسیرهای شبکه', description: 'جدول route محلی سرور', run: () => command('ip', ['route']) },
  { id: 'mount-options', title: 'mount options', description: 'گزینه‌های mount برای بررسی hardening', run: () => command('findmnt', ['-o', 'TARGET,SOURCE,FSTYPE,OPTIONS']) },
  { id: 'system-timers', title: 'زمان‌بندهای systemd', description: 'وظایف دوره‌ای در سطح سرویس', run: () => command('systemctl', ['list-timers', '--all', '--no-pager']) },
  { id: 'journal-errors', title: 'خطاهای اخیر سیستم', description: 'رویدادهای error تا alert در ۲۴ ساعت اخیر', run: () => command('journalctl', ['-p', 'err..alert', '--since', '24 hours ago', '--no-pager', '-n', '100']) },
  { id: 'journal-storage', title: 'حجم journal', description: 'فضای مصرفی system journal', run: () => command('journalctl', ['--disk-usage']) },
  { id: 'apparmor', title: 'وضعیت AppArmor', description: 'پروفایل‌های محدودکنندهٔ فعال', run: () => command('aa-status', []) },
  { id: 'auditd', title: 'وضعیت auditd', description: 'وضعیت audit daemon', run: () => command('systemctl', ['is-active', 'auditd']) },
  { id: 'unattended-upgrades', title: 'به‌روزرسانی خودکار', description: 'وضعیت unattended-upgrades', run: () => command('systemctl', ['is-active', 'unattended-upgrades']) },
  { id: 'logrotate', title: 'زمان‌بند logrotate', description: 'وضعیت وظیفهٔ چرخش لاگ', run: () => command('systemctl', ['is-active', 'logrotate.timer']) },
  { id: 'time-sync', title: 'همگام‌سازی زمان', description: 'وضعیت ساعت و NTP', run: () => command('timedatectl', ['status']) },
  { id: 'file-permissions', title: 'مجوز فایل‌های حساس', description: 'مجوز چند فایل کلیدی سیستم', run: () => command('stat', ['-c', '%a %U:%G %n', '/etc/passwd', '/etc/shadow', '/etc/ssh/sshd_config']) },
  { id: 'resolver-config', title: 'پیکربندی DNS محلی', description: 'resolver خود سرور', run: () => command('cat', ['/etc/resolv.conf']) },
  { id: 'reboot-required', title: 'نیاز به reboot', description: 'وجود پرچم reboot-required در Ubuntu', run: () => command('ls', ['-l', '/var/run/reboot-required']) },
  { id: 'gods-eye-service', title: 'سرویس چشم خدا', description: 'وضعیت سرویس systemd خود برنامه', run: () => command('systemctl', ['status', 'gods-eye', '--no-pager', '-n', '30']) },
  { id: 'app-integrity', title: 'یکپارچگی فایل برنامه', description: 'SHA-256 فایل‌های اصلی برنامه', run: appIntegrity },
  { id: 'app-storage', title: 'فضای داده برنامه', description: 'حجم دیتابیس، رسیدها و لاگ ممیزی', run: appStorage },

  // ── ابزارهای امنیتی پیشرفته ──────────────────────────────────────────────

  // اسکن شبکه و پورت‌ها
  { id: 'nmap-localhost', title: 'nmap — اسکن localhost', description: 'اسکن TCP سریع روی خود سرور (نیاز به نصب nmap)', run: () => command('nmap', ['-sT', '-T4', '--open', '-p-', '127.0.0.1'], 120000) },
  { id: 'nmap-udp-common', title: 'nmap — پورت‌های UDP رایج', description: 'اسکن UDP پورت‌های پرخطر (53,67,68,69,161,162,500,1194)', run: () => command('nmap', ['-sU', '-T4', '-p', '53,67,68,69,161,162,500,1194', '127.0.0.1'], 120000) },
  { id: 'nmap-version', title: 'nmap — نسخه سرویس‌ها', description: 'شناسایی سرویس و نسخه روی پورت‌های باز', run: () => command('nmap', ['-sV', '-T4', '--open', '-p-', '127.0.0.1'], 180000) },
  { id: 'active-connections', title: 'اتصالات فعال شبکه', description: 'اتصالات ESTABLISHED و TIME_WAIT فعلی', run: () => command('ss', ['-tnp', 'state', 'established']) },
  { id: 'arp-table', title: 'جدول ARP', description: 'ورودی‌های ARP cache سرور (بررسی ARP spoofing)', run: () => command('arp', ['-n']) },

  // بررسی rootkit و بدافزار
  { id: 'rkhunter-check', title: 'rkhunter — اسکن rootkit', description: 'اسکن سریع rootkit با rkhunter (نیاز به نصب)', run: () => command('rkhunter', ['--check', '--skip-keypress', '--nocolors', '--report-warnings-only'], 300000) },
  { id: 'chkrootkit', title: 'chkrootkit — بررسی rootkit', description: 'بررسی rootkit با chkrootkit (نیاز به نصب)', run: () => command('chkrootkit', [], 120000) },
  { id: 'rkhunter-update', title: 'rkhunter — به‌روزرسانی دیتابیس', description: 'به‌روزرسانی دیتابیس امضا rkhunter', run: () => command('rkhunter', ['--update', '--nocolors'], 60000) },

  // ممیزی امنیتی سیستم
  { id: 'lynis-audit', title: 'Lynis — ممیزی امنیتی', description: 'ممیزی سریع امنیتی سیستم با Lynis (نیاز به نصب)', run: () => command('lynis', ['audit', 'system', '--quick', '--no-colors', '--quiet'], 300000) },
  { id: 'lynis-show-details', title: 'Lynis — جزئیات هشدارها', description: 'نمایش هشدارها و پیشنهادهای Lynis از آخرین اسکن', run: () => command('lynis', ['show', 'details', '--no-colors'], 30000) },

  // بررسی کاربران و دسترسی
  { id: 'logged-users', title: 'کاربران لاگین‌شده', description: 'کاربران در حال حاضر وارد شده به سرور', run: () => command('who', ['-a']) },
  { id: 'last-logins', title: 'آخرین ورودها', description: 'تاریخچه ورود کاربران (last)', run: () => command('last', ['-n', '30', '-F']) },
  { id: 'failed-logins', title: 'ورودهای ناموفق', description: 'تلاش‌های ناموفق ورود (lastb) — نشانه brute-force', run: () => command('lastb', ['-n', '30', '-F']) },
  { id: 'sudo-rules', title: 'قوانین sudo', description: 'دسترسی‌های sudo تعریف‌شده روی سرور', run: () => command('cat', ['/etc/sudoers']) },
  { id: 'sudo-list', title: 'فهرست sudoers', description: 'فایل‌های داخل /etc/sudoers.d', run: () => command('ls', ['-la', '/etc/sudoers.d/']) },
  { id: 'passwd-users', title: 'کاربران سیستم', description: 'فهرست کاربران با shell واقعی (/etc/passwd)', run: () => command('grep', ['-v', 'nologin\\|false\\|sync\\|halt\\|shutdown', '/etc/passwd']) },
  { id: 'groups-with-users', title: 'گروه‌های مهم', description: 'اعضای گروه‌های sudo، docker، adm، shadow', run: () => command('grep', ['-E', '^(sudo|docker|adm|shadow|root):', '/etc/group']) },

  // بررسی فایل‌های مشکوک
  { id: 'setuid-files', title: 'فایل‌های SUID/SGID', description: 'فایل‌های با بیت setuid یا setgid (خطر privilege escalation)', run: () => command('find', ['/', '-xdev', '-type', 'f', '(', '-perm', '-4000', '-o', '-perm', '-2000', ')', '-ls'], 60000) },
  { id: 'world-writable', title: 'فایل‌های world-writable', description: 'فایل‌های قابل نوشتن توسط همه (خطر tampering)', run: () => command('find', ['/', '-xdev', '-type', 'f', '-perm', '-o+w', '-ls'], 60000) },
  { id: 'world-writable-dirs', title: 'دایرکتوری‌های world-writable', description: 'پوشه‌های قابل نوشتن توسط همه (بدون sticky bit)', run: () => command('find', ['/', '-xdev', '-type', 'd', '-perm', '-o+w', '!', '-perm', '-1000', '-ls'], 60000) },
  { id: 'hidden-files-tmp', title: 'فایل‌های مخفی در /tmp و /var/tmp', description: 'فایل‌های پنهان در مکان‌های موقت (نشانه persistence)', run: () => command('find', ['/tmp', '/var/tmp', '-name', '.*', '-ls'], 15000) },

  // بررسی cron و scheduled tasks
  { id: 'cron-system', title: 'Cron jobs سیستمی', description: 'وظایف زمان‌بندی‌شده در /etc/cron*', run: () => command('ls', ['-laR', '/etc/cron.d/', '/etc/cron.daily/', '/etc/cron.weekly/', '/etc/cron.monthly/']) },
  { id: 'crontab-root', title: 'Crontab root', description: 'وظایف زمان‌بندی شده کاربر root', run: () => command('crontab', ['-l', '-u', 'root']) },
  { id: 'at-jobs', title: 'وظایف at', description: 'وظایف موقت زمان‌بندی شده با at', run: () => command('atq', []) },

  // SSL/TLS و رمزنگاری
  { id: 'openssl-version', title: 'نسخه OpenSSL', description: 'نسخه و ویژگی‌های OpenSSL نصب‌شده', run: () => command('openssl', ['version', '-a']) },
  { id: 'ssl-ciphers-supported', title: 'Cipher های پشتیبانی‌شده', description: 'لیست الگوریتم‌های رمزنگاری فعال OpenSSL', run: () => command('openssl', ['ciphers', '-v', 'ALL:eNULL']) },
  { id: 'cert-expiry-check', title: 'انقضای گواهی SSL', description: 'تاریخ انقضای گواهی‌های SSL در /etc/ssl', run: () => command('find', ['/etc/ssl/certs', '-name', '*.pem', '-exec', 'openssl', 'x509', '-noout', '-subject', '-enddate', '-in', '{}', ';']) },

  // بررسی سرویس‌ها و پیکربندی
  { id: 'login-defs', title: 'پیکربندی login', description: 'تنظیمات امنیتی حساب کاربری (/etc/login.defs)', run: () => command('grep', ['-v', '^#\\|^$', '/etc/login.defs']) },
  { id: 'pam-sshd', title: 'پیکربندی PAM برای SSH', description: 'قوانین احراز هویت PAM برای SSH', run: () => command('cat', ['/etc/pam.d/sshd']) },
  { id: 'environment-vars', title: 'متغیرهای محیطی سرویس', description: 'متغیرهای محیطی فرایند جاری Node', run: () => { const safe = ['NODE_ENV','PORT','PATH','HOME','USER','TRUST_PROXY','ADMIN_USERNAME']; const result = safe.map(k => `${k}=${process.env[k] ?? '(تعریف نشده)'}`).join('\n'); return Promise.resolve({ ok: true, output: result }); } },

  // بررسی یکپارچگی و لاگ
  { id: 'audit-rules', title: 'قوانین auditd', description: 'قوانین فعال audit (نظارت بر فایل و syscall)', run: () => command('auditctl', ['-l']) },
  { id: 'audit-log-tail', title: 'آخرین رویدادهای audit', description: '۵۰ رویداد آخر از /var/log/audit/audit.log', run: () => command('tail', ['-n', '50', '/var/log/audit/audit.log']) },
  { id: 'dmesg-errors', title: 'خطاهای kernel (dmesg)', description: 'پیام‌های خطا و هشدار هسته', run: () => command('dmesg', ['--level=err,warn', '--time-format=reltime', '--notime']) },
  { id: 'syslog-tail', title: 'آخرین syslog', description: '۵۰ خط آخر /var/log/syslog', run: () => command('tail', ['-n', '50', '/var/log/syslog']) },
  { id: 'auth-log-tail', title: 'لاگ احراز هویت', description: '۵۰ خط آخر /var/log/auth.log (تلاش‌های ورود)', run: () => command('tail', ['-n', '50', '/var/log/auth.log']) },

  // بررسی iptables
  { id: 'iptables-rules', title: 'قوانین iptables', description: 'فهرست کامل قوانین iptables (IPv4)', run: () => command('iptables', ['-L', '-n', '-v', '--line-numbers']) },
  { id: 'ip6tables-rules', title: 'قوانین ip6tables', description: 'فهرست کامل قوانین iptables (IPv6)', run: () => command('ip6tables', ['-L', '-n', '-v', '--line-numbers']) },
];
const toolIndex = new Map(tools.map((item) => [item.id, item]));

app.get('/api/health', (_req, res) => res.json({ ok: true, serverTime: now() }));

app.post('/api/auth/register', authLimiter, (req, res) => {
  const fullName = clean(req.body.fullName, 80);
  const username = clean(req.body.username, 32);
  const phone = normalPhone(req.body.phone);
  const password = req.body.password;
  if (fullName.length < 3 || !usernameOk(username) || !/^\+?[0-9]{10,15}$/.test(phone) || !passwordOk(password)) {
    return res.status(400).json({ error: 'نام، نام کاربری، شماره همراه یا رمز عبور معتبر نیست. رمز باید حداقل ۱۰ کاراکتر و شامل حرف و عدد باشد.' });
  }
  if (password !== req.body.confirmPassword) return res.status(400).json({ error: 'تکرار رمز عبور یکسان نیست.' });
  const id = uuid();
  try {
    db.prepare('INSERT INTO users (id, full_name, username, phone, password_hash, status, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)')
      .run(id, fullName, username, phone, bcrypt.hashSync(password, 12), 'awaiting_payment', now());
  } catch (error) {
    if (String(error.message).includes('UNIQUE')) return res.status(409).json({ error: 'این نام کاربری یا شماره همراه قبلاً ثبت شده است.' });
    throw error;
  }
  setCookie(res, 'ge_payment', signSession({ sub: id, scope: 'payment' }, '30m'), 30 * 60 * 1000);
  audit(req, 'user', id, 'account.registered', 'user', id);
  res.status(201).json({ message: 'ثبت‌نام انجام شد. پرداخت را تکمیل و رسید را ثبت کنید.', next: 'payment' });
});

app.post('/api/auth/login', authLimiter, (req, res) => {
  const username = clean(req.body.username, 32);
  const password = String(req.body.password || '');
  const user = db.prepare('SELECT * FROM users WHERE username = ?').get(username);
  if (!user || !bcrypt.compareSync(password, user.password_hash)) {
    audit(req, 'anonymous', null, 'auth.failed', 'user', null, { username });
    return res.status(401).json({ error: 'نام کاربری یا رمز عبور نادرست است.' });
  }
  if (user.status === 'active') {
    setCookie(res, 'ge_session', signSession({ sub: user.id, role: 'user', username: user.username }), 8 * 60 * 60 * 1000);
    audit(req, 'user', user.id, 'auth.login', 'user', user.id);
    return res.json({ message: 'ورود موفق بود.', user: publicUser(user) });
  }
  if (user.status === 'awaiting_payment') {
    setCookie(res, 'ge_payment', signSession({ sub: user.id, scope: 'payment' }, '30m'), 30 * 60 * 1000);
    return res.status(403).json({ error: 'ابتدا رسید پرداخت را ثبت کنید.', status: user.status, next: 'payment' });
  }
  const message = user.status === 'payment_pending' ? 'رسید شما ثبت شده و منتظر تأیید ادمین است.' : 'حساب شما هنوز فعال نیست. برای اطلاعات بیشتر با پشتیبانی تماس بگیرید.';
  return res.status(403).json({ error: message, status: user.status });
});

app.post('/api/auth/logout', (req, res) => {
  clearCookie(res, 'ge_session'); clearCookie(res, 'ge_payment');
  res.json({ ok: true });
});

app.post('/api/auth/change-password', requireAuth, (req, res) => {
  if (req.auth.role !== 'user') return res.status(403).json({ error: 'این عملیات برای حساب کاربری در دسترس نیست.' });
  const currentPassword = String(req.body.currentPassword || '');
  const nextPassword = String(req.body.nextPassword || '');
  const user = db.prepare('SELECT * FROM users WHERE id=?').get(req.auth.sub);
  if (!user || user.status !== 'active') return res.status(403).json({ error: 'حساب فعال نیست.' });
  if (!bcrypt.compareSync(currentPassword, user.password_hash)) return res.status(400).json({ error: 'رمز فعلی نادرست است.' });
  if (!passwordOk(nextPassword)) return res.status(400).json({ error: 'رمز جدید باید حداقل ۱۰ کاراکتر و شامل حرف و عدد باشد.' });
  db.prepare('UPDATE users SET password_hash=? WHERE id=?').run(bcrypt.hashSync(nextPassword, 12), user.id);
  audit(req, 'user', user.id, 'account.password_changed', 'user', user.id);
  res.json({ message: 'رمز عبور با موفقیت تغییر کرد.' });
});

app.get('/api/auth/me', requireAuth, (req, res) => {
  if (req.auth.role === 'admin') return res.json({ role: 'admin', username: ADMIN_USERNAME });
  const user = db.prepare('SELECT * FROM users WHERE id = ?').get(req.auth.sub);
  if (!user || user.status !== 'active') return res.status(401).json({ error: 'حساب فعال نیست.' });
  const license = db.prepare("SELECT * FROM licenses WHERE user_id=? AND status='active'").get(user.id);
  if (!license) return res.status(401).json({ error: 'لایسنس فعال برای این حساب یافت نشد.' });
  res.json({ role: 'user', user: publicUser(user), license: publicLicense(license) });
});

app.post('/api/payments/submit', requirePaymentAccess, upload.single('receipt'), (req, res) => {
  const user = db.prepare('SELECT * FROM users WHERE id = ?').get(req.paymentAccess.sub);
  const cardLast4 = String(req.body.cardLast4 || '');
  if (!user || user.status !== 'awaiting_payment') return res.status(409).json({ error: 'در حال حاضر امکان ثبت رسید جدید وجود ندارد.' });
  if (!/^\d{4}$/.test(cardLast4) || !req.file) return res.status(400).json({ error: 'چهار رقم آخر کارت و تصویر رسید الزامی است.' });
  const type = imageType(req.file.buffer);
  if (!type) return res.status(400).json({ error: 'فایل رسید باید تصویر PNG، JPG یا WEBP واقعی باشد.' });
  const id = uuid();
  const receiptName = `${id}.${type}`;
  fs.writeFileSync(path.join(uploadDir, receiptName), req.file.buffer, { mode: 0o640 });
  const transaction = db.transaction(() => {
    db.prepare('INSERT INTO license_requests (id, name, phone, card_last4, receipt, status, created_at, user_id, amount) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)')
      .run(id, user.full_name, user.phone, cardLast4, receiptName, 'pending', now(), user.id, LICENSE_PRICE);
    db.prepare("UPDATE users SET status='payment_pending' WHERE id=?").run(user.id);
  });
  try { transaction(); }
  catch (error) { fs.rmSync(path.join(uploadDir, receiptName), { force: true }); throw error; }
  clearCookie(res, 'ge_payment');
  audit(req, 'user', user.id, 'payment.submitted', 'license_request', id, { amount: LICENSE_PRICE });
  res.status(201).json({ message: 'رسید ثبت شد؛ پس از تأیید ادمین، حساب شما فعال می‌شود.' });
});

app.post('/api/admin/login', authLimiter, (req, res) => {
  const username = clean(req.body.username, 32);
  const password = String(req.body.password || '');
  if (username !== ADMIN_USERNAME || !bcrypt.compareSync(password, adminPasswordHash)) {
    audit(req, 'anonymous', null, 'admin.login_failed', 'admin', username);
    return res.status(401).json({ error: 'نام کاربری یا رمز ادمین نادرست است.' });
  }
  setCookie(res, 'ge_session', signSession({ sub: ADMIN_USERNAME, role: 'admin', username: ADMIN_USERNAME }), 4 * 60 * 60 * 1000);
  audit(req, 'admin', ADMIN_USERNAME, 'admin.login', 'admin', ADMIN_USERNAME);
  res.json({ message: 'ورود ادمین موفق بود.' });
});

app.get('/api/admin/dashboard', requireAdmin, (req, res) => {
  const counts = db.prepare("SELECT status, COUNT(*) AS count FROM users GROUP BY status").all();
  const pending = db.prepare("SELECT COUNT(*) AS count FROM license_requests WHERE status='pending'").get().count;
  const recentEvents = db.prepare('SELECT actor_type, action, subject_type, subject_id, ip, created_at FROM audit_events ORDER BY created_at DESC LIMIT 12').all();
  audit(req, 'admin', ADMIN_USERNAME, 'admin.dashboard.view');
  res.json({ counts, pendingPayments: pending, host: JSON.parse(hostOverview().output), recentEvents, toolCount: tools.length });
});

app.get('/api/admin/users', requireAdmin, (req, res) => {
  const page = Math.min(Math.max(Number(req.query.page) || 1, 1), 10000);
  const query = clean(req.query.q, 80);
  const offset = (page - 1) * 30;
  const pattern = `%${query}%`;
  const list = db.prepare('SELECT id, full_name, username, phone, status, created_at, activated_at FROM users WHERE full_name LIKE ? OR username LIKE ? OR phone LIKE ? ORDER BY created_at DESC LIMIT 30 OFFSET ?').all(pattern, pattern, pattern, offset);
  res.json({ page, items: list.map((item) => publicUser(item)) });
});

app.patch('/api/admin/users/:id/status', requireAdmin, (req, res) => {
  const status = req.body.status;
  if (!['active', 'suspended'].includes(status)) return res.status(400).json({ error: 'این تغییر وضعیت مجاز نیست.' });
  const user = db.prepare('SELECT id, status FROM users WHERE id=?').get(req.params.id);
  if (!user) return res.status(404).json({ error: 'کاربر یافت نشد.' });
  if (user.status !== 'active' && status === 'suspended') return res.status(409).json({ error: 'فقط حساب فعال را می‌توان تعلیق کرد.' });
  db.prepare('UPDATE users SET status=? WHERE id=?').run(status, user.id);
  audit(req, 'admin', ADMIN_USERNAME, `user.${status}`, 'user', user.id);
  res.json({ message: status === 'suspended' ? 'حساب کاربر تعلیق شد.' : 'حساب کاربر فعال شد.' });
});

app.get('/api/admin/payments', requireAdmin, (req, res) => {
  const status = ['pending', 'approved', 'rejected'].includes(req.query.status) ? req.query.status : 'pending';
  const items = db.prepare('SELECT l.*, u.username FROM license_requests l LEFT JOIN users u ON u.id=l.user_id WHERE l.status=? ORDER BY l.created_at DESC LIMIT 100').all(status);
  res.json({ items: items.map((item) => ({ id: item.id, username: item.username, name: item.name, phone: item.phone, cardLast4: item.card_last4, amount: item.amount, status: item.status, createdAt: item.created_at, reviewedAt: item.reviewed_at, adminNote: item.admin_note, hasReceipt: Boolean(item.receipt) })) });
});

app.get('/api/admin/receipts/:id', requireAdmin, (req, res) => {
  const payment = db.prepare('SELECT receipt FROM license_requests WHERE id=?').get(req.params.id);
  if (!payment?.receipt || !/^[a-f0-9-]+\.(png|jpg|webp)$/.test(payment.receipt)) return res.status(404).end();
  audit(req, 'admin', ADMIN_USERNAME, 'payment.receipt_viewed', 'license_request', req.params.id);
  res.sendFile(path.join(uploadDir, payment.receipt), { headers: { 'Cache-Control': 'private, no-store' } });
});

app.patch('/api/admin/payments/:id', requireAdmin, (req, res) => {
  const status = req.body.status;
  const note = clean(req.body.note, 400);
  if (!['approved', 'rejected'].includes(status)) return res.status(400).json({ error: 'وضعیت نامعتبر است.' });
  const payment = db.prepare('SELECT * FROM license_requests WHERE id=?').get(req.params.id);
  if (!payment) return res.status(404).json({ error: 'پرداخت یافت نشد.' });
  if (payment.status !== 'pending') return res.status(409).json({ error: 'این پرداخت قبلاً بررسی شده است.' });
  const transaction = db.transaction(() => {
    db.prepare('UPDATE license_requests SET status=?, admin_note=?, reviewed_at=?, reviewed_by=? WHERE id=?').run(status, note || null, now(), ADMIN_USERNAME, payment.id);
    if (payment.user_id) {
      db.prepare('UPDATE users SET status=?, activated_at=? WHERE id=?').run(status === 'approved' ? 'active' : 'awaiting_payment', status === 'approved' ? now() : null, payment.user_id);
      if (status === 'approved') {
        db.prepare("INSERT INTO licenses (id, user_id, license_key, status, issued_at) VALUES (?, ?, ?, 'active', ?) ON CONFLICT(user_id) DO UPDATE SET status='active', issued_at=excluded.issued_at, expires_at=NULL")
          .run(uuid(), payment.user_id, `GE-${crypto.randomBytes(10).toString('hex').toUpperCase()}`, now());
      }
    }
  });
  transaction();
  audit(req, 'admin', ADMIN_USERNAME, `payment.${status}`, 'license_request', payment.id, { note });
  res.json({ message: status === 'approved' ? 'پرداخت تأیید و حساب فعال شد.' : 'پرداخت رد شد؛ کاربر می‌تواند رسید تازه ثبت کند.' });
});

app.get('/api/admin/tools', requireAdmin, (_req, res) => res.json({ items: tools.map(({ id, title, description }) => ({ id, title, description })) }));
app.post('/api/admin/tools/:id/run', requireAdmin, async (req, res) => {
  const tool = toolIndex.get(req.params.id);
  if (!tool) return res.status(404).json({ error: 'ابزار یافت نشد.' });
  const result = await tool.run();
  audit(req, 'admin', ADMIN_USERNAME, 'tool.executed', 'tool', tool.id, { ok: result.ok });
  res.json({ tool: { id: tool.id, title: tool.title }, ranAt: now(), ...result });
});
app.get('/api/admin/audit-events', requireAdmin, (_req, res) => {
  res.json({ items: db.prepare('SELECT actor_type, actor_id, action, subject_type, subject_id, ip, detail, created_at FROM audit_events ORDER BY created_at DESC LIMIT 150').all() });
});

app.use((error, _req, res, _next) => {
  if (error instanceof multer.MulterError) return res.status(400).json({ error: 'فایل رسید نامعتبر است یا حجم آن بیش از ۴ مگابایت است.' });
  console.error(error);
  return res.status(500).json({ error: 'خطای داخلی سرور رخ داد.' });
});
app.get('*', (_req, res) => res.sendFile(path.join(__dirname, 'public', 'index.html')));
app.listen(PORT, () => console.log(`God's Eye listening on :${PORT}`));
