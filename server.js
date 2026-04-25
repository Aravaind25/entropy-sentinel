const express    = require('express');
const bcrypt     = require('bcrypt');
const cors       = require('cors');
const path       = require('path');
const { exec }   = require('child_process');
const rateLimit  = require('express-rate-limit');
const sqlite3    = require('sqlite3').verbose();

const app = express();

// ══════════════════════════════════════════════
//  MIDDLEWARE
// ══════════════════════════════════════════════
app.use(express.json());

// FIX: Restrict CORS to your own origin in production
// Change the origin to your deployed domain e.g. 'https://yourapp.com'
app.use(cors({
    origin: process.env.ALLOWED_ORIGIN || '*',
    methods: ['GET', 'POST'],
    allowedHeaders: ['Content-Type', 'Authorization']
}));

// Serve frontend
app.use(express.static(path.join(__dirname, 'public')));

// ══════════════════════════════════════════════
//  RATE LIMITING  (FIX: brute force protection)
// ══════════════════════════════════════════════
const loginLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,  // 15 minutes
    max: 20,                    // max 20 login attempts per window
    message: { success: false, error: 'TOO MANY ATTEMPTS. TRY AGAIN IN 15 MINUTES.' },
    standardHeaders: true,
    legacyHeaders: false,
});

const registerLimiter = rateLimit({
    windowMs: 60 * 60 * 1000,  // 1 hour
    max: 10,
    message: { success: false, error: 'TOO MANY REGISTRATIONS. TRY AGAIN LATER.' },
});

// ══════════════════════════════════════════════
//  DATABASE
// ══════════════════════════════════════════════
const db = new sqlite3.Database('./sentinel.db', (err) => {
    if (err) console.error('[!] Database error:', err.message);
    else console.log('[*] Connected to Sentinel Database.');
});

db.serialize(() => {
    db.run(`CREATE TABLE IF NOT EXISTS operatives (
        id            INTEGER PRIMARY KEY AUTOINCREMENT,
        username      TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL,
        role          TEXT DEFAULT 'user',
        created_at    DATETIME DEFAULT CURRENT_TIMESTAMP
    )`);

    // FIX: Removed attempted_password column — never store plaintext passwords
    // Added ip, user_agent for real audit trail
    db.run(`CREATE TABLE IF NOT EXISTS auth_logs (
        id         INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp  DATETIME DEFAULT CURRENT_TIMESTAMP,
        username   TEXT,
        status     TEXT,
        ip         TEXT,
        user_agent TEXT
    )`);
});

// ══════════════════════════════════════════════
//  INPUT VALIDATION HELPER  (FIX: was missing)
// ══════════════════════════════════════════════
function validateInput(username, password) {
    const errors = [];
    if (!username || typeof username !== 'string') errors.push('Username required.');
    if (!password || typeof password !== 'string') errors.push('Password required.');
    if (username && (username.length < 3 || username.length > 32)) errors.push('Username must be 3–32 chars.');
    if (password && password.length < 4) errors.push('Password must be at least 4 chars.');
    // Allow only safe username characters
    if (username && !/^[a-zA-Z0-9_.-]+$/.test(username)) errors.push('Username contains invalid characters.');
    return errors;
}

// ══════════════════════════════════════════════
//  ADMIN AUTH MIDDLEWARE  (FIX: was completely missing)
// ══════════════════════════════════════════════
const ADMIN_SECRET = process.env.ADMIN_SECRET || 'sentinel-admin-2024';

function requireAdmin(req, res, next) {
    const token = req.headers['x-admin-token'];
    if (!token || token !== ADMIN_SECRET) {
        return res.status(403).json({ success: false, error: 'ADMIN ACCESS DENIED.' });
    }
    next();
}

// ══════════════════════════════════════════════
//  SAFE exec WRAPPER  (FIX: command injection)
// ══════════════════════════════════════════════
function runPredict(b64Password, callback) {
    // Only allow base64 characters — strip anything else before passing to shell
    const safe = b64Password.replace(/[^A-Za-z0-9+/=]/g, '');
    if (!safe) return callback(new Error('Invalid input'), null);
    exec(`python3 predict.py ${safe}`, { timeout: 8000, cwd: __dirname }, callback);
}

// ══════════════════════════════════════════════
//  API: REGISTER
// ══════════════════════════════════════════════
app.post('/api/register', registerLimiter, async (req, res) => {
    const { username, password, role } = req.body;

    const errors = validateInput(username, password);
    if (errors.length) return res.status(400).json({ success: false, error: errors.join(' ') });

    // Only allow 'user' or 'admin' roles
    const safeRole = role === 'admin' ? 'admin' : 'user';

    try {
        const hash = await bcrypt.hash(password, 12);  // bumped from 10 → 12
        db.run(
            `INSERT INTO operatives (username, password_hash, role) VALUES (?, ?, ?)`,
            [username.toLowerCase(), hash, safeRole],
            function(err) {
                if (err) return res.status(400).json({ success: false, error: 'USERNAME ALREADY EXISTS.' });
                res.json({ success: true, message: 'Identity established.', role: safeRole });
            }
        );
    } catch (err) {
        console.error('[!] Register error:', err);
        res.status(500).json({ success: false, error: 'Server error.' });
    }
});

// ══════════════════════════════════════════════
//  API: LOGIN
// ══════════════════════════════════════════════
app.post('/api/login', loginLimiter, (req, res) => {
    const { username, password } = req.body;
    const ip        = req.ip || req.connection.remoteAddress;
    const userAgent = req.headers['user-agent'] || 'Unknown';

    const errors = validateInput(username, password);
    if (errors.length) return res.status(400).json({ success: false, error: errors.join(' ') });

    db.get(
        `SELECT * FROM operatives WHERE username = ?`,
        [username.toLowerCase()],
        async (err, row) => {
            let status = 'FAILED - USER NOT FOUND';
            let match  = false;

            if (row) {
                match  = await bcrypt.compare(password, row.password_hash);
                status = match ? 'ACCESS GRANTED' : 'FAILED - INVALID PASSWORD';
            }

            // FIX: Log status, IP, user-agent — NOT the password
            db.run(
                `INSERT INTO auth_logs (username, status, ip, user_agent) VALUES (?, ?, ?, ?)`,
                [username.toLowerCase(), status, ip, userAgent]
            );

            if (match) {
                res.json({
                    success: true,
                    message: 'ACCESS GRANTED.',
                    user: { username: row.username, role: row.role }
                });
            } else {
                // FIX: Uniform error — don't reveal whether the user exists
                res.status(401).json({ success: false, error: 'ACCESS DENIED: INVALID CREDENTIALS.' });
            }
        }
    );
});

// ══════════════════════════════════════════════
//  API: ADMIN OVERWATCH  (FIX: now protected)
// ══════════════════════════════════════════════
app.get('/api/admin/logs', requireAdmin, (req, res) => {
    db.all(
        `SELECT id, timestamp, username, status, ip, user_agent
         FROM auth_logs ORDER BY timestamp DESC LIMIT 100`,
        [],
        (err1, logs) => {
            db.all(
                `SELECT id, username, role, created_at FROM operatives ORDER BY id DESC`,
                [],
                (err2, users) => {
                    if (err1 || err2) return res.status(500).json({ error: 'DB Error' });

                    // Stats summary
                    const total   = users.length;
                    const admins  = users.filter(u => u.role === 'admin').length;
                    const granted = logs.filter(l => l.status === 'ACCESS GRANTED').length;
                    const failed  = logs.filter(l => l.status.startsWith('FAILED')).length;

                    res.json({ logs, users, stats: { total, admins, granted, failed } });
                }
            );
        }
    );
});

// ══════════════════════════════════════════════
//  API: AI ANALYSIS  (FIX: sanitized exec)
// ══════════════════════════════════════════════
app.post('/api/ai-analyze', (req, res) => {
    const { password } = req.body;
    if (!password || typeof password !== 'string') {
        return res.json({ score: 0, label: 'WEAK' });
    }
    if (password.length > 128) {
        return res.json({ score: 0, label: 'WEAK' });
    }

    const b64 = Buffer.from(password).toString('base64');

    runPredict(b64, (error, stdout, stderr) => {
        if (error) {
            console.error('[!] AI error:', stderr);
            return res.status(500).json({ error: 'AI Offline', score: 0, label: 'UNKNOWN' });
        }
        const raw = parseInt(stdout.trim());
        const score = isNaN(raw) ? 0 : Math.min(2, Math.max(0, raw));
        const labels = { 0: 'WEAK', 1: 'MEDIUM', 2: 'STRONG' };
        res.json({ score, label: labels[score] || 'UNKNOWN' });
    });
});

// ══════════════════════════════════════════════
//  START
// ══════════════════════════════════════════════
const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
    console.log(`\n[ SENTINEL ONLINE ] → http://localhost:${PORT}`);
    console.log(`[ ADMIN TOKEN    ] → Set ADMIN_SECRET env var (default: sentinel-admin-2024)`);
    console.log(`[ DB             ] → sentinel.db`);
    console.log(`[ AI ENGINE      ] → predict.py + sentinel_brain.pkl\n`);
});
