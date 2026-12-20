const express = require('express');
const session = require('express-session');
const bcrypt = require('bcryptjs');
const crypto = require('crypto');
const QRCode = require('qrcode');
const path = require('path');
const db = require('./database');

const app = express();
const PORT = 3000;

app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(
  session({
    secret: 'qr-attendance-demo-secret',
    resave: false,
    saveUninitialized: false
  })
);
app.get('/', (req, res) => {
     res.sendFile(path.join(__dirname, 'public', 'student.html'));
   });

   app.use(express.static(path.join(__dirname, 'public')));

// Login
app.post('/api/login', (req, res) => {
  const { identifier, password } = req.body;
  db.get(`SELECT * FROM users WHERE identifier = ?`, [identifier], (err, user) => {
    if (err || !user) return res.status(401).json({ error: 'Invalid credentials' });
    if (!bcrypt.compareSync(password, user.password_hash)) {
      return res.status(401).json({ error: 'Invalid credentials' });
    }
    req.session.user = { id: user.id, name: user.name, identifier: user.identifier, role: user.role };
    res.json({ user: req.session.user });
  });
});

// Logout
app.post('/api/logout', (req, res) => {
  req.session.destroy(() => res.json({ ok: true }));
});

// Current User
app.get('/api/me', (req, res) => {
  if (!req.session.user) return res.status(401).json({ error: 'Not logged in' });
  res.json({ user: req.session.user });
});

// Admin: Create Session
app.post('/api/sessions', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'admin') {
    return res.status(403).json({ error: 'Admin only' });
  }
  const { title } = req.body;
  db.run(`INSERT INTO sessions (title) VALUES (?)`, [title || 'Untitled Session'], function (err) {
    if (err) return res.status(500).json({ error: err.message });
    res.json({ id: this.lastID, title });
  });
});

// Admin: Generate Dynamic QR (valid for 25 seconds)
app.get('/api/sessions/:id/qr', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'admin') {
    return res.status(403).json({ error: 'Admin only' });
  }
  const sessionId = Number(req.params.id);
  const token = crypto.randomBytes(12).toString('hex');
  const expiresAt = Date.now() + 25 * 1000;

  db.run(
    `INSERT INTO tokens (session_id, token, expires_at) VALUES (?, ?, ?)`,
    [sessionId, token, expiresAt],
    async (err) => {
      if (err) return res.status(500).json({ error: err.message });
      const payload = JSON.stringify({ session_id: sessionId, token });
      const qrDataUrl = await QRCode.toDataURL(payload, { width: 280 });
      res.json({ qrDataUrl, expiresAt });
    }
  );
});

app.post('/api/attendance/scan', (req, res) => {
const sessionId = req.body.session_id || req.body.sessionId;
const { token, name, identifier } = req.body;

  if (!sessionId || !token || !name || !identifier) {
    return res.status(400).json({ error: 'Missing QR data, Name, or USN.' });
  }

  // 1. Verify the dynamic QR token is valid and not expired
  db.get(
    `SELECT * FROM tokens WHERE session_id = ? AND token = ?`,
    [sessionId, token],
    (err, tokenRow) => {
      if (err || !tokenRow) {
        return res.status(400).json({ error: 'Invalid or expired QR code.' });
      }
      if (tokenRow.expires_at && new Date(tokenRow.expires_at) < new Date()) {
        return res.status(400).json({ error: 'QR code expired. Please scan the new one.' });
      }

      // 2. Find or create the student in the users table using their USN/ID
      db.get(`SELECT * FROM users WHERE identifier = ?`, [identifier], (err, user) => {
        const recordAttendance = (studentId) => {
          db.run(
            `INSERT INTO attendance (session_id, student_id, timestamp) VALUES (?, ?, datetime('now', 'localtime'))`,
            [sessionId, studentId],
            function (insertErr) {
              if (insertErr) {
                return res.status(400).json({ error: 'Attendance already marked for this USN.' });
              }
              res.json({ message: `✓ Attendance marked for ${name} (${identifier})!` });
            }
          );
        };
     
        if (user) {
          recordAttendance(user.id);
        } else {
          db.run(
            `INSERT INTO users (name, identifier, password_hash, role) VALUES (?, ?, 'guest', 'student')`,
            [name, identifier],
            function (createErr) {
              if (createErr) {
                return res.status(500).json({ error: 'Could not register student record.' });
              }
              recordAttendance(this.lastID);
            }
          );
        }
      });
    }
  );
});
app.listen(3000, () => {
     console.log('Server running on http://localhost:3000');
   });