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

// Student: Scan QR Code
app.post('/api/attendance/scan', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'student') {
    return res.status(403).json({ error: 'Please log in as a student first.' });
  }
  const { session_id, token } = req.body;
  const studentId = req.session.user.id;

  db.get(
    `SELECT * FROM tokens WHERE session_id = ? AND token = ?`,
    [session_id, token],
    (err, row) => {
      if (err || !row) return res.status(400).json({ error: 'Invalid QR code.' });
      if (Date.now() > row.expires_at) {
        return res.status(400).json({ error: 'QR token expired — please scan the current code.' });
      }

      db.run(
        `INSERT INTO attendance (session_id, student_id) VALUES (?, ?)`,
        [session_id, studentId],
        (insertErr) => {
          if (insertErr) {
            return res.status(409).json({ error: 'Attendance already recorded for this session.' });
          }
          res.json({ message: 'Attendance marked successfully!' });
        }
      );
    }
  );
});

// Admin: Get Live Attendance List
app.get('/api/sessions/:id/attendance', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'admin') {
    return res.status(403).json({ error: 'Admin only' });
  }
  db.all(
    `SELECT u.name, u.identifier, a.timestamp
     FROM attendance a
     JOIN users u ON a.student_id = u.id
     WHERE a.session_id = ?
     ORDER BY a.timestamp DESC`,
    [req.params.id],
    (err, rows) => {
      if (err) return res.status(500).json({ error: err.message });
      res.json(rows);
    }
  );
});

// Admin: Download CSV Report
app.get('/api/sessions/:id/export', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'admin') {
    return res.status(403).json({ error: 'Admin only' });
  }
  db.all(
    `SELECT s.title, u.name, u.identifier, a.timestamp
     FROM attendance a
     JOIN users u ON a.student_id = u.id
     JOIN sessions s ON a.session_id = s.id
     WHERE a.session_id = ?`,
    [req.params.id],
    (err, rows) => {
      if (err) return res.status(500).json({ error: err.message });
      let csv = 'Session Title,Student Name,USN / ID,Status,Timestamp\n';
      rows.forEach((r) => {
        csv += `"${r.title}","${r.name}","${r.identifier}","Present","${r.timestamp}"\n`;
      });
      res.header('Content-Type', 'text/csv');
      res.attachment(`attendance_session_${req.params.id}.csv`);
      res.send(csv);
    }
  );
});

app.listen(PORT, () => console.log(`Server running at http://localhost:${PORT}`));