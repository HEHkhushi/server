// server.js
require('dotenv').config();
const express = require('express');
const helmet = require('helmet');
const cors = require('cors');
const { Pool } = require('pg');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');

const app = express();
app.use(helmet());
app.use(express.json());
app.use(cors()); // allow all origins for testing

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  // ssl: { rejectUnauthorized: false } // enable for remote DB if needed
});

const BCRYPT_SALT_ROUNDS = parseInt(process.env.BCRYPT_SALT_ROUNDS || '12');
const JWT_SECRET = process.env.JWT_SECRET;
const JWT_EXPIRES_IN = process.env.JWT_EXPIRES_IN || '7d';

// Helper: generate JWT token
function generateToken(user) {
  const payload = { id: user.id, email: user.email }; // removed role
  return jwt.sign(payload, JWT_SECRET, { expiresIn: JWT_EXPIRES_IN });
}

/* ----------------- Signup ----------------- */
app.post('/api/signup', async (req, res) => {
  try {
    const { full_name, username, email, password } = req.body;
    if (!email || !password) return res.status(400).json({ error: 'Email and password required' });

    // check if user exists
    const q = 'SELECT id FROM users WHERE email = $1';
    const { rows } = await pool.query(q, [email.toLowerCase()]);
    if (rows.length) return res.status(409).json({ error: 'User with this email already exists' });

    const password_hash = await bcrypt.hash(password, BCRYPT_SALT_ROUNDS);

    const insertQ = `INSERT INTO users (full_name, username, email, password_hash)
                     VALUES ($1, $2, $3, $4) RETURNING id, full_name, username, email, created_at`;
    const insertVals = [full_name || null, username || null, email.toLowerCase(), password_hash];
    const insertRes = await pool.query(insertQ, insertVals);
    const user = insertRes.rows[0];

    const token = generateToken(user);
    res.status(201).json({ message: 'Account created', token, user });
  } catch (err) {
    console.error('Signup error', err);
    res.status(500).json({ error: 'Internal server error' });
  }
});

/* ----------------- Login ----------------- */
app.post('/api/login', async (req, res) => {
  try {
    const { emailOrUsername, password } = req.body;
    if (!emailOrUsername || !password) return res.status(400).json({ error: 'Missing credentials' });

    // login by email or username
    const q = `SELECT id, full_name, username, email, password_hash
               FROM users
               WHERE email = $1 OR username = $1
               LIMIT 1`;
    const { rows } = await pool.query(q, [emailOrUsername.toLowerCase()]);
    if (!rows.length) return res.status(401).json({ error: 'Invalid credentials' });

    const user = rows[0];
    const match = await bcrypt.compare(password, user.password_hash);
    if (!match) return res.status(401).json({ error: 'Invalid credentials' });

    const token = generateToken(user);
    delete user.password_hash; // don’t send password
    res.json({ message: 'Login successful', token, user });
  } catch (err) {
    console.error('Login error', err);
    res.status(500).json({ error: 'Internal server error' });
  }
});

/* ----------------- Protected example route ----------------- */
function authMiddleware(req, res, next) {
  const authHeader = req.headers.authorization;
  if (!authHeader) return res.status(401).json({ error: 'No token' });
  const token = authHeader.split(' ')[1];
  try {
    const payload = jwt.verify(token, JWT_SECRET);
    req.user = payload;
    next();
  } catch (err) {
    return res.status(401).json({ error: 'Invalid token' });
  }
}

app.get('/api/me', authMiddleware, async (req, res) => {
  const q = 'SELECT id, full_name, username, email, created_at FROM users WHERE id = $1';
  const { rows } = await pool.query(q, [req.user.id]);
  if (!rows.length) return res.status(404).json({ error: 'User not found' });
  res.json({ user: rows[0] });
});

const PORT = process.env.PORT || 4000;
app.listen(PORT, () => console.log(`Server listening on ${PORT}`));
