require('dotenv').config();
const express = require('express');
const bodyParser = require('body-parser');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const Database = require('better-sqlite3');
const path = require('path');

const PORT = process.env.PORT || 3000;
const SECRET = process.env.SECRET || 'dev-secret-change-me';

const app = express();
app.use(cors({
  origin: '*', // Allow all origins for now, restrict in production
  credentials: true,
  methods: ['GET', 'POST', 'OPTIONS'],
  allowedHeaders: ['Content-Type', 'Authorization']
}));
app.use(bodyParser.json());
app.options('*', cors()); // Pre-flight requests

// DB file next to server
const dbPath = path.resolve(__dirname, 'users.db');
const db = new Database(dbPath);

// Initialize table
db.prepare(`CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT UNIQUE NOT NULL,
  password_hash TEXT NOT NULL,
  is_admin INTEGER DEFAULT 0,
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP
)`).run();

// Create admin user if provided in env
async function ensureAdmin(){
  const adminUser = process.env.ADMIN_USER;
  const adminPass = process.env.ADMIN_PASS;
  if(adminUser && adminPass){
    const exists = db.prepare('SELECT id FROM users WHERE username=?').get(adminUser);
    if(!exists){
      const hash = await bcrypt.hash(adminPass, 10);
      db.prepare('INSERT INTO users (username,password_hash,is_admin) VALUES (?,?,1)').run(adminUser, hash);
      console.log('Admin user created:', adminUser);
    }
  }
}

ensureAdmin().catch(err=>console.error(err));

// Helper: generate JWT
function genToken(user){
  return jwt.sign({ id: user.id, username: user.username, is_admin: !!user.is_admin }, SECRET, { expiresIn: '7d' });
}

// Middleware: authenticate token
function authMiddleware(req,res,next){
  const header = req.headers.authorization;
  if(!header || !header.startsWith('Bearer ')) return res.status(401).json({error:'Missing token'});
  const token = header.split(' ')[1];
  try{
    const payload = jwt.verify(token, SECRET);
    req.user = payload;
    next();
  }catch(err){
    return res.status(401).json({ error: 'Invalid token' });
  }
}

// Signup
app.post('/api/signup', async (req,res)=>{
  const { username, password } = req.body || {};
  if(!username || !password) return res.status(400).json({ error: 'username and password required' });
  
  // Validate password minimum length
  if(password.length < 8) return res.status(400).json({ error: 'password_too_short' });
  
  try{
    const exists = db.prepare('SELECT id FROM users WHERE username = ?').get(username);
    if(exists) return res.status(409).json({ error: 'username_taken' });
    const hash = await bcrypt.hash(password, 10);
    const info = db.prepare('INSERT INTO users (username,password_hash) VALUES (?,?)').run(username, hash);
    const user = { id: info.lastInsertRowid, username, is_admin: 0 };
    const token = genToken(user);
    res.status(201).json({ token, user });
  }catch(err){
    console.error(err);
    res.status(500).json({ error: 'server_error' });
  }
});

// Login
app.post('/api/login', async (req,res)=>{
  const { username, password } = req.body || {};
  if(!username || !password) return res.status(400).json({ error: 'username and password required' });
  try{
    const userRow = db.prepare('SELECT id, username, password_hash, is_admin FROM users WHERE username = ?').get(username);
    if(!userRow) return res.status(401).json({ error: 'invalid_credentials' });
    const ok = await bcrypt.compare(password, userRow.password_hash);
    if(!ok) return res.status(401).json({ error: 'invalid_credentials' });
    const user = { id: userRow.id, username: userRow.username, is_admin: !!userRow.is_admin };
    const token = genToken(user);
    res.json({ token, user });
  }catch(err){
    console.error(err);
    res.status(500).json({ error: 'server_error' });
  }
});

// Get current user
app.get('/api/me', authMiddleware, (req,res)=>{
  const user = db.prepare('SELECT id, username, is_admin, created_at FROM users WHERE id = ?').get(req.user.id);
  if(!user) return res.status(404).json({ error: 'not_found' });
  res.json({ user });
});

// Admin-only: list users
app.get('/api/users', authMiddleware, (req,res)=>{
  if(!req.user.is_admin) return res.status(403).json({ error: 'forbidden' });
  const rows = db.prepare('SELECT id, username, is_admin, created_at FROM users ORDER BY id DESC').all();
  res.json({ users: rows });
});

// Simple health check
app.get('/api/health', (req,res)=> res.json({ ok:true, timestamp: new Date().toISOString() }));

// Catch-all for undefined routes
app.use((req,res)=> res.status(404).json({ error: 'not_found', path: req.path }));

const server = app.listen(PORT, '0.0.0.0', ()=> {
  console.log(`\n✓ Auth API listening on port ${PORT}`);
  console.log(`  Local: http://localhost:${PORT}`);
  console.log(`  API endpoints:`);
  console.log(`    POST   /api/signup`);
  console.log(`    POST   /api/login`);
  console.log(`    GET    /api/me`);
  console.log(`    GET    /api/users (admin)`);
  console.log(`    GET    /api/health\n`);
});
