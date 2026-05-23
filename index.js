const express = require('express');
const bcrypt = require('bcrypt');
const { v4: uuidv4 } = require('uuid');
const initSqlJs = require('sql.js');
const fs = require('fs');
const path = require('path');

const app = express();
const PORT = 3000;
const DB_PATH = path.join(__dirname, 'api_keys.db');
const ADMIN_ID = 'admin_001';

app.use(express.json());

let db;

async function initDatabase() {
  const SQL = await initSqlJs();
  
  if (fs.existsSync(DB_PATH)) {
    const fileBuffer = fs.readFileSync(DB_PATH);
    db = new SQL.Database(fileBuffer);
  } else {
    db = new SQL.Database();
  }
  
  db.run(`
    CREATE TABLE IF NOT EXISTS api_keys (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      hashed_key TEXT NOT NULL UNIQUE,
      user_id TEXT NOT NULL,
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
      last_used_at DATETIME
    )
  `);
  
  try {
    db.run('ALTER TABLE api_keys ADD COLUMN last_used_at DATETIME');
  } catch (e) {
  }
  
  saveDatabase();
}

function saveDatabase() {
  const data = db.export();
  const buffer = Buffer.from(data);
  fs.writeFileSync(DB_PATH, buffer);
}

async function verifyKey(req, res, next) {
  const apiKey = req.headers['x-api-key'];
  
  if (!apiKey) {
    return res.status(401).json({ error: 'API key is missing' });
  }
  
  try {
    const allKeys = [];
    const stmt = db.prepare('SELECT id, hashed_key, user_id FROM api_keys');
    while (stmt.step()) {
      allKeys.push(stmt.getAsObject());
    }
    stmt.free();
    
    for (const row of allKeys) {
      const isValid = await bcrypt.compare(apiKey, row.hashed_key);
      if (isValid) {
        req.user_id = row.user_id;
        req.key_id = row.id;
        
        db.run(
          'UPDATE api_keys SET last_used_at = CURRENT_TIMESTAMP WHERE id = ?',
          [row.id]
        );
        saveDatabase();
        
        return next();
      }
    }
    
    return res.status(401).json({ error: 'Invalid API key' });
  } catch (error) {
    return res.status(500).json({ error: 'Internal server error' });
  }
}

async function verifyAdmin(req, res, next) {
  const apiKey = req.headers['x-api-key'];
  
  if (!apiKey) {
    return res.status(401).json({ error: 'API key is missing' });
  }
  
  try {
    const allKeys = [];
    const stmt = db.prepare('SELECT id, hashed_key, user_id FROM api_keys');
    while (stmt.step()) {
      allKeys.push(stmt.getAsObject());
    }
    stmt.free();
    
    for (const row of allKeys) {
      const isValid = await bcrypt.compare(apiKey, row.hashed_key);
      if (isValid) {
        if (row.user_id === ADMIN_ID) {
          req.user_id = row.user_id;
          return next();
        } else {
          return res.status(403).json({ error: 'Admin access required' });
        }
      }
    }
    
    return res.status(401).json({ error: 'Invalid API key' });
  } catch (error) {
    return res.status(500).json({ error: 'Internal server error' });
  }
}

app.post('/api/keys', async (req, res) => {
  try {
    const { user_id } = req.body;

    if (!user_id) {
      return res.status(400).json({ error: 'user_id is required' });
    }

    const apiKey = uuidv4();
    const hashedKey = await bcrypt.hash(apiKey, 10);

    db.run(
      'INSERT INTO api_keys (hashed_key, user_id) VALUES (?, ?)',
      [hashedKey, user_id]
    );
    saveDatabase();

    res.status(201).json({ api_key: apiKey });
  } catch (error) {
    res.status(500).json({ error: 'Internal server error' });
  }
});

app.get('/api/protected', verifyKey, (req, res) => {
  res.json({ 
    message: 'Access granted to protected route',
    user_id: req.user_id 
  });
});

app.get('/api/keys/usage', verifyAdmin, (req, res) => {
  try {
    const keys = [];
    const stmt = db.prepare('SELECT user_id, last_used_at FROM api_keys');
    while (stmt.step()) {
      keys.push(stmt.getAsObject());
    }
    stmt.free();
    
    res.json({ keys });
  } catch (error) {
    res.status(500).json({ error: 'Internal server error' });
  }
});

initDatabase().then(() => {
  app.listen(PORT, () => {
    console.log(`Server is running on port ${PORT}`);
  });
}).catch(err => {
  console.error('Failed to initialize database:', err);
});
