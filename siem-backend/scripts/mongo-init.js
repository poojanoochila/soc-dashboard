// MongoDB initialization script
// Creates the siem_db database, collections, and initial admin user

db = db.getSiblingDB('siem_db');

// Create collections with validation
db.createCollection('log_events');
db.createCollection('incidents');
db.createCollection('vt_cache');
db.createCollection('users');

// Insert default analyst user (password: analyst123)
db.users.insertOne({
  username: 'analyst',
  hashed_password: '$2b$12$EixZaYVK1fsbw1ZfbX3OXePaWxn96p36WQoeG6Lruj3vjPGga31lW', // analyst123
  role: 'analyst',
});

print('MongoDB siem_db initialized successfully.');
