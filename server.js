const express = require('express');
const path = require('path');
const fs = require('fs');
const app = express();

const JSON_FILE = path.join(__dirname, 'accounts.json');

app.use(express.json());
app.use(express.static(path.join(__dirname)));

if (!fs.existsSync(JSON_FILE)) {
  fs.writeFileSync(JSON_FILE, JSON.stringify([]));
}

const readUsers = () => JSON.parse(fs.readFileSync(JSON_FILE, 'utf8'));
const writeUsers = (data) => fs.writeFileSync(JSON_FILE, JSON.stringify(data, null, 2));

app.get('/', (req, res) => res.sendFile(path.join(__dirname, 'index.html')));
app.get('/index.html', (req, res) => res.sendFile(path.join(__dirname, 'index.html')));
app.get('/register.html', (req, res) => res.sendFile(path.join(__dirname, 'register.html')));
app.get('/login.html', (req, res) => res.sendFile(path.join(__dirname, 'login.html')));
app.get('/dashboard.html', (req, res) => res.sendFile(path.join(__dirname, 'dashboard.html')));
app.get('/market.html', (req, res) => res.sendFile(path.join(__dirname, 'market.html')));
app.get('/bazaar.html', (req, res) => res.sendFile(path.join(__dirname, 'bazaar.html')));
app.get('/chat.html', (req, res) => res.sendFile(path.join(__dirname, 'chat.html')));
app.get('/collection.html', (req, res) => res.sendFile(path.join(__dirname, 'collection.html')));

app.post('/api/register', (req, res) => {
  const { username, password } = req.body;
  const users = readUsers();
  if (users.find(u => u.username === username)) {
    return res.status(400).json({ message: "Username already taken" });
  }
  users.push({ username, password });
  writeUsers(users);
  res.status(201).json({ message: "User registered successfully" });
});

app.post('/api/login', (req, res) => {
  const { username, password } = req.body;
  const users = readUsers();
  const matchedUser = users.find(u => u.username === username && u.password === password);
  if (!matchedUser) {
    return res.status(401).json({ message: "Invalid username or password" });
  }
  res.status(200).json({ message: "Login successful" });
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, "0.0.0.0", () => {
  console.log(`Server binding to 0.0.0.0:${PORT}`);
});