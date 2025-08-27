const express = require("express");
const session = require("express-session");
const bcrypt = require("bcryptjs");
const sqlite3 = require("sqlite3").verbose();
const path = require("path");

const app = express();
const PORT = 3000;

const db = new sqlite3.Database("./db.sqlite", (err) => {
  if (err) console.error(err.message);
  else console.log("✅ Connected to SQLite database");
});

db.run(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT,
    email TEXT UNIQUE,
    password TEXT,
    login_attempts INTEGER DEFAULT 0
  )
`);


app.use(express.urlencoded({ extended: true }));
app.use(session({
  secret: "secret123",
  resave: false,
  saveUninitialized: true,
}));

app.set("view engine", "ejs");
app.set("views", path.join(__dirname, "views"));

function isAuth(req, res, next) {
  if (req.session.user) next();
  else res.redirect("/login");
}

app.get("/", isAuth, (req, res) => {
  db.all("SELECT id, username, email FROM users", [], (err, users) => {
    if (err) {
      console.error(err);
      return res.send("Error get user data");
    }
    res.render("home", { user: req.session.user, users });
  });
});


app.get("/login", (req, res) => {
  res.render("login", { error: null });
});

app.post("/login", (req, res) => {
  const { email, password } = req.body;

  db.get("SELECT * FROM users WHERE email = ?", [email], async (err, user) => {
    if (!user) return res.render("login", { error: "User not found" });

    
    if (user.login_attempts >= 3) {
      return res.render("login", { error: "Account locked!." });
    }

    const valid = await bcrypt.compare(password, user.password);

    if (!valid) {
      
      db.run("UPDATE users SET login_attempts = login_attempts + 1 WHERE id = ?", [user.id]);
      const attemptsLeft = 2 - user.login_attempts; 
      return res.render("login", {
        error: `Wrong password! Attempts left: ${attemptsLeft < 0 ? 0 : attemptsLeft}`
      });
    }

    
    db.run("UPDATE users SET login_attempts = 0 WHERE id = ?", [user.id]);
    req.session.user = user;
    res.redirect("/");
  });
});


app.get("/register", (req, res) => {
  res.render("register", { error: null });
});

app.post("/register", async (req, res) => {
  const { username, email, password } = req.body;
  const hashed = await bcrypt.hash(password, 10);
  db.run("INSERT INTO users(username, email, password) VALUES (?, ?, ?)",
    [username, email, hashed],
    function(err) {
      if (err) return res.render("register", { error: "Email already exists" });
      res.redirect("/login");
    }
  );
});

app.get("/logout", (req, res) => {
  req.session.destroy();
  res.redirect("/login");
});

app.listen(PORT, () => console.log(`🚀 Server running at http://localhost:${PORT}`));
