require("dotenv").config();
const express = require("express");
const session = require("express-session");
const SQLiteStore = require("connect-sqlite3")(session);
const Database = require("better-sqlite3");
const bcrypt = require("bcryptjs");
const multer = require("multer");
const path = require("path");
const fs = require("fs");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");

const app = express();
app.set("trust proxy", 1);
const PORT = Number(process.env.PORT || 3000);
const ROOT = __dirname;
const DATA_DIR = process.env.DATA_DIR || path.join(ROOT, "data");
const UPLOAD_DIR = path.join(DATA_DIR, "uploads");
fs.mkdirSync(DATA_DIR, { recursive: true });
fs.mkdirSync(UPLOAD_DIR, { recursive: true });

if (!process.env.SESSION_SECRET) {
  console.warn("WARNING: SESSION_SECRET is missing. Set it in .env before deployment.");
}
if (!process.env.ADMIN_PASSWORD || process.env.ADMIN_PASSWORD === "change-this-before-launch") {
  console.warn("WARNING: Set a strong ADMIN_PASSWORD in .env before deployment.");
}

const db = new Database(path.join(DATA_DIR, "maa-laxmi.db"));
db.pragma("journal_mode = WAL");
db.exec(`
  CREATE TABLE IF NOT EXISTS admins (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL
  );
  CREATE TABLE IF NOT EXISTS products (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    category TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    details TEXT NOT NULL DEFAULT '',
    image TEXT NOT NULL DEFAULT '',
    featured INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  );
  CREATE TABLE IF NOT EXISTS enquiries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    phone TEXT NOT NULL,
    email TEXT DEFAULT '',
    category TEXT DEFAULT '',
    quantity TEXT DEFAULT '',
    message TEXT DEFAULT '',
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  );
  CREATE TABLE IF NOT EXISTS site_settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
  );
`);

const adminUser = process.env.ADMIN_USERNAME || "admin";
const adminPass = process.env.ADMIN_PASSWORD || "change-this-before-launch";
const existingAdmin = db.prepare("SELECT id FROM admins WHERE username = ?").get(adminUser);
if (!existingAdmin && adminPass !== "change-this-before-launch") {
  db.prepare("INSERT INTO admins (username, password_hash) VALUES (?, ?)").run(adminUser, bcrypt.hashSync(adminPass, 12));
}

const seedCount = db.prepare("SELECT COUNT(*) AS count FROM products").get().count;
if (seedCount === 0) {
  const seed = [
    ["Contemporary Steel Almirah", "Steel Almirahs", "Practical storage with a clean, contemporary look.", "Illustrative catalogue image. Confirm exact dimensions, finish and availability with our team.", "https://images.unsplash.com/photo-1595428774223-ef52624120d2?auto=format&fit=crop&w=1200&q=85", 1],
    ["Classic Wooden Almirah", "Wooden Almirahs", "Warm wood styling for organised everyday living.", "Illustrative catalogue image. Ask us about available designs and finishes.", "https://images.unsplash.com/photo-1616486338812-3dadae4b4ace?auto=format&fit=crop&w=1200&q=85", 1],
    ["Modern 3-Seater Sofa", "Sofas", "Comfort-focused seating with custom design options.", "Sofas are manufactured by MAA LAXMI INDUSTRIES. Ask about preferred size, colour, fabric and design.", "https://images.unsplash.com/photo-1555041469-a586c61ea9bc?auto=format&fit=crop&w=1200&q=85", 1],
    ["L-Shaped Family Sofa", "Sofas", "A relaxed seating option for family spaces.", "Sofas are manufactured by MAA LAXMI INDUSTRIES. Custom requirements can be discussed with our team.", "https://images.unsplash.com/photo-1550254478-ead40cc54513?auto=format&fit=crop&w=1200&q=85", 0],
    ["Contemporary Bed", "Other Furniture", "A simple, versatile bedroom furniture option.", "Illustrative catalogue image. Contact us to confirm available styles and specifications.", "https://images.unsplash.com/photo-1505693416388-ac5ce068fe85?auto=format&fit=crop&w=1200&q=85", 0],
    ["Dining Furniture", "Other Furniture", "Furniture options for everyday dining spaces.", "Illustrative catalogue image. Contact us for current availability and details.", "https://images.unsplash.com/photo-1617806118233-18e1de247200?auto=format&fit=crop&w=1200&q=85", 0]
  ];
  const insert = db.prepare("INSERT INTO products (name,category,description,details,image,featured) VALUES (?,?,?,?,?,?)");
  const tx = db.transaction(rows => rows.forEach(row => insert.run(...row)));
  tx(seed);
}

app.disable("x-powered-by");
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      styleSrc: ["'self'", "'unsafe-inline'", "https://fonts.googleapis.com"],
      fontSrc: ["'self'", "https://fonts.gstatic.com"],
      imgSrc: ["'self'", "data:", "https://images.unsplash.com", "https://plus.unsplash.com"],
      scriptSrc: ["'self'"],
      connectSrc: ["'self'"]
    }
  }
}));
app.use(express.json({ limit: "1mb" }));
app.use(express.urlencoded({ extended: true }));
app.use(session({
  store: new SQLiteStore({ db: "sessions.db", dir: DATA_DIR }),
  secret: process.env.SESSION_SECRET || "development-only-change-me",
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    sameSite: "lax",
    secure: process.env.NODE_ENV === "production",
    maxAge: 1000 * 60 * 60 * 8
  }
}));
app.use(express.static(path.join(ROOT, "public")));
app.use("/uploads", express.static(UPLOAD_DIR));

const loginLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 8, standardHeaders: true, legacyHeaders: false });
const upload = multer({
  storage: multer.diskStorage({
    destination: (_, __, cb) => cb(null, UPLOAD_DIR),
    filename: (_, file, cb) => cb(null, Date.now() + "-" + Math.random().toString(36).slice(2, 9) + path.extname(file.originalname).toLowerCase())
  }),
  limits: { fileSize: 5 * 1024 * 1024 },
  fileFilter: (_, file, cb) => {
    if (!["image/jpeg", "image/png", "image/webp"].includes(file.mimetype)) return cb(new Error("Only JPG, PNG and WebP images are allowed."));
    cb(null, true);
  }
});

function requireAdmin(req, res, next) {
  if (!req.session.adminId) return res.status(401).json({ error: "Please sign in." });
  next();
}
function clean(value, max = 2000) {
  return String(value || "").trim().slice(0, max);
}

app.get("/api/products", (req, res) => {
  const rows = db.prepare("SELECT id,name,category,description,details,image,featured FROM products ORDER BY featured DESC, id DESC").all();
  res.json(rows);
});
app.get("/api/products/:id", (req, res) => {
  const row = db.prepare("SELECT id,name,category,description,details,image,featured FROM products WHERE id=?").get(Number(req.params.id));
  if (!row) return res.status(404).json({ error: "Product not found." });
  res.json(row);
});
app.post("/api/enquiries", (req, res) => {
  const name = clean(req.body.name, 100);
  const phone = clean(req.body.phone, 30);
  if (!name || !phone) return res.status(400).json({ error: "Name and mobile number are required." });
  const data = {
    name, phone, email: clean(req.body.email, 150), category: clean(req.body.category, 100),
    quantity: clean(req.body.quantity, 100), message: clean(req.body.message, 2000)
  };
  db.prepare("INSERT INTO enquiries (name,phone,email,category,quantity,message) VALUES (@name,@phone,@email,@category,@quantity,@message)").run(data);
  res.status(201).json({ ok: true, message: "Thank you. Your enquiry has been received." });
});

app.post("/api/admin/login", loginLimiter, (req, res) => {
  const username = clean(req.body.username, 80);
  const password = String(req.body.password || "");
  const admin = db.prepare("SELECT id,username,password_hash FROM admins WHERE username=?").get(username);
  if (!admin || !bcrypt.compareSync(password, admin.password_hash)) return res.status(401).json({ error: "Invalid username or password." });
  req.session.regenerate(err => {
    if (err) return res.status(500).json({ error: "Could not start a secure session." });
    req.session.adminId = admin.id;
    req.session.adminName = admin.username;
    res.json({ ok: true, username: admin.username });
  });
});
app.post("/api/admin/logout", requireAdmin, (req, res) => req.session.destroy(() => res.json({ ok: true })));
app.get("/api/admin/me", requireAdmin, (req, res) => res.json({ username: req.session.adminName }));
app.get("/api/admin/enquiries", requireAdmin, (req, res) => {
  res.json(db.prepare("SELECT * FROM enquiries ORDER BY id DESC LIMIT 300").all());
});
app.delete("/api/admin/enquiries/:id", requireAdmin, (req, res) => {
  db.prepare("DELETE FROM enquiries WHERE id=?").run(Number(req.params.id));
  res.json({ ok: true });
});
app.post("/api/admin/products", requireAdmin, (req, res) => {
  const p = {
    name: clean(req.body.name, 120), category: clean(req.body.category, 80),
    description: clean(req.body.description, 500), details: clean(req.body.details, 2000),
    image: clean(req.body.image, 1000), featured: req.body.featured ? 1 : 0
  };
  if (!p.name || !p.category) return res.status(400).json({ error: "Product name and category are required." });
  const result = db.prepare("INSERT INTO products (name,category,description,details,image,featured) VALUES (@name,@category,@description,@details,@image,@featured)").run(p);
  res.status(201).json({ id: result.lastInsertRowid });
});
app.put("/api/admin/products/:id", requireAdmin, (req, res) => {
  const p = {
    id: Number(req.params.id), name: clean(req.body.name, 120), category: clean(req.body.category, 80),
    description: clean(req.body.description, 500), details: clean(req.body.details, 2000),
    image: clean(req.body.image, 1000), featured: req.body.featured ? 1 : 0
  };
  if (!p.name || !p.category) return res.status(400).json({ error: "Product name and category are required." });
  db.prepare("UPDATE products SET name=@name,category=@category,description=@description,details=@details,image=@image,featured=@featured WHERE id=@id").run(p);
  res.json({ ok: true });
});
app.delete("/api/admin/products/:id", requireAdmin, (req, res) => {
  db.prepare("DELETE FROM products WHERE id=?").run(Number(req.params.id));
  res.json({ ok: true });
});
app.post("/api/admin/upload", requireAdmin, (req, res) => {
  upload.single("image")(req, res, err => {
    if (err) return res.status(400).json({ error: err.message });
    if (!req.file) return res.status(400).json({ error: "Choose an image file." });
    res.json({ url: "/uploads/" + req.file.filename });
  });
});

app.get("/admin", (req, res) => res.sendFile(path.join(ROOT, "public", "admin.html")));
app.get("*", (req, res) => res.sendFile(path.join(ROOT, "public", "index.html")));

app.listen(PORT, () => console.log(`MAA LAXMI INDUSTRIES website running at http://localhost:${PORT}`));
