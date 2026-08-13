
const express = require("express");
const session = require("express-session");
const bcrypt = require("bcryptjs");
const path = require("path");

const app = express();
const PORT = process.env.PORT || 3000;

// Demo admin credentials. CHANGE these before production.
const ADMIN_USER = process.env.GNT_ADMIN_USER || "superadmin";
const ADMIN_PASS = process.env.GNT_ADMIN_PASS || "GNT@ChangeMe123";

const users = new Map();

app.use(express.json());
app.use(express.urlencoded({extended:true}));
app.use(session({
  secret: process.env.SESSION_SECRET || "change-this-session-secret",
  resave: false,
  saveUninitialized: false,
  cookie: { httpOnly: true, sameSite: "lax", secure: false }
}));
app.use(express.static(path.join(__dirname, "public")));

function isAdmin(req, res, next) {
  if (req.session && req.session.isAdmin) return next();
  res.status(401).json({error:"Admin login required"});
}

app.post("/api/admin/login", (req,res)=>{
  const {username,password} = req.body || {};
  if (username === ADMIN_USER && password === ADMIN_PASS) {
    req.session.isAdmin = true;
    return res.json({ok:true, username: ADMIN_USER});
  }
  res.status(401).json({error:"Invalid admin credentials"});
});

app.post("/api/admin/logout", (req,res)=>{
  req.session.destroy(()=>res.json({ok:true}));
});

app.get("/api/admin/me", (req,res)=>{
  res.json({loggedIn:!!(req.session && req.session.isAdmin), username:req.session?.isAdmin ? ADMIN_USER : null});
});

app.get("/api/admin/users", isAdmin, (req,res)=>{
  res.json([...users.values()].map(u=>({id:u.id, username:u.username, createdAt:u.createdAt})));
});

app.post("/api/admin/users", isAdmin, async (req,res)=>{
  const {username,password} = req.body || {};
  if (!username || !password || password.length < 6)
    return res.status(400).json({error:"Username and password (6+ chars) are required"});
  if (users.has(username))
    return res.status(409).json({error:"Username already exists"});
  const user = {id:Date.now().toString(), username, passwordHash:await bcrypt.hash(password,10), createdAt:new Date().toISOString()};
  users.set(username,user);
  res.json({ok:true, user:{id:user.id,username:user.username,createdAt:user.createdAt}});
});

app.delete("/api/admin/users/:username", isAdmin, (req,res)=>{
  if (users.delete(req.params.username)) return res.json({ok:true});
  res.status(404).json({error:"User not found"});
});

app.listen(PORT, ()=>console.log(`GNT Gaming running at http://localhost:${PORT}`));
