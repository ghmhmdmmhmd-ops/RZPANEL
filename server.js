const express = require("express");
const helmet = require("helmet");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const { Pool } = require("pg");
const crypto = require("crypto");

const app = express();
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: "2mb" }));
app.use(express.static("public"));
const pool = new Pool({ connectionString: process.env.DATABASE_URL, ssl: process.env.PGSSL === "true" ? { rejectUnauthorized: false } : undefined });
const PORT = process.env.PORT || 3000;

function encrypt(value) {
  const key = Buffer.from(process.env.APP_ENCRYPTION_KEY || "", "utf8");
  if (key.length !== 32) throw new Error("APP_ENCRYPTION_KEY باید دقیقاً ۳۲ بایت باشد.");
  const iv = crypto.randomBytes(12), cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  const data = Buffer.concat([cipher.update(value, "utf8"), cipher.final()]);
  return [iv.toString("base64"), cipher.getAuthTag().toString("base64"), data.toString("base64")].join(".");
}
function decrypt(value) {
  const key = Buffer.from(process.env.APP_ENCRYPTION_KEY || "", "utf8");
  const [iv, tag, data] = value.split(".");
  const decipher = crypto.createDecipheriv("aes-256-gcm", key, Buffer.from(iv,"base64"));
  decipher.setAuthTag(Buffer.from(tag,"base64"));
  return Buffer.concat([decipher.update(Buffer.from(data,"base64")), decipher.final()]).toString("utf8");
}
async function init() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS admins(id SERIAL PRIMARY KEY, username TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS products(id SERIAL PRIMARY KEY, name TEXT NOT NULL, kind TEXT NOT NULL, protocol TEXT DEFAULT '', volume_gb NUMERIC DEFAULT 0, duration_days INTEGER DEFAULT 0, buy_price NUMERIC DEFAULT 0, sell_price NUMERIC DEFAULT 0, stock INTEGER DEFAULT 0, delivery_data TEXT DEFAULT '', created_at TIMESTAMPTZ DEFAULT NOW());
    CREATE TABLE IF NOT EXISTS orders(id SERIAL PRIMARY KEY, customer TEXT NOT NULL, product_id INTEGER REFERENCES products(id), quantity INTEGER DEFAULT 1, total NUMERIC DEFAULT 0, status TEXT DEFAULT 'pending', receipt_note TEXT DEFAULT '', created_at TIMESTAMPTZ DEFAULT NOW());
    CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT NOT NULL);
  `);
  const username = process.env.ADMIN_USERNAME, password = process.env.ADMIN_PASSWORD;
  if (!username || !password || password.startsWith("CHANGE_ME")) throw new Error("ADMIN_USERNAME و ADMIN_PASSWORD را در .env تنظیم کنید.");
  const hash = await bcrypt.hash(password, 12);
  await pool.query("INSERT INTO admins(username,password_hash) VALUES($1,$2) ON CONFLICT(username) DO NOTHING", [username, hash]);
}
function auth(req,res,next) {
  const token = (req.headers.authorization || "").replace(/^Bearer\s+/i,"");
  try { req.admin = jwt.verify(token, process.env.JWT_SECRET); next(); }
  catch { res.status(401).json({error:"ابتدا وارد پنل شوید."}); }
}
app.get("/api/health", async (_req,res) => {
  try { await pool.query("SELECT 1"); res.json({status:"online",database:"connected"}); }
  catch { res.status(503).json({status:"offline",database:"disconnected"}); }
});
app.post("/api/login", async (req,res) => {
  const {username,password} = req.body || {};
  const r = await pool.query("SELECT * FROM admins WHERE username=$1",[username || ""]);
  if (!r.rowCount || !(await bcrypt.compare(password || "",r.rows[0].password_hash))) return res.status(401).json({error:"نام کاربری یا رمز عبور اشتباه است."});
  const token = jwt.sign({id:r.rows[0].id,username:r.rows[0].username},process.env.JWT_SECRET,{expiresIn:"12h"});
  res.json({token,username:r.rows[0].username});
});
app.get("/api/products", auth, async (_req,res) => {
  const r=await pool.query("SELECT id,name,kind,protocol,volume_gb,duration_days,buy_price,sell_price,stock,created_at FROM products ORDER BY id DESC");
  res.json(r.rows);
});
app.post("/api/products", auth, async (req,res) => {
  const p=req.body || {};
  if (!p.name || !["panel","config"].includes(p.kind)) return res.status(400).json({error:"نام و نوع محصول معتبر لازم است."});
  const r=await pool.query(`INSERT INTO products(name,kind,protocol,volume_gb,duration_days,buy_price,sell_price,stock,delivery_data)
    VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9) RETURNING id`,
    [p.name,p.kind,p.protocol||"",p.volume_gb||0,p.duration_days||0,p.buy_price||0,p.sell_price||0,p.stock||0,p.delivery_data||""]);
  res.json({ok:true,id:r.rows[0].id});
});
app.delete("/api/products/:id", auth, async (req,res) => {
  await pool.query("DELETE FROM products WHERE id=$1",[req.params.id]); res.json({ok:true});
});
app.get("/api/orders", auth, async (_req,res) => {
  const r=await pool.query("SELECT o.*,p.name product_name FROM orders o LEFT JOIN products p ON p.id=o.product_id ORDER BY o.id DESC");
  res.json(r.rows);
});
app.post("/api/orders", auth, async (req,res) => {
  const {customer,product_id,quantity=1,receipt_note=""}=req.body||{};
  if(!customer || !product_id || !Number.isInteger(Number(quantity)) || Number(quantity)<1) return res.status(400).json({error:"اطلاعات سفارش ناقص است."});
  const c=await pool.connect();
  try {
    await c.query("BEGIN");
    const p=await c.query("SELECT * FROM products WHERE id=$1 FOR UPDATE",[product_id]);
    if(!p.rowCount || p.rows[0].stock<quantity) throw new Error("موجودی کافی نیست.");
    const total=Number(p.rows[0].sell_price)*Number(quantity);
    const o=await c.query("INSERT INTO orders(customer,product_id,quantity,total,receipt_note) VALUES($1,$2,$3,$4,$5) RETURNING id",[customer,product_id,quantity,total,receipt_note]);
    await c.query("UPDATE products SET stock=stock-$1 WHERE id=$2",[quantity,product_id]);
    await c.query("COMMIT"); res.json({ok:true,id:o.rows[0].id,total});
  } catch(e) { await c.query("ROLLBACK"); res.status(400).json({error:e.message}); }
  finally { c.release(); }
});
app.patch("/api/orders/:id/status", auth, async (req,res) => {
  const allowed=["pending","approved","rejected","delivered","cancelled"];
  if(!allowed.includes(req.body.status)) return res.status(400).json({error:"وضعیت نامعتبر است."});
  const r=await pool.query("UPDATE orders SET status=$1 WHERE id=$2 RETURNING id",[req.body.status,req.params.id]);
  if(!r.rowCount) return res.status(404).json({error:"سفارش پیدا نشد."});
  res.json({ok:true});
});
app.post("/api/supplier/settings", auth, async (req,res) => {
  const {base_url,token,test_path="/"}=req.body||{};
  try {
    const u=new URL(base_url);
    if(!["https:","http:"].includes(u.protocol) || !token) throw new Error("آدرس معتبر و توکن لازم است.");
    await pool.query(`INSERT INTO settings(key,value) VALUES('supplier', $1) ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value`,
      [JSON.stringify({base_url:u.origin,token:encrypt(token),test_path})]);
    res.json({ok:true,message:"تنظیمات تأمین‌کننده به‌صورت رمزنگاری‌شده ذخیره شد."});
  } catch(e) { res.status(400).json({error:e.message}); }
});
app.post("/api/supplier/test", auth, async (_req,res) => {
  try {
    const r=await pool.query("SELECT value FROM settings WHERE key='supplier'");
    if(!r.rowCount) return res.status(400).json({error:"ابتدا تنظیمات تأمین‌کننده را ذخیره کنید."});
    const s=JSON.parse(r.rows[0].value), token=decrypt(s.token);
    const url=new URL(s.test_path || "/",s.base_url);
    if(url.origin!==s.base_url) throw new Error("مسیر آزمایش باید از همان دامنه باشد.");
    const response=await fetch(url,{headers:{Authorization:`Bearer ${token}`, "X-API-Key":token},signal:AbortSignal.timeout(12000)});
    const body=(await response.text()).slice(0,1200);
    res.json({ok:response.ok,http_status:response.status,body, message:response.ok?"پاسخ از سرویس دریافت شد.":"سرویس پاسخ خطا داد؛ مستندات API و نوع احراز هویت را بررسی کنید."});
  } catch(e) { res.status(502).json({error:"اتصال ناموفق: "+e.message}); }
});
app.get("/api/supplier/status", auth, async (_req,res) => {
  const r=await pool.query("SELECT value FROM settings WHERE key='supplier'");
  res.json({configured:!!r.rowCount});
});
app.get("*", (_req,res)=>res.sendFile(require("path").join(__dirname,"public","index.html")));
init().then(()=>app.listen(PORT,()=>console.log("RZPANEL listening on "+PORT))).catch(e=>{console.error(e);process.exit(1);});
