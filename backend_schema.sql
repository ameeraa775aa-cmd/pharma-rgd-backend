-- Users
CREATE TABLE IF NOT EXISTS users (
  id SERIAL PRIMARY KEY,
  username VARCHAR(100) UNIQUE NOT NULL,
  email    VARCHAR(100) UNIQUE NOT NULL,
  password VARCHAR(200) NOT NULL,
  created_at TIMESTAMP DEFAULT NOW()
);

-- Customers
CREATE TABLE IF NOT EXISTS customers (
  id SERIAL PRIMARY KEY,
  name VARCHAR(150) NOT NULL,
  phone VARCHAR(50) NOT NULL,
  address TEXT NOT NULL,
  created_at TIMESTAMP DEFAULT NOW()
);

-- Products
CREATE TABLE IF NOT EXISTS products (
  id SERIAL PRIMARY KEY,
  sku   VARCHAR(50) UNIQUE NOT NULL,
  name  VARCHAR(150) NOT NULL,
  unit  VARCHAR(50)  NOT NULL,
  price NUMERIC(10,2) NOT NULL DEFAULT 0.00,
  created_at TIMESTAMP DEFAULT NOW()
);

-- Orders (هنا نخزّن الإجمالي النهائي)
CREATE TABLE IF NOT EXISTS orders (
  id SERIAL PRIMARY KEY,
  customer_id INT NOT NULL REFERENCES customers(id) ON DELETE CASCADE,
  user_id     INT NOT NULL REFERENCES users(id)     ON DELETE CASCADE,
  rep_id      INT NULL,
  order_date  TIMESTAMP DEFAULT NOW(),
  total       NUMERIC(10,2) NOT NULL DEFAULT 0.00
);

-- Order Items (بنود الفاتورة)
CREATE TABLE IF NOT EXISTS order_items (
  id SERIAL PRIMARY KEY,
  order_id   INT NOT NULL REFERENCES orders(id)   ON DELETE CASCADE,
  product_id INT NOT NULL REFERENCES products(id) ON DELETE RESTRICT,
  qty        NUMERIC(12,3) NOT NULL,
  unit_price NUMERIC(10,2) NOT NULL
);

-- =========================
-- Roles & Permissions Setup
-- =========================

-- جدول الأدوار
CREATE TABLE IF NOT EXISTS roles (
  id SERIAL PRIMARY KEY,
  name TEXT UNIQUE NOT NULL,   -- admin, med_rep, sales_rep
  label TEXT NOT NULL          -- اسم مقروء: مدير، مندوب علمي، مندوب تجاري
);

-- جدول الصلاحيات
CREATE TABLE IF NOT EXISTS permissions (
  id SERIAL PRIMARY KEY,
  code TEXT UNIQUE NOT NULL,   -- approvals.view, approvals.action, customers.read, ...
  label TEXT NOT NULL
);

-- ربط الأدوار بالصلاحيات
CREATE TABLE IF NOT EXISTS role_permissions (
  role_id INT REFERENCES roles(id) ON DELETE CASCADE,
  perm_id INT REFERENCES permissions(id) ON DELETE CASCADE,
  PRIMARY KEY (role_id, perm_id)
);

-- Seed للأدوار
INSERT INTO roles (name, label) VALUES
  ('admin', 'مدير'),
  ('med_rep', 'مندوب علمي'),
  ('sales_rep', 'مندوب تجاري')
ON CONFLICT (name) DO NOTHING;

-- Seed للصلاحيات
INSERT INTO permissions (code, label) VALUES
  ('approvals.view',   'عرض الموافقات'),
  ('approvals.action', 'تنفيذ الموافقات'),
  ('customers.read',   'قراءة العملاء'),
  ('customers.request','إضافة/تعديل/حذف العملاء بطلب موافقة'),
  ('products.read',    'قراءة المنتجات'),
  ('products.request', 'إضافة/تعديل/حذف المنتجات بطلب موافقة'),
  ('orders.read',      'قراءة الطلبيات'),
  ('orders.create',    'إنشاء طلبية'),
  ('reports.read',     'قراءة التقارير')
ON CONFLICT (code) DO NOTHING;

-- ربط صلاحيات بالأدوار
-- المدير ياخذ كل الصلاحيات
INSERT INTO role_permissions (role_id, perm_id)
SELECT r.id, p.id FROM roles r, permissions p
WHERE r.name = 'admin'
ON CONFLICT DO NOTHING;

-- المندوب العلمي
INSERT INTO role_permissions (role_id, perm_id)
SELECT r.id, p.id
FROM roles r
JOIN permissions p ON p.code IN (
  'customers.read','customers.request',
  'products.read','products.request',
  'orders.read','orders.create'
)
WHERE r.name = 'med_rep'
ON CONFLICT DO NOTHING;

-- المندوب التجاري
INSERT INTO role_permissions (role_id, perm_id)
SELECT r.id, p.id
FROM roles r
JOIN permissions p ON p.code IN (
  'customers.read','customers.request',
  'products.read','products.request',
  'orders.read','orders.create'
)
WHERE r.name = 'sales_rep'
ON CONFLICT DO NOTHING;

-- فهارس مفيدة
CREATE INDEX IF NOT EXISTS idx_orders_customer ON orders(customer_id);
CREATE INDEX IF NOT EXISTS idx_orders_user     ON orders(user_id);
CREATE INDEX IF NOT EXISTS idx_orders_date     ON orders(order_date);
CREATE INDEX IF NOT EXISTS idx_order_items_order ON order_items(order_id);
CREATE INDEX IF NOT EXISTS idx_order_items_product ON order_items(product_id);
