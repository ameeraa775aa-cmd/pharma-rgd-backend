-- ========= HARD RESET for roles/permissions/users =========
BEGIN;

-- احذف الربط ثم الجداول (لو موجودة) حتى نضمن الصفر
DROP TABLE IF EXISTS role_permissions CASCADE;
DROP TABLE IF EXISTS permissions CASCADE;
DROP TABLE IF EXISTS roles CASCADE;

-- أعد إنشاء الجداول بالهيكل المتوقع من السيرفر
CREATE TABLE roles (
  id SERIAL PRIMARY KEY,
  name TEXT UNIQUE NOT NULL,       -- admin / medical_rep / sales_rep
  label TEXT NOT NULL
);

CREATE TABLE permissions (
  id SERIAL PRIMARY KEY,
  code TEXT UNIQUE NOT NULL,       -- مثل customers.read
  label TEXT NOT NULL
);

CREATE TABLE role_permissions (
  role_id INT NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
  perm_id INT NOT NULL REFERENCES permissions(id) ON DELETE CASCADE,
  PRIMARY KEY (role_id, perm_id)
);

-- أدخل الأدوار
INSERT INTO roles (name, label) VALUES
  ('admin',       'مدير'),
  ('medical_rep', 'مندوب علمي'),
  ('sales_rep',   'مندوب تجاري')
ON CONFLICT (name) DO NOTHING;

-- أدخل الصلاحيات الأساسية (تقدر توسّعها لاحقاً)
INSERT INTO permissions (code, label) VALUES
  ('customers.read',    'قراءة العملاء'),
  ('customers.request', 'طلب تعديل/إضافة/حذف عميل'),
  ('products.read',     'قراءة المنتجات'),
  ('products.request',  'طلب تعديل/إضافة/حذف منتج'),
  ('products.export',   'تصدير المنتجات CSV'),
  ('orders.read',       'قراءة الطلبيات'),
  ('orders.create',     'إنشاء طلبية'),
  ('approvals.view',    'عرض الموافقات'),
  ('approvals.action',  'تنفيذ الموافقات')
ON CONFLICT (code) DO NOTHING;

-- اربط الصلاحيات بالأدوار
-- المدير كل شيء:
INSERT INTO role_permissions (role_id, perm_id)
SELECT r.id, p.id FROM roles r CROSS JOIN permissions p
WHERE r.name = 'admin'
ON CONFLICT DO NOTHING;

-- مندوب علمي:
INSERT INTO role_permissions (role_id, perm_id)
SELECT r.id, p.id
FROM roles r
JOIN permissions p ON p.code IN (
  'customers.read', 'customers.request',
  'products.read',  'products.request',
  'orders.read',    'orders.create'
)
WHERE r.name = 'medical_rep'
ON CONFLICT DO NOTHING;

-- مندوب تجاري:
INSERT INTO role_permissions (role_id, perm_id)
SELECT r.id, p.id
FROM roles r
JOIN permissions p ON p.code IN (
  'customers.read', 'customers.request',
  'products.read',  'products.request', 'products.export',
  'orders.read',    'orders.create'
)
WHERE r.name = 'sales_rep'
ON CONFLICT DO NOTHING;

-- لو جدول users ما موجود، أنشئه بشكل بسيط (username فريد + كلمة مرور نصّية)
-- عدّل هذا القسم إذا كان عندك تعريف users مختلف.
DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM information_schema.tables
    WHERE table_name = 'users'
  ) THEN
    CREATE TABLE users (
      id SERIAL PRIMARY KEY,
      username TEXT UNIQUE NOT NULL,
      password TEXT NOT NULL,      -- نصّية مؤقتاً للتجربة
      role TEXT NOT NULL CHECK (role IN ('admin','medical_rep','sales_rep')),
      email TEXT
    );
    CREATE INDEX IF NOT EXISTS idx_users_username ON users(username);
  END IF;
END$$;

-- أزرع المستخدمين التجريبيين
INSERT INTO users (username, password, role, email) VALUES
  ('admin2',  '12345',   'admin',       'admin2@example.com'),
  ('medrep',  '123456',  'medical_rep', 'medrep@example.com'),
  ('salesrep','123456',  'sales_rep',   'salesrep@example.com')
ON CONFLICT (username) DO NOTHING;

COMMIT;

-- فحوصات سريعة
SELECT username, role FROM users ORDER BY id;
SELECT COUNT(*) AS perms_count FROM permissions;
SELECT COUNT(*) AS role_perms FROM role_permissions;
