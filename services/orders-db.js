// backend/services/orders-db.js
const { query } = require('../services/db');

// helper: يرجّع {productId: price}
async function loadPrices(ids) {
  if (!ids.length) return {};
  const rows = await query(
    'SELECT id, COALESCE(price,0) AS price FROM products WHERE id IN (?)',
    [ids]
  );
  const map = {};
  rows.forEach(r => map[r.id] = Number(r.price || 0));
  return map;
}

async function createOrder({ userId, customerId, comment, items }) {
  // نظّف العناصر
  const clean = items
    .map(it => ({ product_id: +it.product_id, qty: Math.max(0, +it.qty || 0), bonus: Math.max(0, +it.bonus || 0) }))
    .filter(it => it.product_id && it.qty > 0);

  if (!clean.length) throw new Error('no valid items');

  // حمّل الأسعار واحسب total
  const ids = [...new Set(clean.map(i => i.product_id))];
  const priceMap = await loadPrices(ids);
  const total = clean.reduce((s, it) => s + (priceMap[it.product_id] || 0) * it.qty, 0);

  // أنشئ الطلب (status=pending)
  const [head] = await query(
    'INSERT INTO orders (customer_id, user_id, comment, status, created_at) VALUES (?, ?, ?, ?, CURRENT_TIMESTAMP) RETURNING id',
    [customerId, userId, comment || null, 'pending']
  );
  const orderId = head.id;

  // عناصر الطلب
  if (clean.length) {
    const values = clean.map(it => [orderId, it.product_id, it.qty, it.bonus]);
    await query('INSERT INTO order_items (order_id, product_id, qty, bonus) VALUES ?', [values]);
  }

  // سجلّ موافقة للأدمن + إشعار
  await query(
    `INSERT INTO approvals (kind, action, payload, created_by, status, created_at)
     VALUES ('order','approve', jsonb_build_object('order_id', ?), ?, 'pending', CURRENT_TIMESTAMP)`,
    [orderId, userId]
  );

  // إخطار أول مدير (أو الكل)
  await query(
    `INSERT INTO notifications (user_id, title, body, target_type, target_id, target_url)
     SELECT id, 'New order pending', CONCAT('Order #', ?,' submitted'), 'approval', NULL, '/approvals'
     FROM users WHERE role='admin'`,
    [orderId]
  );

  return { orderId, total };
}

async function selectMyOrders({ userId, status, q, limit = 100, offset = 0 }) {
  let sql = `
    SELECT o.id, o.user_id, c.name AS customer_name,
           COALESCE((
             SELECT SUM(oi.qty * COALESCE(p.price,0))
             FROM order_items oi JOIN products p ON p.id = oi.product_id
             WHERE oi.order_id = o.id
           ), 0) AS total,
           o.status, o.created_at
    FROM orders o JOIN customers c ON c.id = o.customer_id
    WHERE o.user_id = ?
  `;
  const params = [userId];
  if (status) { sql += ' AND o.status = ?'; params.push(status); }
  if (q) { sql += ' AND LOWER(c.name) LIKE ?'; params.push(`%${String(q).toLowerCase()}%`); }
  sql += ' ORDER BY o.created_at DESC LIMIT ? OFFSET ?';
  params.push(+limit, +offset);
  return query(sql, params);
}

async function selectOrders({ userId, status, q, limit = 100, offset = 0 }) {
  let sql = `
    SELECT o.id, o.user_id, c.name AS customer_name,
           COALESCE((
             SELECT SUM(oi.qty * COALESCE(p.price,0))
             FROM order_items oi JOIN products p ON p.id = oi.product_id
             WHERE oi.order_id = o.id
           ), 0) AS total,
           o.status, o.created_at
    FROM orders o JOIN customers c ON c.id = o.customer_id
    WHERE 1=1
  `;
  const params = [];
  if (userId) { sql += ' AND o.user_id = ?'; params.push(+userId); }
  if (status) { sql += ' AND o.status = ?'; params.push(status); }
  if (q) { sql += ' AND LOWER(c.name) LIKE ?'; params.push(`%${String(q).toLowerCase()}%`); }
  sql += ' ORDER BY o.created_at DESC LIMIT ? OFFSET ?';
  params.push(+limit, +offset);
  return query(sql, params);
}

module.exports = { createOrder, selectMyOrders, selectOrders };
