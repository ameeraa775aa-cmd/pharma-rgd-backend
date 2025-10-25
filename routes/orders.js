// backend/routes/orders.js
const router = require('express').Router();
const auth = require('../middleware/auth');
const db = require('../services/orders-db'); // رح نضيفه بالخطوة 4

// 3.1) طلبياتي (لكل مستخدم – مندوب أو غيره)
router.get('/my-orders', auth, async (req, res) => {
  const userId = req.user.id;
  const { status, q, limit = 100, offset = 0 } = req.query;

  try {
    const rows = await db.selectMyOrders({
      userId,
      status,
      q,
      limit: +limit,
      offset: +offset,
    });
    // الواجهة تتعامل مع مصفوفة أو {rows:[]}
    return res.json(rows);
  } catch (e) {
    console.error('my-orders error', e);
    return res.status(500).json({ error: 'server error' });
  }
});

// 3.2) طلبات عامة للأدمن (اختياري user_id لتصفية مندوب معيّن)
router.get('/orders', auth, async (req, res) => {
  if (req.user.role !== 'admin') {
    return res.status(403).json({ error: 'forbidden' });
  }

  const { user_id, status, q, limit = 100, offset = 0 } = req.query;

  try {
    const rows = await db.selectOrders({
      userId: user_id ? +user_id : undefined,
      status,
      q,
      limit: +limit,
      offset: +offset,
    });
    return res.json(rows);
  } catch (e) {
    console.error('orders error', e);
    return res.status(500).json({ error: 'server error' });
  }
});

module.exports = router;