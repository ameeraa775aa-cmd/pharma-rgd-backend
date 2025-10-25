// backend/db.js  (ESM)
import pg from 'pg';
const { Pool } = pg;

const pool = new Pool({
  host: process.env.PGHOST ?? 'localhost',
  port: process.env.PGPORT ? Number(process.env.PGPORT) : 5432,
  user: process.env.PGUSER ?? 'postgres',
  password: process.env.PGPASSWORD ?? '',
  database: process.env.PGDATABASE ?? 'pharma_sfa',
  max: 10,
  idleTimeoutMillis: 30000,
});

export default pool;

// اختياري: دالة مختصرة للاستعلامات
export const q = (text, params) => pool.query(text, params);