-- customers_features.sql
BEGIN;

-- جدول زيارات العملاء (إن ما موجود)
CREATE TABLE IF NOT EXISTS customer_visits (
  id SERIAL PRIMARY KEY,
  customer_id INT NOT NULL REFERENCES customers(id) ON DELETE CASCADE,
  user_id INT NOT NULL REFERENCES users(id) ON DELETE SET NULL,
  visited_at TIMESTAMP NOT NULL DEFAULT NOW(),
  note TEXT
);

-- جدول تقييمات العملاء (إن ما موجود)
CREATE TABLE IF NOT EXISTS customer_ratings (
  id SERIAL PRIMARY KEY,
  customer_id INT NOT NULL REFERENCES customers(id) ON DELETE CASCADE,
  user_id INT NOT NULL REFERENCES users(id) ON DELETE SET NULL,
  rating INT NOT NULL CHECK (rating BETWEEN 1 AND 10),
  comment TEXT,
  created_at TIMESTAMP NOT NULL DEFAULT NOW()
);

-- أعمدة مساعدة على customers (غير إلزامية لكن مفيدة للفرز السريع)
ALTER TABLE customers
  ADD COLUMN IF NOT EXISTS last_visit TIMESTAMP,
  ADD COLUMN IF NOT EXISTS visits_count INT NOT NULL DEFAULT 0,
  ADD COLUMN IF NOT EXISTS avg_rating NUMERIC(4,2);

-- تريغر يحدّث الملخص بعد كل زيارة
CREATE OR REPLACE FUNCTION refresh_customer_visit_stats() RETURNS TRIGGER AS $$
BEGIN
  UPDATE customers c
     SET last_visit   = GREATEST(COALESCE(c.last_visit, '1900-01-01'::timestamp), NEW.visited_at),
         visits_count = COALESCE(c.visits_count,0) + 1
   WHERE c.id = NEW.customer_id;
  RETURN NEW;
END; $$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_customer_visit_stats ON customer_visits;
CREATE TRIGGER trg_customer_visit_stats
AFTER INSERT ON customer_visits
FOR EACH ROW EXECUTE FUNCTION refresh_customer_visit_stats();

-- تريغر يحدّث معدّل التقييم
CREATE OR REPLACE FUNCTION refresh_customer_avg_rating() RETURNS TRIGGER AS $$
BEGIN
  UPDATE customers c
     SET avg_rating = sub.avg
    FROM (
      SELECT customer_id, ROUND(AVG(rating)::numeric, 2) AS avg
      FROM customer_ratings
      WHERE customer_id = NEW.customer_id
      GROUP BY customer_id
    ) sub
   WHERE c.id = sub.customer_id;
  RETURN NEW;
END; $$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_customer_avg_rating ON customer_ratings;
CREATE TRIGGER trg_customer_avg_rating
AFTER INSERT OR UPDATE OR DELETE ON customer_ratings
FOR EACH ROW EXECUTE FUNCTION refresh_customer_avg_rating();

-- فهارس
CREATE INDEX IF NOT EXISTS idx_customers_name ON customers (name);
CREATE INDEX IF NOT EXISTS idx_customer_visits_customer ON customer_visits (customer_id);
CREATE INDEX IF NOT EXISTS idx_customer_ratings_customer ON customer_ratings (customer_id);

COMMIT;