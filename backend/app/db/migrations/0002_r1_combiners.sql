-- Additive migration for R1: Pluggable Hybrid KEM Combiners (PQDX2-KitchenSink, PQDX2-QSF, PQDX2-DualPRF)
-- Existing rows default cleanly to 'PQDX2-KitchenSink' for full backward compatibility.

ALTER TABLE documents ADD COLUMN combiner TEXT NOT NULL DEFAULT 'PQDX2-KitchenSink';
ALTER TABLE key_wraps ADD COLUMN combiner TEXT NOT NULL DEFAULT 'PQDX2-KitchenSink';
