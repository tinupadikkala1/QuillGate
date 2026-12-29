-- Additive migration for R3: Padmé Length-Hiding Envelopes (E4+)
-- Existing rows default cleanly to 'none' for full backward compatibility.

ALTER TABLE documents ADD COLUMN padding_mode TEXT NOT NULL DEFAULT 'none';
