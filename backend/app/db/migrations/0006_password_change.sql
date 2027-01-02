-- C2: remember that a user still has the initial password chosen by whoever created the account.
ALTER TABLE users ADD COLUMN must_change_password INTEGER NOT NULL DEFAULT 0;

-- Existing accounts created by an administrator whose password was never changed since.
UPDATE users SET must_change_password = 1
WHERE id IN (SELECT entity_id FROM audit_log WHERE event_type = 'user.created')
  AND id NOT IN (SELECT entity_id FROM audit_log WHERE event_type = 'auth.password_changed' AND entity_id IS NOT NULL);
