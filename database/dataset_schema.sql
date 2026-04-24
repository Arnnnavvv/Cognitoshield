CREATE TABLE IF NOT EXISTS psychometric_profiles (
  user_id VARCHAR(16) NOT NULL PRIMARY KEY,
  employee_name VARCHAR(160) NOT NULL,
  openness TINYINT UNSIGNED NOT NULL,
  conscientiousness TINYINT UNSIGNED NOT NULL,
  extroversion TINYINT UNSIGNED NOT NULL,
  agreeableness TINYINT UNSIGNED NOT NULL,
  neuroticism TINYINT UNSIGNED NOT NULL,
  imported_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  INDEX idx_psychometric_name (employee_name)
);

CREATE TABLE IF NOT EXISTS email_events (
  event_id VARCHAR(32) NOT NULL PRIMARY KEY,
  event_timestamp DATETIME NOT NULL,
  user_id VARCHAR(16) NOT NULL,
  pc VARCHAR(32) NOT NULL,
  recipient_to TEXT NULL,
  recipient_cc TEXT NULL,
  recipient_bcc TEXT NULL,
  sender_email VARCHAR(255) NULL,
  email_size INT UNSIGNED NOT NULL,
  attachment_count INT UNSIGNED NOT NULL,
  content LONGTEXT NULL,
  imported_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  INDEX idx_email_user_time (user_id, event_timestamp),
  INDEX idx_email_pc_time (pc, event_timestamp)
);

CREATE OR REPLACE VIEW vw_email_user_activity_summary AS
SELECT
  e.user_id,
  p.employee_name,
  COUNT(*) AS total_emails,
  SUM(e.attachment_count) AS total_attachments,
  SUM(e.email_size) AS total_email_size,
  MIN(e.event_timestamp) AS first_email_at,
  MAX(e.event_timestamp) AS last_email_at
FROM email_events e
LEFT JOIN psychometric_profiles p ON p.user_id = e.user_id
GROUP BY e.user_id, p.employee_name;
