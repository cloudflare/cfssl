-- +goose Up
-- SQL in section 'Up' is executed when this migration is applied
ALTER TABLE certificates
  MODIFY COLUMN expiry datetime DEFAULT '0000-00-00 00:00:00',
  MODIFY COLUMN revoked_at datetime DEFAULT '0000-00-00 00:00:00',
  MODIFY COLUMN issued_at datetime DEFAULT '0000-00-00 00:00:00',
  MODIFY COLUMN not_before datetime DEFAULT '0000-00-00 00:00:00';

ALTER TABLE ocsp_responses
  MODIFY COLUMN expiry datetime DEFAULT '0000-00-00 00:00:00';

-- +goose Down
-- SQL in section 'Down' is executed when this migration is rolled back
ALTER TABLE certificates
  MODIFY COLUMN expiry timestamp DEFAULT '0000-00-00 00:00:00',
  MODIFY COLUMN revoked_at timestamp DEFAULT '0000-00-00 00:00:00',
  MODIFY COLUMN issued_at timestamp DEFAULT '0000-00-00 00:00:00',
  MODIFY COLUMN not_before timestamp DEFAULT '0000-00-00 00:00:00';

ALTER TABLE ocsp_responses
  MODIFY COLUMN expiry timestamp DEFAULT '0000-00-00 00:00:00';
