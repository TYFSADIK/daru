package store

import (
	"context"
	"fmt"
)

// GetSetting returns a stored setting, or "" when it was never set.
func (s *Store) GetSetting(ctx context.Context, key string) (string, error) {
	res, err := s.Query(ctx, fmt.Sprintf("SELECT value FROM settings FINAL WHERE key = %s LIMIT 1", quote(key)))
	if err != nil || len(res.Rows) == 0 {
		return "", err
	}
	return cellAt(res.Rows[0], 0), nil
}

// SetSetting stores a setting, replacing any earlier value.
func (s *Store) SetSetting(ctx context.Context, key, value string) error {
	return s.exec(ctx, fmt.Sprintf("INSERT INTO settings (key, value, updated_at) VALUES (%s, %s, now64(3))", quote(key), quote(value)))
}
