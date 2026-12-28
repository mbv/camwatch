package sqlite

import (
	"context"
	"time"

	"camwatch/internal/mtp"
)

// MergeSegments upserts each fetched TimeItem, deduplicated by (did,
// start_unix) — a segment already known keeps its first_seen but gets a
// fresh last_seen, and its duration is updated in case a later fetch
// resolved it more precisely. This is what lets coverage accumulate across
// many fetches instead of being discarded when each connection closes (see
// rdt.go's per-fetch ceiling investigation — native itself never gets the
// full index in one shot either, it just never throws away what it already
// has).
func validTimelineSeg(seg mtp.TimelineSeg, maxStartUnix int64) bool {
	return seg.StartUnix > 0 && seg.StartUnix <= maxStartUnix && seg.DurationSec > 0 && seg.DurationSec <= 86400
}

func (s *Store) MergeSegments(ctx context.Context, did string, segs []mtp.TimelineSeg) error {
	if len(segs) == 0 {
		return nil
	}
	nowTime := time.Now().UTC()
	maxStart := nowTime.Add(48 * time.Hour).Unix()
	now := nowTime.Format(time.RFC3339)

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	stmt, err := tx.PrepareContext(ctx, `
INSERT INTO timeline_segments(did, start_unix, duration_sec, first_seen, last_seen)
VALUES(?,?,?,?,?)
ON CONFLICT(did, start_unix) DO UPDATE SET
  duration_sec = excluded.duration_sec,
  last_seen = excluded.last_seen`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, seg := range segs {
		if !validTimelineSeg(seg, maxStart) {
			continue
		}
		if _, err := stmt.ExecContext(ctx, did, seg.StartUnix, seg.DurationSec, now, now); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// Segments returns every valid TimeItem merged for did, oldest first.
func (s *Store) Segments(ctx context.Context, did string) ([]mtp.TimelineSeg, error) {
	maxStart := time.Now().UTC().Add(48 * time.Hour).Unix()
	rows, err := s.db.QueryContext(ctx,
		`SELECT start_unix, duration_sec FROM timeline_segments WHERE did = ? AND start_unix > 0 AND start_unix <= ? AND duration_sec > 0 AND duration_sec <= 86400 ORDER BY start_unix ASC`,
		did, maxStart)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var segs []mtp.TimelineSeg
	for rows.Next() {
		var seg mtp.TimelineSeg
		if err := rows.Scan(&seg.StartUnix, &seg.DurationSec); err != nil {
			return nil, err
		}
		segs = append(segs, seg)
	}
	return segs, rows.Err()
}
