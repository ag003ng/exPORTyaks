package domain

import (
	"context"
	"database/sql"
	"net/http"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/KimoonTheCreator/exportyaks-core/internal/httpx"
)

// Region adalah provinsi beserta jumlah destinasinya.
type Region struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
}

// Image adalah satu foto galeri beserta kreditnya.
type Image struct {
	URL    string  `json:"url"`
	Credit *string `json:"credit"`
}

// QuizResult adalah satu hasil kuis budaya milik pengguna.
type QuizResult struct {
	ID              string `json:"id"`
	DestinationID   string `json:"destination_id"`
	DestinationName string `json:"destination_name"`
	Score           int    `json:"score"`
	Total           int    `json:"total"`
	AttemptRef      string `json:"attempt_ref"`
	TakenAt         string `json:"taken_at"`
}

const quizSelect = `SELECT r.id, r.destination_id, d.name, r.score, r.total, r.attempt_ref, r.taken_at
	FROM quiz_results r JOIN destinations d ON d.id = r.destination_id WHERE r.user_sub = ?`

// Regions mengambil provinsi yang punya destinasi, urut nama.
func (s *Service) Regions(ctx context.Context) ([]Region, error) {
	rows, err := s.db.Read.QueryContext(ctx, `SELECT region, COUNT(*) FROM destinations GROUP BY region ORDER BY region`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []Region{}
	for rows.Next() {
		var g Region
		if err := rows.Scan(&g.Name, &g.Count); err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

// Gallery mengambil foto destinasi sesuai urutan tampil.
func (s *Service) Gallery(ctx context.Context, destID string) ([]Image, error) {
	rows, err := s.db.Read.QueryContext(ctx,
		`SELECT url, credit FROM destination_images WHERE destination_id = ? ORDER BY position`, destID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []Image{}
	for rows.Next() {
		var im Image
		if err := rows.Scan(&im.URL, &im.Credit); err != nil {
			return nil, err
		}
		out = append(out, im)
	}
	return out, rows.Err()
}

// SaveQuizResult menyimpan hasil, idempoten pada (pengguna, attempt_ref).
func (s *Service) SaveQuizResult(ctx context.Context, sub string, in QuizResult) (QuizResult, bool, error) {
	created := false
	err := s.db.WithTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx,
			`INSERT INTO quiz_results (id, user_sub, destination_id, score, total, attempt_ref, taken_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT(user_sub, attempt_ref) DO NOTHING`,
			uuid.NewString(), sub, in.DestinationID, in.Score, in.Total, in.AttemptRef, time.Now().UTC().Format(time.RFC3339))
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		created = n == 1
		return err
	})
	if err != nil {
		return QuizResult{}, false, err
	}
	var out QuizResult
	err = s.db.Read.QueryRowContext(ctx, quizSelect+` AND r.attempt_ref = ?`, sub, in.AttemptRef).Scan(
		&out.ID, &out.DestinationID, &out.DestinationName, &out.Score, &out.Total, &out.AttemptRef, &out.TakenAt)
	return out, created, err
}

// QuizResults mengambil riwayat kuis pengguna, terbaru lebih dulu.
func (s *Service) QuizResults(ctx context.Context, sub string) ([]QuizResult, error) {
	rows, err := s.db.Read.QueryContext(ctx, quizSelect+` ORDER BY r.taken_at DESC, r.id LIMIT 100`, sub)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []QuizResult{}
	for rows.Next() {
		var q QuizResult
		if err := rows.Scan(&q.ID, &q.DestinationID, &q.DestinationName, &q.Score, &q.Total, &q.AttemptRef, &q.TakenAt); err != nil {
			return nil, err
		}
		out = append(out, q)
	}
	return out, rows.Err()
}

func (s *Service) handleRegions(w http.ResponseWriter, r *http.Request) {
	items, err := s.Regions(r.Context())
	if err != nil {
		httpx.Write(w, err)
		return
	}
	httpx.Cacheable(w, r, map[string]any{"items": items}, 300)
}

func (s *Service) handlePostQuizResult(w http.ResponseWriter, r *http.Request) {
	p, e := httpx.RequireUser(r)
	if e != nil {
		httpx.Write(w, e)
		return
	}
	var in QuizResult
	if e := httpx.Decode(w, r, &in); e != nil {
		httpx.Write(w, e)
		return
	}
	if n := utf8.RuneCountInString(in.AttemptRef); in.Total < 1 || in.Score < 0 || in.Score > in.Total || n < 1 || n > 200 {
		httpx.Write(w, httpx.Unprocessable("Hasil kuis tidak konsisten",
			httpx.Detail{Field: "score", Issue: "0 sampai total, total minimal 1, attempt_ref wajib"}))
		return
	}
	if _, err := s.GetDestination(r.Context(), in.DestinationID); err != nil {
		httpx.Write(w, err)
		return
	}
	out, created, err := s.SaveQuizResult(r.Context(), p.UserSub, in)
	if err != nil {
		httpx.Write(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	status := http.StatusOK
	if created {
		status = http.StatusCreated
	}
	httpx.JSON(w, status, out)
}

func (s *Service) handleQuizResults(w http.ResponseWriter, r *http.Request) {
	p, e := httpx.RequireUser(r)
	if e != nil {
		httpx.Write(w, e)
		return
	}
	items, err := s.QuizResults(r.Context(), p.UserSub)
	if err != nil {
		httpx.Write(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	httpx.JSON(w, http.StatusOK, map[string]any{"items": items})
}
