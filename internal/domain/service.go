// Package domain berisi aturan dan data konteks Tourism: destinasi, cerita
// budaya, kategori, dan ulasan.
package domain

import (
	"context"
	"database/sql"
	"errors"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/KimoonTheCreator/exportyaks-core/internal/authapi"
	"github.com/KimoonTheCreator/exportyaks-core/internal/httpx"
	"github.com/KimoonTheCreator/exportyaks-core/internal/store"
)

// Service menjalankan aturan domain. Modul ini tidak mengenal cara pengguna
// masuk, hanya subjek (sub) yang diterima dari modul auth.
type Service struct {
	db       *store.DB
	profiles authapi.Profiles
}

// NewService membuat layanan domain.
func NewService(db *store.DB, profiles authapi.Profiles) *Service {
	return &Service{db: db, profiles: profiles}
}

// ListFilter adalah parameter pencarian destinasi.
type ListFilter struct {
	Lat, Lon *float64
	RadiusKm float64
	Category string
	Query    string
	Region   string // cocok persis
	Featured bool
	Sort     string
	Page     int
	PageSize int
}

// DestinationItem adalah satu baris daftar destinasi.
type DestinationItem struct {
	ID         string   `json:"id"`
	Name       string   `json:"name"`
	Lat        float64  `json:"lat"`
	Lon        float64  `json:"lon"`
	Category   string   `json:"category"`
	Region     string   `json:"region"`
	Summary    string   `json:"summary"`
	ImageURL   *string  `json:"image_url"`
	DistanceKm *float64 `json:"distance_km,omitempty"`

	IsFeatured  bool    `json:"is_featured"`
	FeaturedTag *string `json:"featured_tag"`
}

// Destination adalah detail lengkap satu destinasi.
type Destination struct {
	ID           string  `json:"id"`
	Name         string  `json:"name"`
	Lat          float64 `json:"lat"`
	Lon          float64 `json:"lon"`
	Category     string  `json:"category"`
	Region       string  `json:"region"`
	Summary      string  `json:"summary"`
	Description  string  `json:"description"`
	ImageURL     *string `json:"image_url"`
	OpeningHours *string `json:"opening_hours"`
	TicketInfo   *string `json:"ticket_info"`
	UpdatedAt    string  `json:"updated_at"`
	Address      *string `json:"address"`
	Gallery      []Image `json:"gallery"`
}

// Story adalah satu cerita budaya milik destinasi.
type Story struct {
	ID        string `json:"id"`
	Title     string `json:"title"`
	Body      string `json:"body"`
	Language  string `json:"language"`
	UpdatedAt string `json:"updated_at"`
}

// Category adalah kategori destinasi.
type Category struct {
	Slug string `json:"slug"`
	Name string `json:"name"`
}

// Review adalah ulasan pengguna untuk satu destinasi.
type Review struct {
	ID            string `json:"id"`
	DestinationID string `json:"destination_id,omitempty"`
	Rating        int    `json:"rating"`
	Body          string `json:"body"`
	AuthorName    string `json:"author_name"`
	CreatedAt     string `json:"created_at"`
	UpdatedAt     string `json:"updated_at"`
	Mine          bool   `json:"mine"`
}

// ReviewSummary memuat rata-rata dan jumlah ulasan. Avg bernilai null bila belum ada ulasan.
type ReviewSummary struct {
	Avg   *float64 `json:"avg"`
	Count int      `json:"count"`
}

// MyReview adalah ulasan milik pengguna beserta nama destinasinya.
type MyReview struct {
	ID              string `json:"id"`
	DestinationID   string `json:"destination_id"`
	DestinationName string `json:"destination_name"`
	Rating          int    `json:"rating"`
	Body            string `json:"body"`
	UpdatedAt       string `json:"updated_at"`
}

// DeleteUserData menghapus ulasan dan hasil kuis milik pengguna dalam transaksi hapus akun.
func (s *Service) DeleteUserData(ctx context.Context, tx *sql.Tx, sub string) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM reviews WHERE user_sub = ?`, sub); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `DELETE FROM quiz_results WHERE user_sub = ?`, sub)
	return err
}

func escapeLike(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return r.Replace(s)
}

// ListDestinations mengambil destinasi yang cocok, mengurutkannya, lalu memotong halaman.
// Dataset kecil sehingga penyaringan jarak dilakukan di Go setelah kotak batas di basis data.
func (s *Service) ListDestinations(ctx context.Context, f ListFilter) ([]DestinationItem, int, error) {
	q := `SELECT id, name, lat, lon, category, region, summary, image_url, is_featured, featured_tag FROM destinations WHERE 1=1`
	var args []any
	if f.Category != "" {
		q += ` AND category = ?`
		args = append(args, f.Category)
	}
	if f.Query != "" {
		pat := "%" + escapeLike(f.Query) + "%"
		q += ` AND (name LIKE ? ESCAPE '\' OR summary LIKE ? ESCAPE '\' OR region LIKE ? ESCAPE '\')`
		args = append(args, pat, pat, pat)
	}
	if f.Region != "" {
		q += ` AND region = ?`
		args = append(args, f.Region)
	}
	if f.Featured {
		q += ` AND is_featured = 1`
	}
	if f.Lat != nil {
		dLat := f.RadiusKm / 111.2
		q += ` AND lat BETWEEN ? AND ?`
		args = append(args, *f.Lat-dLat, *f.Lat+dLat)
	}

	rows, err := s.db.Read.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = rows.Close() }()

	items := []DestinationItem{}
	for rows.Next() {
		var it DestinationItem
		if err := rows.Scan(&it.ID, &it.Name, &it.Lat, &it.Lon, &it.Category, &it.Region, &it.Summary, &it.ImageURL, &it.IsFeatured, &it.FeaturedTag); err != nil {
			return nil, 0, err
		}
		if f.Lat != nil {
			d := roundOne(haversineKm(*f.Lat, *f.Lon, it.Lat, it.Lon))
			if d > f.RadiusKm {
				continue
			}
			it.DistanceKm = &d
		}
		items = append(items, it)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}

	sort.SliceStable(items, func(i, j int) bool {
		a, b := items[i], items[j]
		if f.Sort == "distance" || (f.Sort == "" && f.Lat != nil) {
			if *a.DistanceKm != *b.DistanceKm {
				return *a.DistanceKm < *b.DistanceKm
			}
		}
		return a.Name < b.Name
	})

	total := len(items)
	start := (f.Page - 1) * f.PageSize
	if start >= total {
		return []DestinationItem{}, total, nil
	}
	end := start + f.PageSize
	if end > total {
		end = total
	}
	return items[start:end], total, nil
}

// GetDestination mengambil detail satu destinasi.
func (s *Service) GetDestination(ctx context.Context, id string) (Destination, error) {
	var d Destination
	err := s.db.Read.QueryRowContext(ctx,
		`SELECT id, name, lat, lon, category, region, summary, description, image_url, opening_hours, ticket_info, updated_at, address
		 FROM destinations WHERE id = ?`, id).Scan(
		&d.ID, &d.Name, &d.Lat, &d.Lon, &d.Category, &d.Region, &d.Summary, &d.Description,
		&d.ImageURL, &d.OpeningHours, &d.TicketInfo, &d.UpdatedAt, &d.Address)
	if errors.Is(err, sql.ErrNoRows) {
		return Destination{}, httpx.NotFound("Destinasi tidak ditemukan")
	}
	return d, err
}

// Stories mengambil cerita destinasi, urut judul.
func (s *Service) Stories(ctx context.Context, destID string) ([]Story, error) {
	rows, err := s.db.Read.QueryContext(ctx,
		`SELECT id, title, body, language, updated_at FROM stories WHERE destination_id = ? ORDER BY title`, destID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []Story{}
	for rows.Next() {
		var st Story
		if err := rows.Scan(&st.ID, &st.Title, &st.Body, &st.Language, &st.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, st)
	}
	return out, rows.Err()
}

// Categories mengambil kategori, urut nama.
func (s *Service) Categories(ctx context.Context) ([]Category, error) {
	rows, err := s.db.Read.QueryContext(ctx, `SELECT slug, name FROM categories ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []Category{}
	for rows.Next() {
		var c Category
		if err := rows.Scan(&c.Slug, &c.Name); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// CategoryExists melaporkan apakah slug kategori terdaftar.
func (s *Service) CategoryExists(ctx context.Context, slug string) (bool, error) {
	var one int
	err := s.db.Read.QueryRowContext(ctx, `SELECT 1 FROM categories WHERE slug = ?`, slug).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

// ListReviews mengambil ringkasan dan halaman ulasan. Penanda mine hanya
// bernilai benar untuk ulasan milik pemanggil.
func (s *Service) ListReviews(ctx context.Context, destID, sub string, page, size int) (ReviewSummary, []Review, int, error) {
	var sum ReviewSummary
	var avg sql.NullFloat64
	if err := s.db.Read.QueryRowContext(ctx,
		`SELECT COUNT(*), AVG(rating) FROM reviews WHERE destination_id = ?`, destID).Scan(&sum.Count, &avg); err != nil {
		return sum, nil, 0, err
	}
	if avg.Valid {
		v := roundOne(avg.Float64)
		sum.Avg = &v
	}

	rows, err := s.db.Read.QueryContext(ctx,
		`SELECT id, rating, body, author_name, created_at, updated_at, user_sub FROM reviews
		 WHERE destination_id = ? ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?`,
		destID, size, (page-1)*size)
	if err != nil {
		return sum, nil, 0, err
	}
	defer func() { _ = rows.Close() }()
	items := []Review{}
	for rows.Next() {
		var rv Review
		var owner string
		if err := rows.Scan(&rv.ID, &rv.Rating, &rv.Body, &rv.AuthorName, &rv.CreatedAt, &rv.UpdatedAt, &owner); err != nil {
			return sum, nil, 0, err
		}
		rv.Mine = owner == sub
		items = append(items, rv)
	}
	return sum, items, sum.Count, rows.Err()
}

// UpsertReview menulis atau memperbarui ulasan pengguna. Satu pengguna hanya
// memiliki satu ulasan per destinasi. Kembalian created menandai ulasan baru.
func (s *Service) UpsertReview(ctx context.Context, sub, destID string, rating int, body string) (Review, bool, error) {
	name, err := s.profiles.DisplayName(ctx, sub)
	if err != nil {
		return Review{}, false, httpx.Unauthorized("Masuk diperlukan")
	}
	now := time.Now().UTC().Format(time.RFC3339)
	var id string
	created := false
	err = s.db.WithTx(ctx, func(tx *sql.Tx) error {
		err := tx.QueryRowContext(ctx,
			`SELECT id FROM reviews WHERE user_sub = ? AND destination_id = ?`, sub, destID).Scan(&id)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			id = uuid.NewString()
			created = true
			_, err = tx.ExecContext(ctx,
				`INSERT INTO reviews (id, user_sub, author_name, destination_id, rating, body, created_at, updated_at)
				 VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
				id, sub, name, destID, rating, body, now, now)
			return err
		case err != nil:
			return err
		default:
			_, err = tx.ExecContext(ctx,
				`UPDATE reviews SET rating = ?, body = ?, author_name = ?, updated_at = ? WHERE id = ?`,
				rating, body, name, now, id)
			return err
		}
	})
	if err != nil {
		return Review{}, false, err
	}
	var rv Review
	err = s.db.Read.QueryRowContext(ctx,
		`SELECT id, rating, body, author_name, created_at, updated_at FROM reviews WHERE id = ?`, id).Scan(
		&rv.ID, &rv.Rating, &rv.Body, &rv.AuthorName, &rv.CreatedAt, &rv.UpdatedAt)
	rv.Mine = true
	return rv, created, err
}

// MyReviews mengambil ulasan pengguna, terbaru lebih dulu.
func (s *Service) MyReviews(ctx context.Context, sub string) ([]MyReview, error) {
	rows, err := s.db.Read.QueryContext(ctx,
		`SELECT r.id, r.destination_id, d.name, r.rating, r.body, r.updated_at
		 FROM reviews r JOIN destinations d ON d.id = r.destination_id
		 WHERE r.user_sub = ? ORDER BY r.updated_at DESC`, sub)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []MyReview{}
	for rows.Next() {
		var m MyReview
		if err := rows.Scan(&m.ID, &m.DestinationID, &m.DestinationName, &m.Rating, &m.Body, &m.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}
