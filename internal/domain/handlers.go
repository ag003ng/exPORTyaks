package domain

import (
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/KimoonTheCreator/exportyaks-core/internal/httpx"
)

const (
	defaultRadiusKm = 25
	maxRadiusKm     = 200
	maxQueryRunes   = 100
	maxReviewBody   = 1000
)

// Routes memasang endpoint domain Tourism.
func (s *Service) Routes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/destinations", s.handleList)
	mux.HandleFunc("GET /api/v1/destinations/{id}", s.handleDetail)
	mux.HandleFunc("GET /api/v1/destinations/{id}/stories", s.handleStories)
	mux.HandleFunc("GET /api/v1/categories", s.handleCategories)
	mux.HandleFunc("GET /api/v1/destinations/{id}/reviews", s.handleListReviews)
	mux.HandleFunc("POST /api/v1/destinations/{id}/reviews", s.handleUpsertReview)
	mux.HandleFunc("GET /api/v1/me/reviews", s.handleMyReviews)
	mux.HandleFunc("GET /api/v1/regions", s.handleRegions)
	mux.HandleFunc("POST /api/v1/quiz-results", s.handlePostQuizResult)
	mux.HandleFunc("GET /api/v1/quiz-results", s.handleQuizResults)
}

func (s *Service) handleList(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f := ListFilter{
		RadiusKm: defaultRadiusKm,
		Category: strings.TrimSpace(q.Get("category")),
		Query:    strings.TrimSpace(q.Get("q")),
		Sort:     q.Get("sort"),
		Region:   strings.TrimSpace(q.Get("region")),
		Featured: q.Get("featured") == "true",
	}
	if e := parseLocation(q, &f); e != nil {
		httpx.Write(w, e)
		return
	}
	if rs := q.Get("radius_km"); rs != "" {
		v, err := strconv.ParseFloat(rs, 64)
		if err != nil || !(v > 0 && v <= maxRadiusKm) {
			httpx.Write(w, httpx.Invalid("radius_km tidak valid", httpx.Detail{Field: "radius_km", Issue: "harus lebih dari 0 dan paling banyak 200"}))
			return
		}
		f.RadiusKm = v
	}
	if utf8.RuneCountInString(f.Query) > maxQueryRunes || utf8.RuneCountInString(f.Region) > maxQueryRunes {
		httpx.Write(w, httpx.Invalid("q terlalu panjang", httpx.Detail{Field: "q", Issue: "maksimal 100 karakter"}))
		return
	}
	switch f.Sort {
	case "", "name":
	case "distance":
		if f.Lat == nil {
			httpx.Write(w, httpx.Invalid("sort=distance memerlukan lat dan lon", httpx.Detail{Field: "sort", Issue: "butuh lokasi"}))
			return
		}
	default:
		httpx.Write(w, httpx.Invalid("sort tidak dikenal", httpx.Detail{Field: "sort", Issue: "harus distance atau name"}))
		return
	}
	page, size, e := httpx.Page(r)
	if e != nil {
		httpx.Write(w, e)
		return
	}
	f.Page, f.PageSize = page, size

	if f.Category != "" {
		ok, err := s.CategoryExists(r.Context(), f.Category)
		if err != nil {
			httpx.Write(w, err)
			return
		}
		if !ok {
			httpx.Write(w, httpx.Unprocessable("Kategori tidak dikenal", httpx.Detail{Field: "category", Issue: "slug tidak terdaftar"}))
			return
		}
	}

	items, total, err := s.ListDestinations(r.Context(), f)
	if err != nil {
		httpx.Write(w, err)
		return
	}
	httpx.Cacheable(w, r, map[string]any{
		"page": page, "page_size": size, "total": total, "items": items,
	}, 60)
}

// parseLocation membaca lat dan lon. Keduanya harus dikirim bersama.
func parseLocation(q url.Values, f *ListFilter) *httpx.Error {
	ls, ns := q.Get("lat"), q.Get("lon")
	if ls == "" && ns == "" {
		return nil
	}
	if ls == "" || ns == "" {
		return httpx.Invalid("lat dan lon harus dikirim bersama")
	}
	lat, err1 := strconv.ParseFloat(ls, 64)
	lon, err2 := strconv.ParseFloat(ns, 64)
	if err1 != nil || !(lat >= -90 && lat <= 90) {
		return httpx.Invalid("lat tidak valid", httpx.Detail{Field: "lat", Issue: "harus antara -90 dan 90"})
	}
	if err2 != nil || !(lon >= -180 && lon <= 180) {
		return httpx.Invalid("lon tidak valid", httpx.Detail{Field: "lon", Issue: "harus antara -180 dan 180"})
	}
	f.Lat, f.Lon = &lat, &lon
	return nil
}

func (s *Service) handleDetail(w http.ResponseWriter, r *http.Request) {
	d, err := s.GetDestination(r.Context(), r.PathValue("id"))
	if err == nil {
		d.Gallery, err = s.Gallery(r.Context(), d.ID)
	}
	if err != nil {
		httpx.Write(w, err)
		return
	}
	httpx.Cacheable(w, r, d, 300)
}

func (s *Service) handleStories(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, err := s.GetDestination(r.Context(), id); err != nil {
		httpx.Write(w, err)
		return
	}
	stories, err := s.Stories(r.Context(), id)
	if err != nil {
		httpx.Write(w, err)
		return
	}
	httpx.Cacheable(w, r, map[string]any{"items": stories}, 300)
}

func (s *Service) handleCategories(w http.ResponseWriter, r *http.Request) {
	cats, err := s.Categories(r.Context())
	if err != nil {
		httpx.Write(w, err)
		return
	}
	httpx.Cacheable(w, r, map[string]any{"items": cats}, 300)
}

func (s *Service) handleListReviews(w http.ResponseWriter, r *http.Request) {
	p, e := httpx.RequireUser(r)
	if e != nil {
		httpx.Write(w, e)
		return
	}
	page, size, pe := httpx.Page(r)
	if pe != nil {
		httpx.Write(w, pe)
		return
	}
	id := r.PathValue("id")
	if _, err := s.GetDestination(r.Context(), id); err != nil {
		httpx.Write(w, err)
		return
	}
	sum, items, total, err := s.ListReviews(r.Context(), id, p.UserSub, page, size)
	if err != nil {
		httpx.Write(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	httpx.JSON(w, http.StatusOK, map[string]any{
		"summary": sum, "page": page, "page_size": size, "total": total, "items": items,
	})
}

func (s *Service) handleUpsertReview(w http.ResponseWriter, r *http.Request) {
	p, e := httpx.RequireUser(r)
	if e != nil {
		httpx.Write(w, e)
		return
	}
	var in struct {
		Rating *int   `json:"rating"`
		Body   string `json:"body"`
	}
	if e := httpx.Decode(w, r, &in); e != nil {
		httpx.Write(w, e)
		return
	}
	var details []httpx.Detail
	if in.Rating == nil || *in.Rating < 1 || *in.Rating > 5 {
		details = append(details, httpx.Detail{Field: "rating", Issue: "harus bilangan bulat 1 sampai 5"})
	}
	if utf8.RuneCountInString(in.Body) > maxReviewBody {
		details = append(details, httpx.Detail{Field: "body", Issue: "maksimal 1000 karakter"})
	}
	if len(details) > 0 {
		httpx.Write(w, httpx.Invalid("Ulasan tidak valid", details...))
		return
	}
	id := r.PathValue("id")
	if _, err := s.GetDestination(r.Context(), id); err != nil {
		httpx.Write(w, err)
		return
	}
	rv, created, err := s.UpsertReview(r.Context(), p.UserSub, id, *in.Rating, in.Body)
	if err != nil {
		httpx.Write(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	status := http.StatusOK
	if created {
		status = http.StatusCreated
	}
	httpx.JSON(w, status, rv)
}

func (s *Service) handleMyReviews(w http.ResponseWriter, r *http.Request) {
	p, e := httpx.RequireUser(r)
	if e != nil {
		httpx.Write(w, e)
		return
	}
	items, err := s.MyReviews(r.Context(), p.UserSub)
	if err != nil {
		httpx.Write(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	httpx.JSON(w, http.StatusOK, map[string]any{"items": items})
}
