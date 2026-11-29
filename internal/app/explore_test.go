package app

import (
	"net/http"
	"testing"
)

func TestRegionsFeaturedAndDetailExtras(t *testing.T) {
	c := client{t, newServer(t)}

	rec, out := c.do("GET", "/api/v1/regions", "", "")
	expectStatus(t, rec, http.StatusOK)
	prev, total := "", 0.0
	for _, raw := range out["items"].([]any) {
		it := raw.(map[string]any)
		name := it["name"].(string)
		if name <= prev {
			t.Fatalf("tidak urut nama: %v", out)
		}
		prev = name
		total += it["count"].(float64)
		if name == "Jawa Barat" && it["count"].(float64) != 10 {
			t.Fatalf("Jawa Barat = %v", it["count"])
		}
	}
	if total != 20 {
		t.Fatalf("total destinasi = %v", total)
	}

	rec, out = c.do("GET", "/api/v1/destinations?region=Jawa+Barat&sort=name&page_size=50", "", "")
	expectStatus(t, rec, http.StatusOK)
	if out["total"].(float64) != 10 {
		t.Fatalf("filter region = %v", out["total"])
	}
	rec, out = c.do("GET", "/api/v1/destinations?region=Jawa", "", "")
	expectStatus(t, rec, http.StatusOK)
	if out["total"].(float64) != 0 {
		t.Fatal("region harus cocok persis")
	}

	rec, out = c.do("GET", "/api/v1/destinations?featured=true", "", "")
	expectStatus(t, rec, http.StatusOK)
	items := out["items"].([]any)
	if len(items) != 4 {
		t.Fatalf("unggulan = %d", len(items))
	}
	for _, raw := range items {
		it := raw.(map[string]any)
		if it["is_featured"] != true || it["featured_tag"] == nil {
			t.Fatalf("item unggulan = %v", it)
		}
	}

	rec, out = c.do("GET", "/api/v1/destinations/dst_museum-geologi", "", "")
	expectStatus(t, rec, http.StatusOK)
	gallery := out["gallery"].([]any)
	if out["address"] == nil || len(gallery) == 0 {
		t.Fatalf("detail = %v", out)
	}
	if g := gallery[0].(map[string]any); g["url"] == "" || g["credit"] == nil {
		t.Fatalf("foto tanpa kredit: %v", g)
	}
	rec, out = c.do("GET", "/api/v1/destinations/dst_borobudur", "", "")
	expectStatus(t, rec, http.StatusOK)
	if _, ok := out["gallery"].([]any); !ok {
		t.Fatalf("galeri harus larik walau kosong: %v", out["gallery"])
	}
}

func TestQuizResults(t *testing.T) {
	c := client{t, newServer(t)}
	access, _ := register(t, c, "kuis@example.test")
	const body = `{"destination_id":"dst_borobudur","score":4,"total":5,"attempt_ref":"att_1"}`

	rec, _ := c.do("POST", "/api/v1/quiz-results", "", body)
	expectStatus(t, rec, http.StatusUnauthorized)
	rec, first := c.do("POST", "/api/v1/quiz-results", access, body)
	expectStatus(t, rec, http.StatusCreated)
	rec, again := c.do("POST", "/api/v1/quiz-results", access, body)
	expectStatus(t, rec, http.StatusOK)
	if first["id"] != again["id"] {
		t.Fatal("attempt_ref harus idempoten")
	}
	for bad, want := range map[string]int{
		`{"destination_id":"dst_borobudur","score":6,"total":5,"attempt_ref":"x"}`: http.StatusUnprocessableEntity,
		`{"destination_id":"dst_borobudur","score":1,"total":0,"attempt_ref":"x"}`: http.StatusUnprocessableEntity,
		`{"destination_id":"dst_borobudur","score":1,"total":5}`:                   http.StatusUnprocessableEntity,
		`{"destination_id":"dst_tidak-ada","score":1,"total":5,"attempt_ref":"x"}`: http.StatusNotFound,
	} {
		rec, _ = c.do("POST", "/api/v1/quiz-results", access, bad)
		expectStatus(t, rec, want)
	}

	rec, out := c.do("GET", "/api/v1/quiz-results", access, "")
	expectStatus(t, rec, http.StatusOK)
	items := out["items"].([]any)
	if len(items) != 1 || items[0].(map[string]any)["destination_name"] != "Candi Borobudur" {
		t.Fatalf("riwayat = %v", out)
	}

	rec, _ = c.do("DELETE", "/api/v1/me", access, "")
	expectStatus(t, rec, http.StatusNoContent)
	access, _ = register(t, c, "kuis2@example.test")
	rec, out = c.do("GET", "/api/v1/quiz-results", access, "")
	expectStatus(t, rec, http.StatusOK)
	if len(out["items"].([]any)) != 0 {
		t.Fatalf("riwayat tersisa: %v", out)
	}
}
