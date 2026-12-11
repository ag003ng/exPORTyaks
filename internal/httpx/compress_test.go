package httpx

import (
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// jalankanCompress menjalankan handler di bawah Compress dengan permintaan
// Accept-Encoding gzip, lalu mengembalikan rekaman respons.
func jalankanCompress(t *testing.T, h http.HandlerFunc, accept string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/", nil)
	if accept != "" {
		req.Header.Set("Accept-Encoding", accept)
	}
	rec := httptest.NewRecorder()
	Compress()(h).ServeHTTP(rec, req)
	return rec
}

func badan(n int) []byte {
	return bytes.Repeat([]byte("a"), n)
}

func TestCompressBadanKecilTetapPolos(t *testing.T) {
	rec := jalankanCompress(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(badan(500))
	}, "gzip")
	if enc := rec.Header().Get("Content-Encoding"); enc != "" {
		t.Fatalf("Content-Encoding = %q, ingin kosong untuk badan 500 byte", enc)
	}
	if !bytes.Equal(rec.Body.Bytes(), badan(500)) {
		t.Fatal("badan kecil harus sama dengan aslinya")
	}
}

func TestCompressBadanBesarDigzipDanBisaDibaca(t *testing.T) {
	asli := badan(3 << 10)
	rec := jalankanCompress(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", "3072")
		// Ditulis dalam dua bagian agar ambang dilewati di tengah penulisan.
		_, _ = w.Write(asli[:600])
		_, _ = w.Write(asli[600:])
	}, "gzip, deflate")
	if enc := rec.Header().Get("Content-Encoding"); enc != "gzip" {
		t.Fatalf("Content-Encoding = %q, ingin gzip", enc)
	}
	if cl := rec.Header().Get("Content-Length"); cl != "" {
		t.Fatalf("Content-Length = %q, ingin dibuang setelah dikompresi", cl)
	}
	if vary := rec.Header().Get("Vary"); !strings.Contains(vary, "Accept-Encoding") {
		t.Fatalf("Vary = %q, ingin memuat Accept-Encoding", vary)
	}
	zr, err := gzip.NewReader(rec.Body)
	if err != nil {
		t.Fatal(err)
	}
	hasil, err := io.ReadAll(zr)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(hasil, asli) {
		t.Fatal("hasil dekompresi tidak sama dengan badan asli")
	}
}

func TestCompressTidakMenggzipUlangResponsBerEncoding(t *testing.T) {
	// Badan ini berpura-pura sudah gzip dari proxy (IL), jadi harus lewat apa adanya.
	asli := badan(3 << 10)
	rec := jalankanCompress(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Encoding", "gzip")
		_, _ = w.Write(asli)
	}, "gzip")
	if enc := rec.Header().Get("Content-Encoding"); enc != "gzip" {
		t.Fatalf("Content-Encoding = %q, ingin tetap satu gzip", enc)
	}
	if !bytes.Equal(rec.Body.Bytes(), asli) {
		t.Fatal("respons yang sudah berkode harus lewat tanpa diubah")
	}
}

func TestCompressTanpaAcceptEncoding(t *testing.T) {
	rec := jalankanCompress(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(badan(3 << 10))
	}, "")
	if enc := rec.Header().Get("Content-Encoding"); enc != "" {
		t.Fatalf("Content-Encoding = %q, ingin kosong tanpa Accept-Encoding", enc)
	}
	if rec.Body.Len() != 3<<10 {
		t.Fatalf("panjang badan %d, ingin %d", rec.Body.Len(), 3<<10)
	}
}

func TestCompressMelewatiStatus204Dan304(t *testing.T) {
	for _, status := range []int{http.StatusNoContent, http.StatusNotModified} {
		rec := jalankanCompress(t, func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(status)
		}, "gzip")
		if rec.Code != status {
			t.Fatalf("status %d, ingin %d", rec.Code, status)
		}
		if enc := rec.Header().Get("Content-Encoding"); enc != "" {
			t.Fatalf("status %d: Content-Encoding = %q, ingin kosong", status, enc)
		}
	}
}
