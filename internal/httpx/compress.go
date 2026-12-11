package httpx

import (
	"compress/gzip"
	"io"
	"net/http"
	"strings"
	"sync"
)

// minGzip adalah ambang badan respons agar layak dikompresi (standar 1 KiB).
const minGzip = 1 << 10

var gzipPool = sync.Pool{New: func() any { return gzip.NewWriter(nil) }}

// Compress mengompres respons dengan gzip bila klien menerimanya dan badannya
// lebih dari 1 KiB. Respons yang sudah berkode, 204, dan 304 dikirim apa adanya.
func Compress() Middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Add("Vary", "Accept-Encoding")
			if !strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
				next.ServeHTTP(w, r)
				return
			}
			gw := &gzipWriter{ResponseWriter: w}
			next.ServeHTTP(gw, r)
			gw.finish()
		})
	}
}

// gzipWriter menahan badan sampai ambang tercapai lalu memutuskan sekali:
// gzip atau polos. Keputusan itu menentukan header yang dikirim.
type gzipWriter struct {
	http.ResponseWriter
	status  int
	buf     []byte
	decided bool
	zw      *gzip.Writer
}

func (g *gzipWriter) WriteHeader(code int) {
	if g.decided {
		g.ResponseWriter.WriteHeader(code)
		return
	}
	g.status = code
	if code == http.StatusNoContent || code == http.StatusNotModified {
		g.decide(false)
	}
}

func (g *gzipWriter) Write(b []byte) (int, error) {
	if g.decided {
		if g.zw != nil {
			return g.zw.Write(b)
		}
		return g.ResponseWriter.Write(b)
	}
	g.buf = append(g.buf, b...)
	if len(g.buf) > minGzip {
		g.decide(g.ResponseWriter.Header().Get("Content-Encoding") == "")
	}
	return len(b), nil
}

// decide mengirim header dan badan yang tertahan. Dengan gz, badan dikompresi
// dan Content-Length dibuang karena panjangnya berubah.
func (g *gzipWriter) decide(gz bool) {
	g.decided = true
	code := g.status
	if code == 0 {
		code = http.StatusOK
	}
	if !gz {
		g.ResponseWriter.WriteHeader(code)
		if len(g.buf) > 0 {
			_, _ = g.ResponseWriter.Write(g.buf)
		}
		g.buf = nil
		return
	}
	h := g.ResponseWriter.Header()
	h.Set("Content-Encoding", "gzip")
	h.Del("Content-Length")
	g.ResponseWriter.WriteHeader(code)
	g.zw = gzipPool.Get().(*gzip.Writer)
	g.zw.Reset(g.ResponseWriter)
	_, _ = g.zw.Write(g.buf)
	g.buf = nil
}

// finish menutup aliran gzip dan mengembalikan penulis ke kolam.
func (g *gzipWriter) finish() {
	if !g.decided {
		g.decide(false)
	}
	if g.zw != nil {
		_ = g.zw.Close()
		g.zw.Reset(io.Discard)
		gzipPool.Put(g.zw)
		g.zw = nil
	}
}
