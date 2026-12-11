package httpx

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

// Vektor uji tetap: rahasia 32 byte nol dan kunci 203.0.113.9 harus menghasilkan
// tanda tangan yang sama di IL dan core.
const vektorKunci = "203.0.113.9"
const vektorSig = "rrqJOT0nylWRlxOdOuSw_-pNpY-yVJwjnjtMf1rDxFA"

func rahasiaNol() []byte { return bytes.Repeat([]byte{0}, 32) }

func permintaanKlien(key, sig string) *http.Request {
	r := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/", nil)
	r.RemoteAddr = "192.0.2.1:4000"
	if key != "" {
		r.Header.Set("X-Client-Key", key)
	}
	if sig != "" {
		r.Header.Set("X-Client-Key-Sig", sig)
	}
	return r
}

func TestSignClientKeyKonsistenGoDanIL(t *testing.T) {
	if got := SignClientKey(rahasiaNol(), vektorKunci); got != vektorSig {
		t.Fatalf("SignClientKey = %q, ingin %q", got, vektorSig)
	}
}

func TestClientIPMemakaiKunciBertandatanganSah(t *testing.T) {
	r := permintaanKlien(vektorKunci, vektorSig)
	if got := ClientIP(r, nil, rahasiaNol()); got != vektorKunci {
		t.Fatalf("ClientIP = %q, ingin %q", got, vektorKunci)
	}
}

func TestClientIPMengabaikanTandaTanganSalahAtauHilang(t *testing.T) {
	const remote = "192.0.2.1"
	cases := []struct {
		nama string
		r    *http.Request
	}{
		{"tanda tangan hilang", permintaanKlien(vektorKunci, "")},
		{"kunci hilang", permintaanKlien("", vektorSig)},
		{"tanda tangan salah", permintaanKlien(vektorKunci, "bukan-tanda-tangan")},
		{"kunci dipalsukan", permintaanKlien("198.51.100.7", vektorSig)},
	}
	for _, c := range cases {
		t.Run(c.nama, func(t *testing.T) {
			if got := ClientIP(c.r, nil, rahasiaNol()); got != remote {
				t.Fatalf("ClientIP = %q, ingin alamat koneksi %q", got, remote)
			}
		})
	}
}

func TestClientIPTanpaKunciRahasiaMatikanFitur(t *testing.T) {
	r := permintaanKlien(vektorKunci, vektorSig)
	if got := ClientIP(r, nil, nil); got != "192.0.2.1" {
		t.Fatalf("ClientIP tanpa rahasia = %q, ingin alamat koneksi", got)
	}
}
