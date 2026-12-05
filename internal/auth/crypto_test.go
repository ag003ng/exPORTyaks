package auth

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestPairwiseSubStablePerAudience(t *testing.T) {
	secret := []byte("0123456789abcdef0123456789abcdef")
	a := pairwiseSub(secret, "user-1", "tourism-core")
	if a != pairwiseSub(secret, "user-1", "tourism-core") {
		t.Fatal("sub tidak stabil untuk pengguna dan audiens yang sama")
	}
	if a == pairwiseSub(secret, "user-1", "education-core") {
		t.Fatal("sub sama untuk audiens berbeda")
	}
}

func TestPasswordHashRoundTrip(t *testing.T) {
	phc, err := hashPassword("kata-sandi-aman-1")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(phc, "$argon2id$v=19$m=19456,t=2,p=1$") {
		t.Fatalf("format PHC salah: %s", phc)
	}
	if !verifyPassword("kata-sandi-aman-1", phc) {
		t.Fatal("kata sandi benar ditolak")
	}
	if verifyPassword("kata-sandi-lain", phc) {
		t.Fatal("kata sandi salah diterima")
	}
}

func TestAPIKeyFormat(t *testing.T) {
	key, prefix, err := newAPIKey()
	if err != nil {
		t.Fatal(err)
	}
	got, ok := parseAPIKey(key)
	if !ok || got != prefix {
		t.Fatalf("parse kunci gagal: %s", key)
	}
	if _, ok := parseAPIKey("ak_pendek_x"); ok {
		t.Fatal("kunci dengan prefix pendek seharusnya ditolak")
	}
}

func TestSealRoundTrip(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	enc, err := seal(key, []byte("rahasia"))
	if err != nil {
		t.Fatal(err)
	}
	dec, err := unseal(key, enc)
	if err != nil || string(dec) != "rahasia" {
		t.Fatalf("buka segel gagal: %v", err)
	}
}

func TestSlotArgonTerbatas(t *testing.T) {
	old := hashWait
	hashWait = 30 * time.Millisecond
	defer func() { hashWait = old }()
	s := &Service{hashSem: make(chan struct{}, 1)}
	rel, err := s.acquire(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.hash(context.Background(), "kata-sandi-panjang-1"); !errors.Is(err, errBusy) {
		t.Fatalf("slot penuh harus errBusy, dapat %v", err)
	}
	if _, err := s.check(context.Background(), "x", "y"); !errors.Is(err, errBusy) {
		t.Fatalf("check saat penuh harus errBusy, dapat %v", err)
	}
	rel()
	if _, err := s.hash(context.Background(), "kata-sandi-panjang-1"); err != nil {
		t.Fatalf("setelah slot lepas harus berhasil: %v", err)
	}
}
