package domain

import (
	"math"
	"testing"
)

func TestHaversineOneDegreeOnEquator(t *testing.T) {
	// Satu derajat busur di ekuator dengan jari-jari bumi 6371,0088 km.
	got := haversineKm(0, 0, 0, 1)
	if math.Abs(got-111.195) > 0.01 {
		t.Fatalf("jarak = %.4f, mau sekitar 111.195", got)
	}
}

func TestEscapeLike(t *testing.T) {
	if got := escapeLike(`50%_\`); got != `50\%\_\\` {
		t.Fatalf("escapeLike = %q", got)
	}
}
