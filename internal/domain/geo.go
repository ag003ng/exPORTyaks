package domain

import "math"

const earthRadiusKm = 6371.0088

// haversineKm menghitung jarak lingkaran besar antara dua titik WGS84 dalam kilometer.
func haversineKm(lat1, lon1, lat2, lon2 float64) float64 {
	toRad := func(d float64) float64 { return d * math.Pi / 180 }
	dLat := toRad(lat2 - lat1)
	dLon := toRad(lon2 - lon1)
	a := math.Sin(dLat/2)*math.Sin(dLat/2) +
		math.Cos(toRad(lat1))*math.Cos(toRad(lat2))*math.Sin(dLon/2)*math.Sin(dLon/2)
	return 2 * earthRadiusKm * math.Asin(math.Min(1, math.Sqrt(a)))
}

// roundOne membulatkan ke satu desimal.
func roundOne(v float64) float64 { return math.Round(v*10) / 10 }
