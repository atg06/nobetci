package secrets

import "math"

// Entropy s dizgesinin karakter başına Shannon entropisini (bit) döndürür. OZ-005
// Boş dizge için 0 döner.
func Entropy(s string) float64 {
	if s == "" {
		return 0
	}
	freq := map[rune]int{}
	n := 0
	for _, r := range s {
		freq[r]++
		n++
	}
	var h float64
	for _, c := range freq {
		p := float64(c) / float64(n)
		h -= p * math.Log2(p)
	}
	return h
}
