package store

import "testing"

func TestMedianWithZeroDays(t *testing.T) {
	cases := []struct {
		in   []float64
		want float64
	}{
		{nil, 0},
		{[]float64{40, 50, 60}, 0}, // three busy days in 14: median 0
		{make14(5), 5},             // every day 5
		{append(make14(3)[:7], 9, 9, 9, 9, 9, 9, 9), 6}, // 7 at 3, 7 at 9
	}
	for _, c := range cases {
		if got := medianWithZeroDays(c.in, 14); got != c.want {
			t.Fatalf("median(%v) = %v, want %v", c.in, got, c.want)
		}
	}
}

func make14(v float64) []float64 {
	out := make([]float64, 14)
	for i := range out {
		out[i] = v
	}
	return out
}
