package mlanomaly

import (
	"math"
	"math/rand"
	"testing"
)

func TestIsolationForestFlagsOutliers(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	var data [][]float64
	// 200 normal points clustered near (10, 10).
	for i := 0; i < 200; i++ {
		data = append(data, []float64{10 + rng.NormFloat64(), 10 + rng.NormFloat64()})
	}
	// 3 obvious outliers far away.
	outliers := [][]float64{{500, 500}, {-400, 300}, {1000, -1000}}
	data = append(data, outliers...)

	top := TopAnomalies(data, 3, 42)
	flagged := map[int]bool{}
	for _, s := range top {
		flagged[s.Index] = true
	}
	// The three injected outliers are the last three indices.
	for i := 200; i < 203; i++ {
		if !flagged[i] {
			t.Errorf("expected outlier index %d to be in top-3 anomalies; got %+v", i, top)
		}
	}
	// Outliers should score clearly higher than a normal point.
	f := Train(data, 100, 256, 42)
	if f.Score([]float64{500, 500}) <= f.Score([]float64{10, 10}) {
		t.Error("outlier score should exceed normal-point score")
	}
}

func TestScoreRange(t *testing.T) {
	data := [][]float64{{1, 1}, {2, 2}, {3, 3}, {100, 100}}
	f := Train(data, 50, 4, 7)
	for _, row := range data {
		s := f.Score(row)
		if s < 0 || s > 1 || math.IsNaN(s) {
			t.Errorf("score out of range: %f", s)
		}
	}
}

func TestEmptyForest(t *testing.T) {
	f := Train(nil, 10, 10, 1)
	if f.Score([]float64{1, 2}) != 0 {
		t.Error("empty forest should score 0")
	}
}
