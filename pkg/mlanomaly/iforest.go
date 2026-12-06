// Package mlanomaly implements an Isolation Forest — an unsupervised machine-
// learning anomaly detector — in pure Go. It scores feature vectors (e.g. per-
// flow traffic statistics) by how easily a point is isolated by random splits:
// anomalies isolate faster (shorter path length) and score near 1.0.
package mlanomaly

import (
	"math"
	"math/rand"
	"sort"
)

const euler = 0.5772156649015329 // Euler–Mascheroni constant

// c is the expected path length of an unsuccessful search in a BST of n nodes,
// used to normalize path lengths.
func c(n int) float64 {
	if n <= 1 {
		return 0
	}
	h := math.Log(float64(n-1)) + euler
	return 2*h - 2*float64(n-1)/float64(n)
}

type node struct {
	feature  int
	split    float64
	left     *node
	right    *node
	size     int // sample count at this (external) node
	external bool
}

// Forest is a trained Isolation Forest.
type Forest struct {
	trees      []*node
	sampleSize int
	nFeatures  int
	norm       float64 // c(sampleSize)
}

// Train builds a forest of numTrees from data (rows = samples, cols = features)
// using subsamples of sampleSize. seed makes training deterministic.
func Train(data [][]float64, numTrees, sampleSize int, seed int64) *Forest {
	if len(data) == 0 || len(data[0]) == 0 {
		return &Forest{}
	}
	nFeat := len(data[0])
	clean := make([][]float64, 0, len(data))
	for _, row := range data {
		if len(row) < nFeat {
			continue
		}
		valid := true
		for j := 0; j < nFeat; j++ {
			if math.IsNaN(row[j]) || math.IsInf(row[j], 0) {
				valid = false
				break
			}
		}
		if valid {
			clean = append(clean, row[:nFeat])
		}
	}
	if len(clean) == 0 {
		return &Forest{}
	}
	if sampleSize <= 0 || sampleSize > len(clean) {
		sampleSize = len(clean)
	}
	if numTrees <= 0 {
		numTrees = 100
	}
	rng := rand.New(rand.NewSource(seed))
	maxDepth := int(math.Ceil(math.Log2(float64(maxInt(sampleSize, 2)))))

	f := &Forest{sampleSize: sampleSize, nFeatures: nFeat, norm: c(sampleSize)}
	for i := 0; i < numTrees; i++ {
		sample := subsample(clean, sampleSize, rng)
		f.trees = append(f.trees, buildTree(sample, 0, maxDepth, rng))
	}
	return f
}

func subsample(data [][]float64, k int, rng *rand.Rand) [][]float64 {
	// Partial reservoir / Floyd sampling avoids allocating an O(N) permutation slice.
	n := len(data)
	out := make([][]float64, k)
	if k >= n {
		copy(out, data)
		return out
	}
	chosen := make(map[int]int, k)
	for i := 0; i < k; i++ {
		j := i + rng.Intn(n-i)
		vi, okI := chosen[i]
		if !okI {
			vi = i
		}
		vj, okJ := chosen[j]
		if !okJ {
			vj = j
		}
		chosen[j] = vi
		out[i] = data[vj]
	}
	return out
}

func buildTree(data [][]float64, depth, maxDepth int, rng *rand.Rand) *node {
	if depth >= maxDepth || len(data) <= 1 {
		return &node{external: true, size: len(data)}
	}
	nFeat := len(data[0])
	q := rng.Intn(nFeat)
	min, max := data[0][q], data[0][q]
	for _, row := range data {
		if row[q] < min {
			min = row[q]
		}
		if row[q] > max {
			max = row[q]
		}
	}
	if min == max {
		return &node{external: true, size: len(data)}
	}
	split := min + rng.Float64()*(max-min)
	var left, right [][]float64
	for _, row := range data {
		if row[q] < split {
			left = append(left, row)
		} else {
			right = append(right, row)
		}
	}
	return &node{
		feature: q, split: split,
		left:  buildTree(left, depth+1, maxDepth, rng),
		right: buildTree(right, depth+1, maxDepth, rng),
	}
}

func pathLength(x []float64, n *node, depth int) float64 {
	if n.external {
		return float64(depth) + c(n.size)
	}
	if x[n.feature] < n.split {
		return pathLength(x, n.left, depth+1)
	}
	return pathLength(x, n.right, depth+1)
}

// Score returns the anomaly score in [0,1] for a feature vector. Values near 1.0
// indicate anomalies; values well below 0.5 indicate normal points.
func (f *Forest) Score(x []float64) float64 {
	if len(f.trees) == 0 || f.norm == 0 || len(x) < f.nFeatures {
		return 0
	}
	for j := 0; j < f.nFeatures; j++ {
		if math.IsNaN(x[j]) || math.IsInf(x[j], 0) {
			return 0
		}
	}
	var total float64
	for _, t := range f.trees {
		total += pathLength(x, t, 0)
	}
	avg := total / float64(len(f.trees))
	return math.Pow(2, -avg/f.norm)
}

// Scored pairs an input index with its anomaly score.
type Scored struct {
	Index int
	Score float64
}

// TopAnomalies trains on data and returns the indices/scores of the n
// highest-scoring (most anomalous) rows, sorted descending.
func TopAnomalies(data [][]float64, n int, seed int64) []Scored {
	f := Train(data, 100, 256, seed)
	scored := make([]Scored, len(data))
	for i, row := range data {
		scored[i] = Scored{Index: i, Score: f.Score(row)}
	}
	sort.Slice(scored, func(i, j int) bool { return scored[i].Score > scored[j].Score })
	if n > 0 && n < len(scored) {
		scored = scored[:n]
	}
	return scored
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
