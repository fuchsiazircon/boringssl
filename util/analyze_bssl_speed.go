// Utility to parse `bssl speed -json` output.
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"log"
	"maps"
	"math"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"
)

type record struct {
	description  string
	numCalls     int
	microseconds int
	bytesPerCall int
}

type benchmarks []record

type benchmarkGroup []record

type groupedBenchmarks map[string]benchmarkGroup

var removeRE = regexp.MustCompile(` \(\d+ bytes\)`)

func (b benchmarks) group() groupedBenchmarks {
	g := groupedBenchmarks{}
	for _, r := range b {
		desc := removeRE.ReplaceAllString(r.description, "")
		g[desc] = append(g[desc], r)
	}
	return g
}

type regression struct {
	dataPoints  int
	constant    float64
	perKiB      float64
	coefficient float64
	Err         error
}

// String returns a nice string representation of this.
func (r regression) String() string {
	if r.Err != nil {
		return r.Err.Error()
	}
	return fmt.Sprintf("%v + n * %v/KiB (n=%v, r=%v)",
		time.Duration(float64(time.Second)*r.constant+0.5),
		time.Duration(float64(time.Second)*r.perKiB+0.5),
		r.dataPoints,
		r.coefficient)
}

type regressions map[string]regression

func (g benchmarkGroup) regress() regression {
	var n int
	var sx, sxx, sxy, sy, syy float64
	for _, r := range g {
		x := float64(r.bytesPerCall)
		y := float64(r.microseconds) / float64(r.numCalls) * 1e-6
		n++
		sx += x
		sxx += x * x
		sxy += x * y
		sy += y
		syy += y * y
	}
	if n < 2 {
		return regression{
			Err: fmt.Errorf("not enough datapoints: got %v, want 2", n),
		}
	}
	nf := float64(n)
	d1 := nf*sxx - sx*sx
	if d1 == 0 {
		return regression{
			Err: fmt.Errorf("all x values are equal: %v", sy/nf),
		}
	}
	n1 := nf*sxy - sx*sy
	m := n1 / d1
	b := (sy*sxx - sx*sxy) / d1
	r := 1.0
	d2 := nf*syy - sy*sy
	if d2 != 0 {
		r = n1 / math.Sqrt(d1*d2)
	}
	return regression{
		dataPoints:  n,
		constant:    b,
		perKiB:      m * 1024,
		coefficient: r,
	}
}

func (b groupedBenchmarks) regress() regressions {
	r := regressions{}
	for d, g := range b {
		r[d] = g.regress()
	}
	return r
}

// String returns a nice string representation of this.
func (r regressions) String() string {
	var ret []string
	for _, k := range slices.Sorted(maps.Keys(r)) {
		ret = append(ret, fmt.Sprintf("%v: %v", k, r[k]))
	}
	return strings.Join(ret, "\n")
}

func main() {
	j := json.NewDecoder(os.Stdin)
	var b benchmarks
	for {
		var bnew benchmarks
		err := j.Decode(&bnew)
		if err == io.EOF {
			break
		}
		if err != nil {
			log.Panicf("failed decoding: %v", err)
		}
		b = append(b, bnew...)
	}
	fmt.Printf("%v\n", b.group().regress())
}
