// Copyright 2017 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

// syz-benchcmp visualizes syz-manager benchmarking results.
// First, run syz-manager with -bench=old flag.
// Then, do experimental modifications and run syz-manager again with -bench=new flag.
// Then, run syz-benchcmp old new.
package main

import (
	"bufio"
	"cmp"
	"encoding/json"
	"flag"
	"fmt"
	"html/template"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"

	"github.com/google/syzkaller/pkg/tool"
)

var (
	flagAll  = flag.Bool("all", false, "draw graphs for all variables")
	flagOut  = flag.String("out", "", "save the graph into the file instead of starting the browser")
	flagOver = flag.String("over", "fuzzing", "the variable that lies on the X axis")
	flagSkip = flag.Int("skip", -30, "skip that many seconds after start (skip first 20% by default)")
)

type Graph struct {
	Name    string
	Headers []string
	Points  []Point
}

type Point struct {
	Time uint64
	Vals []uint64
}

func main() {
	flag.Parse()
	if len(flag.Args()) == 0 {
		fmt.Fprintf(os.Stderr, "usage: syz-benchcmp [flags] bench_file0 [bench_file1 [bench_file2]]...\n")
		flag.PrintDefaults()
		os.Exit(1)
	}

	var allowedGraphs map[string]bool
	if !*flagAll {
		allowedGraphs = map[string]bool{
			"coverage":    true,
			"corpus":      true,
			"exec total":  true,
			"crash types": true,
		}
	}
	points := make(map[string][]Point)
	headers := []string{}
	for i, fname := range flag.Args() {
		headers = append(headers, filepath.Base(fname))
		data := readFile(fname)
		addExecSpeed(data)
		for _, record := range data {
			for key, value := range record {
				pt := Point{
					Time: record[*flagOver],
					Vals: make([]uint64, len(flag.Args())),
				}
				pt.Vals[i] = value
				points[key] = append(points[key], pt)
			}
		}
	}
	graphs := []*Graph{}
	for key, points := range points {
		if allowedGraphs != nil && !allowedGraphs[key] {
			continue
		}
		if key == *flagOver {
			// This graph would be meaningless - just a straight line.
			continue
		}
		graphs = append(graphs, &Graph{
			Name:    key,
			Headers: headers,
			Points:  points,
		})
	}
	slices.SortFunc(graphs, func(a, b *Graph) int {
		return cmp.Compare(a.Name, b.Name)
	})
	for _, g := range graphs {
		if len(g.Points) == 0 {
			tool.Failf("no data points")
		}
		slices.SortFunc(g.Points, func(a, b Point) int {
			return cmp.Compare(a.Time, b.Time)
		})
		skipStart(g)
		restoreMissingPoints(g)
	}
	printFinalStats(graphs)
	display(graphs)
}

func readFile(fname string) (data []map[string]uint64) {
	f, err := os.Open(fname)
	if err != nil {
		tool.Failf("failed to open input file: %v", err)
	}
	defer f.Close()
	dec := json.NewDecoder(bufio.NewReader(f))
	for dec.More() {
		v := make(map[string]uint64)
		if err := dec.Decode(&v); err != nil {
			tool.Failf("failed to decode input file %v: %v", fname, err)
		}
		// Old bench files have the fuzzing time in seconds, new ones have it in nanoseconds.
		// In seconds, it is at most the uptime plus one 10-second update for each VM, and there are far less than 10000 VMs.
		if v["fuzzing"] > (v["uptime"]+10)*10000 {
			v["fuzzing"] /= 1e9
		}
		data = append(data, v)
	}
	return
}

func addExecSpeed(data []map[string]uint64) {
	// Speed between consecutive samples is very unstable.
	const (
		window = 100
		step   = 10
	)
	for i := window; i < len(data); i += step {
		cur := data[i]
		prev := data[i-window]
		dx := cur["exec total"] - prev["exec total"]
		dt := cur[*flagOver] - prev[*flagOver]
		cur["exec speed"] = dx * 1000 / dt
	}
}

func skipStart(g *Graph) {
	skipTime := uint64(*flagSkip)
	if *flagSkip < 0 {
		// Negative skip means percents.
		max := g.Points[len(g.Points)-1].Time
		skipTime = max * -skipTime / 100
	}
	if skipTime > 0 {
		skip := sort.Search(len(g.Points), func(i int) bool {
			return g.Points[i].Time > skipTime
		})
		g.Points = g.Points[skip:]
	}
}

func restoreMissingPoints(g *Graph) {
	for i := range g.Headers {
		// Find previous and next non-zero point for each zero point,
		// and restore its value with linear inerpolation.
		type Pt struct {
			Time uint64
			Val  uint64
		}
		var prev Pt
		prevs := make(map[uint64]Pt)
		for _, pt := range g.Points {
			if pt.Vals[i] != 0 {
				prev = Pt{pt.Time, pt.Vals[i]}
				continue
			}
			prevs[pt.Time] = prev
		}
		var next Pt
		for _, pt := range slices.Backward(g.Points) {
			if pt.Vals[i] != 0 {
				next = Pt{pt.Time, pt.Vals[i]}
				continue
			}
			prev := prevs[pt.Time]
			if prev.Val == 0 || next.Val == 0 {
				continue
			}
			pt.Vals[i] = prev.Val
			if next.Time != prev.Time {
				// Use signed calculations as corpus can go backwards.
				pt.Vals[i] += uint64(int64(next.Val-prev.Val) * int64(pt.Time-prev.Time) / int64(next.Time-prev.Time))
			}
		}
	}
}

func printFinalStats(graphs []*Graph) {
	for i := 1; i < len(graphs[0].Headers); i++ {
		fmt.Printf("%-12v%16v%16v%16v\n", "", graphs[0].Headers[0], graphs[0].Headers[i], "diff")
		for _, g := range graphs {
			lastNonZero := func(x int) uint64 {
				for _, v := range slices.Backward(g.Points) {
					if v := v.Vals[x]; v != 0 {
						return v
					}
				}
				return 0
			}
			old := lastNonZero(0)
			new := lastNonZero(i)
			fmt.Printf("%-12v%16v%16v%+16d\n", g.Name, old, new, int64(new-old))
		}
		fmt.Printf("\n")
	}
}

var axisTitles = map[string]string{
	"fuzzing": "Time, sec",
}

func getAxisTitle() string {
	value, ok := axisTitles[*flagOver]
	if ok {
		return value
	}
	return *flagOver
}

func display(graphs []*Graph) {
	var outf *os.File
	var err error
	if *flagOut == "" {
		outf, err = os.CreateTemp("", "*.html")
		if err != nil {
			tool.Failf("failed to create temp file: %v", err)
		}
	} else {
		outf, err = os.Create(*flagOut)
		if err != nil {
			tool.Failf("failed to create file: %v", err)
		}
	}
	vars := map[string]any{
		"Graphs":     graphs,
		"HAxisTitle": getAxisTitle(),
	}
	if err := htmlTemplate.Execute(outf, vars); err != nil {
		tool.Failf("failed to execute template: %v", err)
	}
	outf.Close()
	if *flagOut == "" {
		if err := exec.Command("xdg-open", outf.Name()).Start(); err != nil {
			tool.Failf("failed to start browser: %v", err)
		}
	}
}

var htmlTemplate = template.Must(
	template.New("").Parse(`
<!doctype html>
<html>
  <head>
    <title>Syzkaller Bench</title>
    <script type="text/javascript" src="https://www.google.com/jsapi"></script>
    <script type="text/javascript">
      google.load("visualization", "1", {packages:["corechart"]});
      google.setOnLoadCallback(drawCharts);
      function drawCharts() {
        {{range $id, $graph := .Graphs}}
        {
          var data = new google.visualization.DataTable();
          data.addColumn({type: 'number'});
          {{range $graph.Headers}}
            data.addColumn({type: 'number', label: '{{.}}'});
          {{end}}
          data.addRows([
            {{range $graph.Points}} [ {{.Time}}, {{range .Vals}} {{if .}} {{.}} {{end}}, {{end}}
          ],
          {{end}}
          ]);
          new google.visualization.LineChart(document.getElementById('graph_div_{{$id}}')).
            draw(data, {
              title: '{{$graph.Name}}',
              width: "100%",
              height: document.documentElement.clientHeight * 0.48,
              legend: {position: "in"},
              focusTarget: "category",
              hAxis: {title: "{{$.HAxisTitle}}"},
              chartArea: {left: "5%", top: "5%", width: "90%", height:"85%"}
            })
        }
        {{end}}
      }
    </script>
</head>
<body>
   {{range $id, $graph := .Graphs}}<div id="graph_div_{{$id}}" style="width:50%;display:inline-block;"></div>{{end}}
</body>
</html>
`))
