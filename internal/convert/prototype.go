package convert

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/vanderpol/scap-ng-tools/internal/profile"
	"github.com/vanderpol/scap-ng-tools/internal/source"
)

type Record struct {
	SourceRuleID      string  `json:"source_rule_id"`
	SourceBenchmarkID string  `json:"source_benchmark_id"`
	Status            string  `json:"status"`
	NativeID          *string `json:"native_id"`
	Reason            string  `json:"reason"`
}
type Sidecar struct {
	Format           string        `json:"format"`
	Status           string        `json:"status"`
	SourcePath       string        `json:"source_path"`
	SourceSHA256     string        `json:"source_sha256"`
	XMLSHA256        string        `json:"xml_sha256"`
	BenchmarkID      string        `json:"benchmark_id"`
	BenchmarkVersion string        `json:"benchmark_version,omitempty"`
	BenchmarkTitles  []source.Text `json:"benchmark_titles,omitempty"`
	Rules            []source.Rule `json:"rules"`
	NativeMappings   []Record      `json:"native_mappings"`
}
type Result struct {
	SourcePath   string             `json:"source_path"`
	SourceSHA256 string             `json:"source_sha256"`
	Status       string             `json:"status"`
	Reason       string             `json:"reason"`
	Benchmarks   []source.Benchmark `json:"benchmarks"`
	Records      []Record           `json:"records"`
	Sidecars     []Sidecar          `json:"sidecars"`
	DurationMS   int64              `json:"-"`
}
type RunReport struct {
	Format     string           `json:"format"`
	Tool       string           `json:"tool"`
	Profile    profile.Identity `json:"profile"`
	Inputs     []string         `json:"inputs"`
	Workers    int              `json:"workers"`
	Packages   int              `json:"packages"`
	Status     string           `json:"status"`
	Results    []Result         `json:"results"`
	DurationMS int64            `json:"duration_ms"`
}

func Run(paths []string, schema profile.Loaded, out string, workers int) error {
	sort.Strings(paths)
	if workers < 1 {
		workers = 1
	}
	if workers > len(paths) && len(paths) > 0 {
		workers = len(paths)
	}
	if len(paths) == 0 {
		return fmt.Errorf("no SCAP 1.4 ZIP/XML inputs found")
	}
	start := time.Now()
	results := make([]Result, len(paths))
	jobs := make(chan int)
	var wg sync.WaitGroup
	if workers < 1 {
		workers = 1
	}
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				t := time.Now()
				p, err := source.ParsePath(paths[i])
				if err != nil {
					results[i] = Result{SourcePath: paths[i], Status: "blocked", Reason: err.Error(), DurationMS: time.Since(t).Milliseconds()}
					continue
				}
				var recs []Record
				var sidecars []Sidecar
				for _, b := range p.Benchmarks {
					for _, r := range b.Rules {
						recs = append(recs, Record{SourceRuleID: r.ID, SourceBenchmarkID: b.ID, Status: "held", NativeID: nil, Reason: "schema-directed native lowering is not implemented in prototype"})
					}
					sidecars = append(sidecars, Sidecar{Format: "scap-ng-tools/xccdf-1.2-compatibility/1", Status: "incomplete", SourcePath: p.SourcePath, SourceSHA256: p.SourceSHA256, XMLSHA256: p.XMLSHA256, BenchmarkID: b.ID, BenchmarkVersion: b.Version, BenchmarkTitles: b.Titles, Rules: b.Rules, NativeMappings: recs})
				}
				results[i] = Result{SourcePath: p.SourcePath, SourceSHA256: p.SourceSHA256, Status: "prototype_inventory_only", Reason: "source AST, identity, provenance, and compatibility sidecar only; no native authoring documents emitted", Benchmarks: p.Benchmarks, Records: recs, Sidecars: sidecars, DurationMS: time.Since(t).Milliseconds()}
			}
		}()
	}
	for i := range paths {
		jobs <- i
	}
	close(jobs)
	wg.Wait()
	run := RunReport{Format: "scap-ng-tools/schema-first-go-converter/1", Tool: "scapng-go", Profile: schema.Identity, Inputs: paths, Workers: workers, Packages: len(paths), Status: "prototype_inventory_only", Results: results, DurationMS: time.Since(start).Milliseconds()}
	if err := writeRun(out, run); err != nil {
		return err
	}
	return nil
}
func writeRun(out string, run RunReport) error {
	if err := os.MkdirAll(out, 0o755); err != nil {
		return err
	}
	data, _ := json.MarshalIndent(run, "", "  ")
	data = append(data, '\n')
	if err := os.WriteFile(filepath.Join(out, "run.json"), data, 0o644); err != nil {
		return err
	}
	for i, r := range run.Results {
		name := fmt.Sprintf("package-%03d", i+1)
		dir := filepath.Join(out, name)
		if err := os.MkdirAll(filepath.Join(dir, "compatibility", "xccdf-1.2"), 0o755); err != nil {
			return err
		}
		d, _ := json.MarshalIndent(r, "", "  ")
		d = append(d, '\n')
		if err := os.WriteFile(filepath.Join(dir, "source-inventory.json"), d, 0o644); err != nil {
			return err
		}
		for j, s := range r.Sidecars {
			b, _ := json.MarshalIndent(s, "", "  ")
			b = append(b, '\n')
			if err := os.WriteFile(filepath.Join(dir, "compatibility", "xccdf-1.2", fmt.Sprintf("metadata-%03d.json", j+1)), b, 0o644); err != nil {
				return err
			}
		}
	}
	return nil
}
func DefaultWorkers() int { return runtime.GOMAXPROCS(0) }
func FindInputs(path string) ([]string, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !st.IsDir() {
		return []string{path}, nil
	}
	var out []string
	err = filepath.Walk(path, func(p string, info os.FileInfo, e error) error {
		if e != nil {
			return e
		}
		if info.IsDir() {
			return nil
		}
		ext := strings.ToLower(filepath.Ext(p))
		if ext == ".zip" || ext == ".xml" {
			out = append(out, p)
		}
		return nil
	})
	sort.Strings(out)
	return out, err
}
