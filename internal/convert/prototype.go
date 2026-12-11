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
	Format           string                `json:"format"`
	Status           string                `json:"status"`
	SourcePath       string                `json:"source_path"`
	SourceSHA256     string                `json:"source_sha256"`
	XMLSHA256        string                `json:"xml_sha256"`
	XMLMembers       []string              `json:"xml_members"`
	SourceDocument   source.DocumentInfo   `json:"source_document"`
	SourceEntities   []source.SourceEntity `json:"source_entities"`
	BenchmarkID      string                `json:"benchmark_id"`
	BenchmarkVersion string                `json:"benchmark_version,omitempty"`
	BenchmarkTitles  []source.Text         `json:"benchmark_titles,omitempty"`
	Benchmark        source.Benchmark      `json:"benchmark"`
	Links            []source.EntityLink   `json:"links"`
	NativeMappings   []Record              `json:"native_mappings"`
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
type BenchmarkSummary struct {
	ID           string          `json:"id"`
	Version      string          `json:"version,omitempty"`
	VersionValue string          `json:"version_value,omitempty"`
	Titles       []source.Text   `json:"titles,omitempty"`
	Statuses     []source.Status `json:"statuses,omitempty"`
	RuleCount    int             `json:"rule_count"`
	GroupCount   int             `json:"group_count"`
	ProfileCount int             `json:"profile_count"`
	ValueCount   int             `json:"value_count"`
}
type PackageSummary struct {
	SourcePath     string `json:"source_path"`
	SourceSHA256   string `json:"source_sha256"`
	Status         string `json:"status"`
	Reason         string `json:"reason"`
	BenchmarkCount int    `json:"benchmark_count"`
	RuleCount      int    `json:"rule_count"`
	EntityCount    int    `json:"source_entity_count"`
	LinkCount      int    `json:"link_count"`
	DurationMS     int64  `json:"duration_ms"`
}
type InventoryReport struct {
	Format         string              `json:"format"`
	SourcePath     string              `json:"source_path"`
	SourceSHA256   string              `json:"source_sha256"`
	XMLSHA256      string              `json:"xml_sha256"`
	XMLMembers     []string            `json:"xml_members"`
	SourceDocument source.DocumentInfo `json:"source_document"`
	Status         string              `json:"status"`
	Reason         string              `json:"reason"`
	Benchmarks     []BenchmarkSummary  `json:"benchmarks"`
	Records        []Record            `json:"records"`
}
type RunReport struct {
	Format     string           `json:"format"`
	Tool       string           `json:"tool"`
	Profile    profile.Identity `json:"profile"`
	Inputs     []string         `json:"inputs"`
	Workers    int              `json:"workers"`
	Packages   int              `json:"packages"`
	Status     string           `json:"status"`
	Results    []PackageSummary `json:"results"`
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
					benchmarkRecords := make([]Record, 0, len(b.Rules))
					for _, r := range b.Rules {
						record := Record{SourceRuleID: r.ID, SourceBenchmarkID: b.ID, Status: "held", NativeID: nil, Reason: "schema-directed native lowering is not implemented in prototype"}
						benchmarkRecords = append(benchmarkRecords, record)
						recs = append(recs, record)
					}
					sidecars = append(sidecars, Sidecar{Format: "scap-ng-tools/xccdf-1.2-compatibility/2", Status: "incomplete", SourcePath: p.SourcePath, SourceSHA256: p.SourceSHA256, XMLSHA256: p.XMLSHA256, XMLMembers: p.XMLMembers, SourceDocument: p.SourceDocument, SourceEntities: p.SourceEntities, BenchmarkID: b.ID, BenchmarkVersion: b.Version, BenchmarkTitles: b.Titles, Benchmark: b, Links: entityLinks(p, b), NativeMappings: benchmarkRecords})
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
	summaries := make([]PackageSummary, 0, len(results))
	for _, result := range results {
		rules := 0
		links := 0
		for _, benchmark := range result.Benchmarks {
			rules += len(benchmark.Rules)
		}
		for _, sidecar := range result.Sidecars {
			links += len(sidecar.Links)
		}
		summaries = append(summaries, PackageSummary{SourcePath: result.SourcePath, SourceSHA256: result.SourceSHA256, Status: result.Status, Reason: result.Reason, BenchmarkCount: len(result.Benchmarks), RuleCount: rules, EntityCount: entityCount(result), LinkCount: links, DurationMS: result.DurationMS})
	}
	run := RunReport{Format: "scap-ng-tools/schema-first-go-converter/1", Tool: "scapng-go", Profile: schema.Identity, Inputs: paths, Workers: workers, Packages: len(paths), Status: "prototype_inventory_only", Results: summaries, DurationMS: time.Since(start).Milliseconds()}
	if err := writeRun(out, run, results); err != nil {
		return err
	}
	return nil
}
func entityLinks(p source.Package, b source.Benchmark) []source.EntityLink {
	links := make([]source.EntityLink, 0, len(p.SourceEntities)+len(b.Rules)+len(b.Groups)+len(b.Profiles)+len(b.Values))
	seen := map[string]bool{}
	add := func(kind, xmlName, namespace, id, version, targetKind string) {
		if id == "" {
			return
		}
		key := kind + "\x00" + namespace + "\x00" + id + "\x00" + version
		if seen[key] {
			return
		}
		seen[key] = true
		links = append(links, source.EntityLink{SourceKind: kind, SourceXMLName: xmlName, SourceNamespace: namespace, SourceID: id, SourceVersion: version, NativeKind: targetKind, NativeID: nil, Status: "unmapped", SourcePath: p.SourcePath, SourceSHA256: p.SourceSHA256, SourceBenchmark: b.ID})
	}
	for _, e := range p.SourceEntities {
		add(entityKind(e.XMLName), e.XMLName, e.Namespace, e.ID, e.Version, nativeKind(e.XMLName))
	}
	for _, r := range b.Rules {
		for _, c := range r.CheckRefs {
			id := c.Name
			if id == "" {
				id = c.IDRef
			}
			add("check", "check-content-ref", c.System, id, "", "assessment")
		}
	}
	return links
}

func entityKind(xmlName string) string {
	switch strings.ToLower(xmlName) {
	case "benchmark":
		return "benchmark"
	case "rule":
		return "rule"
	case "group":
		return "group"
	case "profile":
		return "profile"
	case "value":
		return "value"
	case "definition":
		return "definition"
	case "test":
		return "test"
	case "object":
		return "object"
	case "state":
		return "state"
	case "variable":
		return "variable"
	case "questionnaire":
		return "questionnaire"
	default:
		lower := strings.ToLower(xmlName)
		if strings.HasSuffix(lower, "_test") {
			return "test"
		}
		if strings.HasSuffix(lower, "_object") {
			return "object"
		}
		if strings.HasSuffix(lower, "_state") {
			return "state"
		}
		if strings.HasSuffix(lower, "_variable") {
			return "variable"
		}
		return "source-entity"
	}
}

func nativeKind(xmlName string) string {
	switch entityKind(xmlName) {
	case "benchmark":
		return "benchmark"
	case "rule":
		return "rule"
	case "group":
		return "group"
	case "profile":
		return "profile"
	case "value":
		return "input"
	case "definition":
		return "assessment"
	case "test":
		return "test"
	case "questionnaire":
		return "manual-assessment"
	default:
		return "source-dependency"
	}
}

func entityCount(result Result) int {
	if len(result.Sidecars) == 0 {
		return 0
	}
	return len(result.Sidecars[0].SourceEntities)
}

func writeRun(out string, run RunReport, results []Result) error {
	if err := os.MkdirAll(out, 0o755); err != nil {
		return err
	}
	data, _ := json.MarshalIndent(run, "", "  ")
	data = append(data, '\n')
	if err := os.WriteFile(filepath.Join(out, "run.json"), data, 0o644); err != nil {
		return err
	}
	for i, r := range results {
		name := fmt.Sprintf("package-%03d", i+1)
		dir := filepath.Join(out, name)
		if err := os.MkdirAll(filepath.Join(dir, "compatibility", "xccdf-1.2"), 0o755); err != nil {
			return err
		}
		inventory := InventoryReport{Format: "scap-ng-tools/schema-first-go-converter/inventory/1", SourcePath: r.SourcePath, SourceSHA256: r.SourceSHA256, Status: r.Status, Reason: r.Reason, Records: r.Records}
		for _, benchmark := range r.Benchmarks {
			inventory.Benchmarks = append(inventory.Benchmarks, BenchmarkSummary{ID: benchmark.ID, Version: benchmark.Version, VersionValue: benchmark.VersionValue, Titles: benchmark.Titles, Statuses: benchmark.Statuses, RuleCount: len(benchmark.Rules), GroupCount: len(benchmark.Groups), ProfileCount: len(benchmark.Profiles), ValueCount: len(benchmark.Values)})
		}
		if len(r.Sidecars) > 0 {
			inventory.XMLSHA256 = r.Sidecars[0].XMLSHA256
			inventory.XMLMembers = r.Sidecars[0].XMLMembers
			inventory.SourceDocument = r.Sidecars[0].SourceDocument
		}
		d, _ := json.MarshalIndent(inventory, "", "  ")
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
