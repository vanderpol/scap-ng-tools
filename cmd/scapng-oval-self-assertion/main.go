// scapng-oval-self-assertion converts standalone OVAL 5.x source files through
// the schema-first Go lowering path. It is a conversion/RI qualification probe,
// not an XCCDF policy importer and it never fabricates expected results.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"

	"github.com/vanderpol/scap-ng-tools/internal/buildinfo"
	"github.com/vanderpol/scap-ng-tools/internal/convert"
	"github.com/vanderpol/scap-ng-tools/internal/profile"
	"github.com/vanderpol/scap-ng-tools/internal/source"
)

type fileResult struct {
	Input       string   `json:"input"`
	SourceSHA   string   `json:"source_sha256,omitempty"`
	Status      string   `json:"status"`
	Definitions int      `json:"definitions"`
	Converted   int      `json:"converted"`
	Held        int      `json:"held"`
	Holds       []string `json:"holds,omitempty"`
	Error       string   `json:"error,omitempty"`
}

type runReceipt struct {
	Format           string               `json:"format"`
	Tool             string               `json:"tool"`
	Profile          profile.Identity     `json:"profile"`
	Input            string               `json:"input"`
	Workers          int                  `json:"workers"`
	Files            int                  `json:"files"`
	Definitions      int                  `json:"definitions"`
	Converted        int                  `json:"converted"`
	Held             int                  `json:"held"`
	Status           string               `json:"status"`
	Runtime          string               `json:"runtime_qualification"`
	OVALSchemaRoot   string               `json:"oval_schema_root,omitempty"`
	OVALSchemaCommit string               `json:"oval_schema_commit,omitempty"`
	Results          []fileResult         `json:"results"`
	BuildProvenance  buildinfo.Provenance `json:"build_provenance"`
}

type traceRule struct {
	NativeRule       string `json:"native_rule"`
	SourceRule       string `json:"source_rule"`
	SourceRuleSHA256 string `json:"source_rule_sha256"`
	Definition       string `json:"definition"`
	Assessment       string `json:"assessment"`
}

type traceTestBinding struct {
	SourceDefinition string   `json:"source_definition"`
	SourceTest       string   `json:"source_test"`
	NativeTest       string   `json:"native_test,omitempty"`
	NativeTests      []string `json:"native_tests"`
	SourceObject     string   `json:"source_object,omitempty"`
	SourceStates     []string `json:"source_states,omitempty"`
}

type traceConverter struct {
	TestBindings []traceTestBinding `json:"test_bindings"`
}

type sourceTrace struct {
	Format          string         `json:"format"`
	SourceMember    string         `json:"source_member"`
	SourceXMLSHA256 string         `json:"source_xml_sha256"`
	SourceBenchmark string         `json:"source_benchmark_component"`
	Rules           []traceRule    `json:"rules"`
	OmittedRules    []string       `json:"omitted_rules,omitempty"`
	ConverterTrace  traceConverter `json:"converter_trace"`
}

func main() {
	input := flag.String("input", "", "standalone OVAL XML file or directory")
	schemaRoot := flag.String("schema-root", "", "exact canonical SCAP-NG schema directory")
	pin := flag.String("pin-file", "canonical-schema-pin.json", "canonical profile pin")
	output := flag.String("output", "", "output directory")
	ovalSchemaRoot := flag.String("oval-schema-root", "", "exact pinned OVAL 5.12.3 checkout for source-schema defaults")
	workers := flag.Int("workers", runtime.GOMAXPROCS(0), "bounded concurrent source-file workers")
	showVersion := flag.Bool("version", false, "print converter and embedded build provenance")
	flag.Parse()
	if *showVersion {
		prov := buildinfo.Snapshot()
		fmt.Printf("scapng-oval-self-assertion source_commit=%s worktree_state=%s build_id=%s go=%s\n", prov.SourceCommit, prov.WorktreeState, prov.BuildID, prov.GoVersion)
		return
	}
	if *input == "" || *schemaRoot == "" || *output == "" {
		flag.Usage()
		fmt.Fprintln(os.Stderr, "--input, --schema-root, and --output are required")
		os.Exit(2)
	}
	paths, err := ovalInputs(*input)
	if err != nil {
		fatal(err)
	}
	prof, err := profile.Load(*schemaRoot, *pin)
	if err != nil {
		fatal(fmt.Errorf("profile error: %w", err))
	}
	var ovalDefaults *source.OVALSchemaDefaults
	if *ovalSchemaRoot != "" {
		if prof.Pin.OVALCommit == "" {
			fatal(fmt.Errorf("profile pin has no OVAL commit for --oval-schema-root"))
		}
		loaded, loadErr := source.LoadOVALSchemaDefaults(*ovalSchemaRoot, prof.Pin.OVALCommit)
		if loadErr != nil {
			fatal(fmt.Errorf("load pinned OVAL schema defaults: %w", loadErr))
		}
		ovalDefaults = &loaded
	}
	if *workers < 1 {
		*workers = 1
	}
	if *workers > len(paths) && len(paths) > 0 {
		*workers = len(paths)
	}
	if err := os.MkdirAll(*output, 0o755); err != nil {
		fatal(err)
	}

	results := make([]fileResult, len(paths))
	jobs := make(chan int)
	var wg sync.WaitGroup
	for i := 0; i < *workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for index := range jobs {
				results[index] = convertOne(paths[index], *output, prof, ovalDefaults)
			}
		}()
	}
	for i := range paths {
		jobs <- i
	}
	close(jobs)
	wg.Wait()

	receipt := runReceipt{Format: "scap-ng-tools/oval-self-assertion-probe/2", Tool: "scapng-oval-self-assertion", Profile: prof.Identity, Input: *input, Workers: *workers, Files: len(paths), Results: results, BuildProvenance: buildinfo.Snapshot(), Status: "prototype_oval_native_runtime_pending", Runtime: "not executed; RI evaluation and expected-result reconciliation are separate qualification gates"}
	if ovalDefaults != nil {
		receipt.OVALSchemaRoot = ovalDefaults.Root
		receipt.OVALSchemaCommit = ovalDefaults.GitCommit
	}
	for _, result := range results {
		receipt.Definitions += result.Definitions
		receipt.Converted += result.Converted
		receipt.Held += result.Held
	}
	data, err := json.MarshalIndent(receipt, "", "  ")
	if err != nil {
		fatal(err)
	}
	if err := os.WriteFile(filepath.Join(*output, "run.json"), append(data, '\n'), 0o644); err != nil {
		fatal(err)
	}
	fmt.Printf("OVAL native conversion probe complete: files=%d definitions=%d converted=%d held=%d output=%s\n", receipt.Files, receipt.Definitions, receipt.Converted, receipt.Held, *output)
}

func ovalInputs(root string) ([]string, error) {
	info, err := os.Stat(root)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		if strings.ToLower(filepath.Ext(root)) != ".xml" {
			return nil, fmt.Errorf("input must be an OVAL XML file or directory")
		}
		return []string{root}, nil
	}
	var paths []string
	err = filepath.WalkDir(root, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if !entry.IsDir() && strings.ToLower(filepath.Ext(path)) == ".xml" {
			paths = append(paths, path)
		}
		return nil
	})
	sort.Strings(paths)
	return paths, err
}

func convertOne(path, output string, prof profile.Loaded, ovalDefaults *source.OVALSchemaDefaults) fileResult {
	result := fileResult{Input: path, Status: "held"}
	pkg, err := source.ParsePathWithSources(path, "")
	if err != nil {
		result.Error = err.Error()
		return result
	}
	if !source.IsOVALDefinitions(pkg) {
		result.Error = "source is not standalone OVAL definitions"
		return result
	}
	converted, err := convert.ConvertStandaloneOVAL(pkg, prof, ovalDefaults)
	if err != nil {
		result.Error = err.Error()
		return result
	}
	result.SourceSHA = converted.SourceSHA256
	result.Status = converted.Status
	result.Definitions = converted.DefinitionCount
	result.Converted = converted.ConvertedCount
	result.Held = converted.HeldCount
	result.Holds = converted.Holds
	prefix := converted.SourceSHA256
	if len(prefix) > 16 {
		prefix = prefix[:16]
	}
	dir := filepath.Join(output, "sources", prefix, "native")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		result.Status = "held"
		result.Error = err.Error()
		return result
	}
	trace, err := buildSourceTrace(converted)
	if err != nil {
		result.Status = "held"
		result.Error = err.Error()
		return result
	}
	traceData, err := json.MarshalIndent(trace, "", "  ")
	if err != nil {
		result.Status = "held"
		result.Error = err.Error()
		return result
	}
	if err := os.WriteFile(filepath.Join(filepath.Dir(dir), "source-trace.json"), append(traceData, '\n'), 0o644); err != nil {
		result.Status = "held"
		result.Error = err.Error()
		return result
	}
	for _, document := range converted.Documents {
		name := strings.ReplaceAll(document.Kind, "/", "-") + "-" + document.DocumentSHA256 + ".json"
		data, err := json.MarshalIndent(document.Document, "", "  ")
		if err != nil {
			result.Status = "held"
			result.Error = err.Error()
			return result
		}
		if err := os.WriteFile(filepath.Join(dir, name), append(data, '\n'), 0o644); err != nil {
			result.Status = "held"
			result.Error = err.Error()
			return result
		}
	}
	return result
}

func buildSourceTrace(converted convert.StandaloneOVALResult) (sourceTrace, error) {
	trace := sourceTrace{
		Format:          "scap-ng-tools/oval-self-assertion-source-trace/1",
		SourceMember:    converted.SourcePath,
		SourceXMLSHA256: converted.SourceSHA256,
		SourceBenchmark: "windows",
	}
	assessments := make(map[string]string)
	for _, document := range converted.Documents {
		if document.Kind != "assessment" && document.Kind != "manual-assessment" {
			continue
		}
		value, ok := document.Document[document.Kind].(map[string]any)
		if !ok {
			// Native documents use the kind as their top-level key. Preserve a
			// precise failure rather than emitting a trace with a guessed ID.
			return sourceTrace{}, fmt.Errorf("source trace: %s document for %q lacks canonical payload", document.Kind, document.SourceRule)
		}
		id, ok := value["id"].(string)
		if !ok || id == "" {
			return sourceTrace{}, fmt.Errorf("source trace: %s document for %q lacks ID", document.Kind, document.SourceRule)
		}
		assessments[document.SourceRule] = id
	}
	seen := make(map[string]bool)
	for _, document := range converted.Documents {
		if document.Kind != "rule" {
			continue
		}
		value, ok := document.Document["rule"].(map[string]any)
		if !ok {
			return sourceTrace{}, fmt.Errorf("source trace: Rule document for %q lacks canonical payload", document.SourceRule)
		}
		nativeID, ok := value["id"].(string)
		sourceHash := converted.SourceRuleHashes[document.SourceRule]
		if !ok || nativeID == "" || document.SourceRule == "" || sourceHash == "" {
			return sourceTrace{}, fmt.Errorf("source trace: incomplete Rule identity for %q", document.SourceRule)
		}
		if seen[document.SourceRule] {
			continue
		}
		seen[document.SourceRule] = true
		trace.Rules = append(trace.Rules, traceRule{
			NativeRule:       nativeID,
			SourceRule:       document.SourceRule,
			SourceRuleSHA256: sourceHash,
			Definition:       document.SourceRule,
			Assessment:       assessments[document.SourceRule],
		})
	}
	if len(trace.Rules) == 0 {
		return sourceTrace{}, fmt.Errorf("source trace: converted output contains no Rule documents")
	}
	seenTests := make(map[string]bool)
	for _, binding := range converted.TestBindings {
		if binding.SourceTest == "" || len(binding.NativeTests) == 0 {
			return sourceTrace{}, fmt.Errorf("source trace: incomplete Test binding for %q", binding.SourceTest)
		}
		bindingKey := binding.SourceDefinition + "\x00" + binding.SourceTest
		if seenTests[bindingKey] {
			return sourceTrace{}, fmt.Errorf("source trace: duplicate source Test binding for %q", binding.SourceTest)
		}
		seenTests[bindingKey] = true
		trace.ConverterTrace.TestBindings = append(trace.ConverterTrace.TestBindings, traceTestBinding{
			SourceDefinition: binding.SourceDefinition,
			SourceTest:       binding.SourceTest,
			NativeTest:       binding.NativeTest,
			NativeTests:      append([]string(nil), binding.NativeTests...),
			SourceObject:     binding.SourceObject,
			SourceStates:     append([]string(nil), binding.SourceStates...),
		})
	}
	if len(trace.ConverterTrace.TestBindings) == 0 {
		return sourceTrace{}, fmt.Errorf("source trace: converted output contains no source Test bindings")
	}
	sort.Slice(trace.ConverterTrace.TestBindings, func(i, j int) bool {
		if trace.ConverterTrace.TestBindings[i].SourceDefinition != trace.ConverterTrace.TestBindings[j].SourceDefinition {
			return trace.ConverterTrace.TestBindings[i].SourceDefinition < trace.ConverterTrace.TestBindings[j].SourceDefinition
		}
		if trace.ConverterTrace.TestBindings[i].SourceTest != trace.ConverterTrace.TestBindings[j].SourceTest {
			return trace.ConverterTrace.TestBindings[i].SourceTest < trace.ConverterTrace.TestBindings[j].SourceTest
		}
		return trace.ConverterTrace.TestBindings[i].NativeTest < trace.ConverterTrace.TestBindings[j].NativeTest
	})
	for _, hold := range converted.Holds {
		trace.OmittedRules = append(trace.OmittedRules, hold)
	}
	sort.Slice(trace.Rules, func(i, j int) bool { return trace.Rules[i].SourceRule < trace.Rules[j].SourceRule })
	sort.Strings(trace.OmittedRules)
	return trace, nil
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, err)
	os.Exit(1)
}
