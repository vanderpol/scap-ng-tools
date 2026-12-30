// scapng-oval-self-assertion converts standalone OVAL 5.x source files through
// the schema-first Go lowering path. It is a conversion/RI qualification probe,
// not an XCCDF policy importer and it never fabricates expected results.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"sort"
	"strings"
	"sync"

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
	Format           string           `json:"format"`
	Tool             string           `json:"tool"`
	Profile          profile.Identity `json:"profile"`
	Input            string           `json:"input"`
	Workers          int              `json:"workers"`
	Files            int              `json:"files"`
	Definitions      int              `json:"definitions"`
	Converted        int              `json:"converted"`
	Held             int              `json:"held"`
	Status           string           `json:"status"`
	Runtime          string           `json:"runtime_qualification"`
	OVALSchemaRoot   string           `json:"oval_schema_root,omitempty"`
	OVALSchemaCommit string           `json:"oval_schema_commit,omitempty"`
	Results          []fileResult     `json:"results"`
	Build            map[string]any   `json:"build,omitempty"`
}

func main() {
	input := flag.String("input", "", "standalone OVAL XML file or directory")
	schemaRoot := flag.String("schema-root", "", "exact canonical SCAP-NG schema directory")
	pin := flag.String("pin-file", "canonical-schema-pin.json", "canonical profile pin")
	output := flag.String("output", "", "output directory")
	ovalSchemaRoot := flag.String("oval-schema-root", "", "exact pinned OVAL 5.12.3 checkout for source-schema defaults")
	workers := flag.Int("workers", runtime.GOMAXPROCS(0), "bounded concurrent source-file workers")
	version := flag.Bool("version", false, "print converter build provenance and exit")
	flag.Parse()
	if *version {
		printVersion()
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

	receipt := runReceipt{Format: "scap-ng-tools/oval-self-assertion-probe/2", Tool: "scapng-oval-self-assertion", Profile: prof.Identity, Input: *input, Workers: *workers, Files: len(paths), Results: results, Status: "prototype_oval_native_runtime_pending", Runtime: "not executed; RI evaluation and expected-result reconciliation are separate qualification gates", Build: buildIdentity()}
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

func buildIdentity() map[string]any {
	identity := map[string]any{
		"format":              "scap-ng-tools/converter-build/1",
		"tool":                "scapng-oval-self-assertion",
		"converter_interface": "scap-ng-convert-oval-self-assertion/1",
		"go_version":          runtime.Version(),
	}
	if info, ok := debug.ReadBuildInfo(); ok {
		identity["module"] = info.Main.Path
		settings := map[string]string{}
		for _, setting := range info.Settings {
			if setting.Key == "vcs" || setting.Key == "vcs.revision" || setting.Key == "vcs.time" || setting.Key == "vcs.modified" {
				settings[setting.Key] = setting.Value
			}
		}
		identity["build_settings"] = settings
	}
	if executable, err := os.Executable(); err == nil {
		identity["executable"] = executable
		if file, openErr := os.Open(executable); openErr == nil {
			hash := sha256.New()
			if _, copyErr := io.Copy(hash, file); copyErr == nil {
				identity["executable_sha256"] = hex.EncodeToString(hash.Sum(nil))
			}
			_ = file.Close()
		}
	}
	return identity
}

func printVersion() {
	identity := buildIdentity()
	identity["format"] = "scap-ng-tools/converter-version/1"
	data, err := json.Marshal(identity)
	if err != nil {
		fatal(err)
	}
	fmt.Println(string(data))
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, err)
	os.Exit(1)
}
