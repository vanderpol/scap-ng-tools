// scapng-normalize performs a deliberately narrow native-document pass.
// It validates every native JSON/YAML document against the pinned 0.4.1
// schema and emits deterministic bytes in the same format. It does not repair
// semantics, reorder arrays, resolve holds, or participate in editor save operations.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/vanderpol/scap-ng-tools/internal/profile"
	nativevalidate "github.com/vanderpol/scap-ng-tools/internal/validate"
	"gopkg.in/yaml.v3"
)

type job struct {
	index int
	path  string
	rel   string
	kind  string
}

type fileResult struct {
	job         job
	inputHash   string
	outputHash  string
	inputBytes  int
	outputBytes int
	changed     bool
	err         error
}

type report struct {
	Format      string           `json:"format"`
	Status      string           `json:"status"`
	Mode        string           `json:"mode"`
	InputRoot   string           `json:"input_root"`
	OutputRoot  string           `json:"output_root,omitempty"`
	Profile     profile.Identity `json:"profile"`
	Workers     int              `json:"workers"`
	Documents   int              `json:"documents"`
	Validated   int              `json:"validated"`
	Changed     int              `json:"changed"`
	InputBytes  int64            `json:"input_bytes"`
	OutputBytes int64            `json:"output_bytes"`
	DurationMS  int64            `json:"duration_ms"`
	Errors      []string         `json:"errors,omitempty"`
	Files       []fileReceipt    `json:"files,omitempty"`
}

type fileReceipt struct {
	Path         string `json:"path"`
	Kind         string `json:"kind"`
	InputSHA256  string `json:"input_sha256"`
	OutputSHA256 string `json:"output_sha256"`
	InputBytes   int    `json:"input_bytes"`
	OutputBytes  int    `json:"output_bytes"`
	Changed      bool   `json:"changed"`
}

func main() {
	input := flag.String("input", "", "native JSON file or converter output directory")
	schemaRoot := flag.String("schema-root", "", "exact canonical SCAP-NG schema directory")
	pin := flag.String("pin-file", "canonical-schema-pin.json", "canonical profile pin")
	output := flag.String("output", "", "new normalized output directory; requires --write")
	reportPath := flag.String("report", "", "optional JSON report path")
	workers := flag.Int("workers", runtime.GOMAXPROCS(0), "maximum concurrent document workers")
	write := flag.Bool("write", false, "publish normalized documents to a new output directory")
	flag.Parse()
	if *input == "" || *schemaRoot == "" {
		fmt.Fprintln(os.Stderr, "--input and --schema-root are required")
		os.Exit(2)
	}
	if *write && *output == "" {
		fmt.Fprintln(os.Stderr, "--output is required with --write")
		os.Exit(2)
	}
	if !*write && *output != "" {
		fmt.Fprintln(os.Stderr, "--output requires --write; check mode never writes")
		os.Exit(2)
	}
	if *workers < 1 {
		*workers = 1
	}
	pinAbs, err := filepath.Abs(*pin)
	if err != nil {
		fatal(err)
	}
	prof, err := profile.Load(*schemaRoot, pinAbs)
	if err != nil {
		fatal(fmt.Errorf("profile error: %w", err))
	}
	validator, err := nativevalidate.LoadNative(prof.Root)
	if err != nil {
		fatal(fmt.Errorf("schema validator error: %w", err))
	}
	root, jobs, err := discover(*input)
	if err != nil {
		fatal(err)
	}
	if len(jobs) == 0 {
		fatal(fmt.Errorf("no native JSON documents found under %s", *input))
	}
	started := time.Now()
	staging := ""
	if *write {
		if _, err := os.Stat(*output); err == nil {
			fatal(fmt.Errorf("refusing to overwrite existing output directory %s", *output))
		} else if !os.IsNotExist(err) {
			fatal(err)
		}
		parent := filepath.Dir(*output)
		if err := os.MkdirAll(parent, 0o755); err != nil {
			fatal(err)
		}
		staging, err = os.MkdirTemp(parent, ".scapng-normalize-")
		if err != nil {
			fatal(err)
		}
	}
	results := normalizeJobs(jobs, validator, *workers, staging)
	var errorsOut []string
	for _, item := range results {
		if item.err != nil {
			errorsOut = append(errorsOut, fmt.Sprintf("%s: %v", item.job.rel, item.err))
		}
	}
	if len(errorsOut) > 0 {
		if staging != "" {
			_ = os.RemoveAll(staging)
		}
		reportValue := makeReport(root, *output, prof, *workers, *write, results, errorsOut, time.Since(started))
		writeReport(*reportPath, reportValue)
		fatal(fmt.Errorf("normalization failed for %d document(s): %s", len(errorsOut), strings.Join(errorsOut, "; ")))
	}
	if staging != "" {
		if err := os.Rename(staging, *output); err != nil {
			_ = os.RemoveAll(staging)
			fatal(fmt.Errorf("publish normalized output: %w", err))
		}
	}
	reportValue := makeReport(root, *output, prof, *workers, *write, results, nil, time.Since(started))
	writeReport(*reportPath, reportValue)
	data, _ := json.MarshalIndent(reportValue, "", "  ")
	fmt.Println(string(data))
}

func discover(input string) (string, []job, error) {
	st, err := os.Stat(input)
	if err != nil {
		return "", nil, err
	}
	if !st.IsDir() {
		kind, err := kindForPath(input)
		if err != nil {
			return "", nil, err
		}
		return filepath.Dir(input), []job{{index: 0, path: input, rel: filepath.Base(input), kind: kind}}, nil
	}
	var paths []string
	err = filepath.WalkDir(input, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			return nil
		}
		ext := strings.ToLower(filepath.Ext(path))
		if (ext != ".json" && ext != ".yaml" && ext != ".yml") || !hasNativeSegment(path) {
			return nil
		}
		paths = append(paths, path)
		return nil
	})
	if err != nil {
		return "", nil, err
	}
	sort.Strings(paths)
	jobs := make([]job, 0, len(paths))
	for i, path := range paths {
		kind, err := kindForPath(path)
		if err != nil {
			return "", nil, err
		}
		rel, err := filepath.Rel(input, path)
		if err != nil {
			return "", nil, err
		}
		jobs = append(jobs, job{index: i, path: path, rel: filepath.ToSlash(rel), kind: kind})
	}
	return input, jobs, nil
}

func hasNativeSegment(path string) bool {
	for _, part := range strings.Split(filepath.ToSlash(path), "/") {
		if part == "native" {
			return true
		}
	}
	return false
}

func kindForPath(path string) (string, error) {
	name := strings.ToLower(strings.TrimSuffix(filepath.Base(path), filepath.Ext(path)))
	switch {
	case strings.HasPrefix(name, "assessment-"):
		return "assessment", nil
	case strings.HasPrefix(name, "manual-assessment-"):
		return "assessment", nil
	case strings.HasPrefix(name, "applicability-assessment-"):
		// Applicability Assessment documents are assessments whose stable
		// filename shares the applicability prefix with catalog documents.
		return "assessment", nil
	case strings.HasPrefix(name, "rule-"):
		return "rule", nil
	case strings.HasPrefix(name, "benchmark-"):
		return "benchmark", nil
	case strings.HasPrefix(name, "applicability-"):
		return "applicability", nil
	default:
		return "", fmt.Errorf("cannot infer native schema kind from %s", path)
	}
}

func normalizeJobs(jobs []job, validator *nativevalidate.NativeValidator, workers int, staging string) []fileResult {
	if workers > len(jobs) {
		workers = len(jobs)
	}
	results := make([]fileResult, len(jobs))
	indices := make(chan int)
	var group sync.WaitGroup
	for i := 0; i < workers; i++ {
		group.Add(1)
		go func() {
			defer group.Done()
			for index := range indices {
				results[index] = normalizeOne(jobs[index], validator, staging)
			}
		}()
	}
	for i := range jobs {
		indices <- i
	}
	close(indices)
	group.Wait()
	return results
}

func normalizeOne(item job, validator *nativevalidate.NativeValidator, staging string) fileResult {
	result := fileResult{job: item}
	raw, err := os.ReadFile(item.path)
	if err != nil {
		result.err = err
		return result
	}
	result.inputBytes = len(raw)
	result.inputHash = hashBytes(raw)
	document, err := parseNativeDocument(raw, item.path)
	if err != nil {
		result.err = err
		return result
	}
	if err := validator.ValidateKind(item.kind, document); err != nil {
		result.err = fmt.Errorf("schema validation: %w", err)
		return result
	}
	canonical, err := marshalNativeDocument(document, item.path)
	if err != nil {
		result.err = err
		return result
	}
	result.outputBytes = len(canonical)
	result.outputHash = hashBytes(canonical)
	result.changed = string(raw) != string(canonical)
	if staging != "" {
		target := filepath.Join(staging, filepath.FromSlash(item.rel))
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			result.err = err
			return result
		}
		if err := os.WriteFile(target, canonical, 0o644); err != nil {
			result.err = err
			return result
		}
	}
	return result
}

func parseNativeDocument(raw []byte, path string) (map[string]any, error) {
	var value any
	ext := strings.ToLower(filepath.Ext(path))
	if ext == ".json" {
		if err := decodeJSONNumbers(raw, &value); err != nil {
			return nil, fmt.Errorf("parse JSON: %w", err)
		}
	} else {
		var yamlValue any
		if err := yaml.Unmarshal(raw, &yamlValue); err != nil {
			return nil, fmt.Errorf("parse YAML: %w", err)
		}
		var err error
		value, err = normalizeYAMLValue(yamlValue)
		if err != nil {
			return nil, fmt.Errorf("normalize YAML data model: %w", err)
		}
	}
	jsonData, err := json.Marshal(value)
	if err != nil {
		return nil, fmt.Errorf("convert native document to JSON data model: %w", err)
	}
	var document map[string]any
	var decoded any
	if err := decodeJSONNumbers(jsonData, &decoded); err != nil {
		return nil, fmt.Errorf("native document data model: %w", err)
	}
	var ok bool
	if document, ok = decoded.(map[string]any); !ok {
		return nil, fmt.Errorf("native document must be a mapping")
	}
	return document, nil
}

func marshalNativeDocument(document map[string]any, path string) ([]byte, error) {
	if strings.ToLower(filepath.Ext(path)) == ".json" {
		data, err := json.MarshalIndent(document, "", "  ")
		if err != nil {
			return nil, fmt.Errorf("canonical JSON: %w", err)
		}
		return append(data, '\n'), nil
	}
	jsonData, err := json.Marshal(document)
	if err != nil {
		return nil, fmt.Errorf("canonical YAML JSON model: %w", err)
	}
	var jsonValue any
	if err := json.Unmarshal(jsonData, &jsonValue); err != nil {
		return nil, fmt.Errorf("canonical YAML data model: %w", err)
	}
	data, err := yaml.Marshal(jsonValue)
	if err != nil {
		return nil, fmt.Errorf("canonical YAML: %w", err)
	}
	if len(data) == 0 || data[len(data)-1] != '\n' {
		data = append(data, '\n')
	}
	return data, nil
}

// decodeJSONNumbers uses json.Number so integers above 2^53 are not first
// represented as float64. It also rejects duplicate object keys instead of
// silently accepting the last value, which would make normalization a repair.
func decodeJSONNumbers(raw []byte, target *any) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	value, err := decodeJSONValue(decoder)
	if err != nil {
		return err
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		if err == nil {
			return fmt.Errorf("multiple JSON values")
		}
		return err
	}
	*target = value
	return nil
}

func decodeJSONValue(decoder *json.Decoder) (any, error) {
	token, err := decoder.Token()
	if err != nil {
		return nil, err
	}
	switch delimiter := token.(type) {
	case json.Delim:
		switch delimiter {
		case '{':
			object := map[string]any{}
			seen := map[string]struct{}{}
			for decoder.More() {
				keyToken, err := decoder.Token()
				if err != nil {
					return nil, err
				}
				key, ok := keyToken.(string)
				if !ok {
					return nil, fmt.Errorf("JSON object key has type %T", keyToken)
				}
				if _, exists := seen[key]; exists {
					return nil, fmt.Errorf("duplicate JSON object key %q", key)
				}
				seen[key] = struct{}{}
				value, err := decodeJSONValue(decoder)
				if err != nil {
					return nil, err
				}
				object[key] = value
			}
			closing, err := decoder.Token()
			if err != nil || closing != json.Delim('}') {
				if err != nil {
					return nil, err
				}
				return nil, fmt.Errorf("JSON object did not close")
			}
			return object, nil
		case '[':
			array := []any{}
			for decoder.More() {
				value, err := decodeJSONValue(decoder)
				if err != nil {
					return nil, err
				}
				array = append(array, value)
			}
			closing, err := decoder.Token()
			if err != nil || closing != json.Delim(']') {
				if err != nil {
					return nil, err
				}
				return nil, fmt.Errorf("JSON array did not close")
			}
			return array, nil
		default:
			return nil, fmt.Errorf("unexpected JSON delimiter %q", delimiter)
		}
	default:
		return token, nil
	}
}

func normalizeYAMLValue(value any) (any, error) {
	switch typed := value.(type) {
	case map[string]any:
		out := make(map[string]any, len(typed))
		for key, item := range typed {
			normalized, err := normalizeYAMLValue(item)
			if err != nil {
				return nil, err
			}
			out[key] = normalized
		}
		return out, nil
	case map[any]any:
		out := make(map[string]any, len(typed))
		for key, item := range typed {
			stringKey, ok := key.(string)
			if !ok {
				return nil, fmt.Errorf("mapping key %v has non-string type %T", key, key)
			}
			normalized, err := normalizeYAMLValue(item)
			if err != nil {
				return nil, err
			}
			out[stringKey] = normalized
		}
		return out, nil
	case []any:
		out := make([]any, len(typed))
		for i, item := range typed {
			normalized, err := normalizeYAMLValue(item)
			if err != nil {
				return nil, err
			}
			out[i] = normalized
		}
		return out, nil
	default:
		// Do not coerce YAML integers to float64. yaml.v3 already preserves
		// signed/unsigned integer values in native integer types; retaining
		// them avoids the same precision loss as JSON UseNumber.
		return value, nil
	}
}

func makeReport(root, output string, prof profile.Loaded, workers int, write bool, results []fileResult, errorsOut []string, duration time.Duration) report {
	value := report{Format: "scap-ng-tools/schema-first-go-normalizer/1", Status: "checked", Mode: "check", InputRoot: root, Profile: prof.Identity, Workers: workers, Documents: len(results), Errors: errorsOut, DurationMS: duration.Milliseconds()}
	if write {
		value.Status, value.Mode, value.OutputRoot = "written", "write", output
	}
	for _, item := range results {
		if item.err != nil {
			continue
		}
		value.Validated++
		if item.changed {
			value.Changed++
		}
		value.InputBytes += int64(item.inputBytes)
		value.OutputBytes += int64(item.outputBytes)
		value.Files = append(value.Files, fileReceipt{Path: item.job.rel, Kind: item.job.kind, InputSHA256: item.inputHash, OutputSHA256: item.outputHash, InputBytes: item.inputBytes, OutputBytes: item.outputBytes, Changed: item.changed})
	}
	return value
}

func hashBytes(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func writeReport(path string, value report) {
	if path == "" {
		return
	}
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		fatal(err)
	}
	if err := os.WriteFile(path, append(data, '\n'), 0o644); err != nil {
		fatal(err)
	}
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, err)
	os.Exit(1)
}
