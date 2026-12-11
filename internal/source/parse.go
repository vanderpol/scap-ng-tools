package source

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

type element struct {
	name   string
	attrs  []Attribute
	text   strings.Builder
	parent *element
}

func local(name string) string {
	if i := strings.LastIndexByte(name, ':'); i >= 0 {
		return name[i+1:]
	}
	return name
}
func attr(attrs []xml.Attr, name string) string {
	for _, a := range attrs {
		if local(a.Name.Local) == name {
			return a.Value
		}
	}
	return ""
}
func directText(e *element) string { return strings.Join(strings.Fields(e.text.String()), " ") }
func attrList(attrs []xml.Attr) []Attribute {
	out := make([]Attribute, 0, len(attrs))
	for _, a := range attrs {
		out = append(out, Attribute{Name: a.Name.Local, Value: a.Value})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func ParsePath(path string) (Package, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Package{}, err
	}
	sum := sha256.Sum256(data)
	if strings.EqualFold(filepath.Ext(path), ".zip") {
		return parseZip(path, data, sum)
	}
	return parseXML(path, data, sum, filepath.Base(path))
}
func parseZip(path string, data []byte, sum [32]byte) (Package, error) {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return Package{}, fmt.Errorf("open ZIP: %w", err)
	}
	members := []string{}
	var xmlData []byte
	var xmlName string
	for _, f := range zr.File {
		if strings.HasSuffix(strings.ToLower(f.Name), ".xml") {
			members = append(members, f.Name)
			r, e := f.Open()
			if e != nil {
				return Package{}, e
			}
			b, e := io.ReadAll(r)
			r.Close()
			if e != nil {
				return Package{}, e
			}
			if xmlData == nil {
				xmlData = b
				xmlName = f.Name
			}
		}
	}
	sort.Strings(members)
	if xmlData == nil {
		return Package{}, fmt.Errorf("%s contains no XML source", path)
	}
	p, err := parseXML(path, xmlData, sum, xmlName)
	if err != nil {
		return Package{}, err
	}
	p.XMLMembers = members
	return p, nil
}
func parseXML(path string, data []byte, sum [32]byte, name string) (Package, error) {
	dec := xml.NewDecoder(bytes.NewReader(data))
	stack := []*element{}
	var out Package
	out.SourcePath = path
	out.SourceSHA256 = hex.EncodeToString(sum[:])
	xsum := sha256.Sum256(data)
	out.XMLSHA256 = hex.EncodeToString(xsum[:])
	var currentBenchmark *Benchmark
	var currentRule *Rule
	var currentGroup *Group
	var currentProfile *Profile
	var currentValue *Value
	var currentText *Text
	var currentTextTarget string
	var currentCheck *CheckRef
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return Package{}, fmt.Errorf("parse %s: %w", name, err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			e := &element{name: local(t.Name.Local), attrs: attrList(t.Attr)}
			if len(stack) > 0 {
				e.parent = stack[len(stack)-1]
			}
			stack = append(stack, e)
			switch e.name {
			case "Benchmark":
				currentBenchmark = &Benchmark{ID: attr(t.Attr, "id"), Version: attr(t.Attr, "version"), Style: attr(t.Attr, "style"), Resolved: attr(t.Attr, "resolved")}
			case "Rule":
				if currentBenchmark != nil {
					currentRule = &Rule{ID: attr(t.Attr, "id"), Version: attr(t.Attr, "version"), Role: attr(t.Attr, "role"), Severity: attr(t.Attr, "severity"), Weight: attr(t.Attr, "weight"), Selected: attr(t.Attr, "selected"), Attributes: attrList(t.Attr), SourcePath: name}
				}
			case "Group":
				if currentBenchmark != nil {
					currentGroup = &Group{ID: attr(t.Attr, "id"), Version: attr(t.Attr, "version")}
				}
			case "Profile":
				if currentBenchmark != nil {
					currentProfile = &Profile{ID: attr(t.Attr, "id"), Version: attr(t.Attr, "version")}
				}
			case "Value":
				if currentBenchmark != nil {
					currentValue = &Value{ID: attr(t.Attr, "id"), Version: attr(t.Attr, "version"), Type: attr(t.Attr, "type")}
				}
			case "title":
				currentText = &Text{Language: attr(t.Attr, "xml:lang")}
				if e.parent != nil {
					currentTextTarget = e.parent.name
				} else {
					currentTextTarget = ""
				}
			case "check-content-ref":
				if currentRule != nil {
					currentCheck = &CheckRef{System: attr(t.Attr, "system"), Name: attr(t.Attr, "name"), Href: attr(t.Attr, "href"), IDRef: attr(t.Attr, "idref")}
				}
			}
		case xml.CharData:
			if len(stack) > 0 {
				stack[len(stack)-1].text.Write([]byte(t))
				if currentText != nil {
					currentText.Value += string(t)
				}
			}
		case xml.EndElement:
			name := local(t.Name.Local)
			switch name {
			case "title":
				if currentText != nil {
					currentText.Value = strings.Join(strings.Fields(currentText.Value), " ")
					switch currentTextTarget {
					case "Rule":
						if currentRule != nil {
							currentRule.Titles = append(currentRule.Titles, *currentText)
						}
					case "Benchmark":
						if currentBenchmark != nil {
							currentBenchmark.Titles = append(currentBenchmark.Titles, *currentText)
						}
					case "Group":
						if currentGroup != nil {
							currentGroup.Title = currentText.Value
						}
					case "Profile":
						if currentProfile != nil {
							currentProfile.Title = currentText.Value
						}
					case "Value":
						if currentValue != nil {
							currentValue.Title = currentText.Value
						}
					}
				}
				currentText = nil
				currentTextTarget = ""
			case "check-content-ref":
				if currentCheck != nil && currentRule != nil {
					currentRule.CheckRefs = append(currentRule.CheckRefs, *currentCheck)
				}
				currentCheck = nil
			case "Rule":
				if currentRule != nil && currentBenchmark != nil {
					currentBenchmark.Rules = append(currentBenchmark.Rules, *currentRule)
				}
				currentRule = nil
			case "Group":
				if currentGroup != nil && currentBenchmark != nil {
					currentBenchmark.Groups = append(currentBenchmark.Groups, *currentGroup)
				}
				currentGroup = nil
			case "Profile":
				if currentProfile != nil && currentBenchmark != nil {
					currentBenchmark.Profiles = append(currentBenchmark.Profiles, *currentProfile)
				}
				currentProfile = nil
			case "Value":
				if currentValue != nil && currentBenchmark != nil {
					currentBenchmark.Values = append(currentBenchmark.Values, *currentValue)
				}
				currentValue = nil
			case "Benchmark":
				if currentBenchmark != nil {
					normalizeBenchmark(currentBenchmark)
					out.Benchmarks = append(out.Benchmarks, *currentBenchmark)
				}
				currentBenchmark = nil
			}
			stack = stack[:len(stack)-1]
		}
	}
	if len(out.Benchmarks) == 0 {
		return Package{}, fmt.Errorf("%s contains no XCCDF Benchmark", name)
	}
	return out, nil
}
func normalizeBenchmark(b *Benchmark) {
	sort.Slice(b.Rules, func(i, j int) bool { return b.Rules[i].ID < b.Rules[j].ID })
	sort.Slice(b.Groups, func(i, j int) bool { return b.Groups[i].ID < b.Groups[j].ID })
	sort.Slice(b.Profiles, func(i, j int) bool { return b.Profiles[i].ID < b.Profiles[j].ID })
	sort.Slice(b.Values, func(i, j int) bool { return b.Values[i].ID < b.Values[j].ID })
	for i := range b.Rules {
		sort.Slice(b.Rules[i].CheckRefs, func(a, c int) bool { return b.Rules[i].CheckRefs[a].IDRef < b.Rules[i].CheckRefs[c].IDRef })
	}
}
