package source

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"io"
	"io/fs"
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
	node   *Node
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
		out = append(out, Attribute{Name: a.Name.Local, Namespace: a.Name.Space, Value: a.Value})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Namespace != out[j].Namespace {
			return out[i].Namespace < out[j].Namespace
		}
		return out[i].Name < out[j].Name
	})
	return out
}

func ParsePath(path string) (Package, error) { return ParsePathWithSources(path, "") }

func ParsePathWithSources(path, sourceRoot string) (Package, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Package{}, err
	}
	sum := sha256.Sum256(data)
	if strings.EqualFold(filepath.Ext(path), ".zip") {
		return parseZip(path, data, sum, sourceRoot)
	}
	p, err := parseXML(path, data, sum, filepath.Base(path))
	if err != nil {
		return Package{}, err
	}
	p, err = loadReferencedComponents(p, sourceRoot, nil)
	if err != nil {
		return Package{}, err
	}
	return loadExternalCPEComponents(p, sourceRoot)
}
func parseZip(path string, data []byte, sum [32]byte, sourceRoot string) (Package, error) {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return Package{}, fmt.Errorf("open ZIP: %w", err)
	}
	members := []string{}
	memberData := map[string][]byte{}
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
			memberData[f.Name] = b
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
	return loadReferencedComponents(p, sourceRoot, memberData)
}
func parseXML(path string, data []byte, sum [32]byte, name string) (Package, error) {
	dec := xml.NewDecoder(bytes.NewReader(data))
	stack := []*element{}
	nodeStack := []*Node{}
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
	var currentCheckSystem string
	var currentCheckSelector string
	var currentProfileSelectID string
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
			node := &Node{Name: t.Name.Local, Namespace: t.Name.Space, Attributes: attrList(t.Attr)}
			if len(nodeStack) > 0 {
				nodeStack[len(nodeStack)-1].Children = append(nodeStack[len(nodeStack)-1].Children, node)
			} else {
				out.SourceDocument = DocumentInfo{XMLName: t.Name.Local, Namespace: t.Name.Space, Attributes: attrList(t.Attr)}
				out.SourceTree = node
			}
			e.node = node
			stack = append(stack, e)
			nodeStack = append(nodeStack, node)
			if id := attr(t.Attr, "id"); id != "" {
				out.SourceEntities = append(out.SourceEntities, SourceEntity{XMLName: t.Name.Local, Namespace: t.Name.Space, ID: id, Version: attr(t.Attr, "version"), SourcePath: name})
			}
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
				currentText = &Text{Language: attr(t.Attr, "lang")}
				if e.parent != nil {
					currentTextTarget = e.parent.name
				} else {
					currentTextTarget = ""
				}
			case "check":
				if currentRule != nil {
					currentCheckSystem = attr(t.Attr, "system")
					currentCheckSelector = attr(t.Attr, "selector")
				}
			case "check-content-ref":
				if currentRule != nil {
					currentCheck = &CheckRef{System: currentCheckSystem, Selector: currentCheckSelector, Name: attr(t.Attr, "name"), Href: attr(t.Attr, "href"), IDRef: attr(t.Attr, "idref")}
				}
			case "requires":
				if currentRule != nil && attr(t.Attr, "idref") != "" {
					currentRule.Requires = append(currentRule.Requires, attr(t.Attr, "idref"))
				} else if currentGroup != nil && attr(t.Attr, "idref") != "" {
					currentGroup.Requires = append(currentGroup.Requires, attr(t.Attr, "idref"))
				}
			case "conflicts":
				if currentRule != nil && attr(t.Attr, "idref") != "" {
					currentRule.Conflicts = append(currentRule.Conflicts, attr(t.Attr, "idref"))
				} else if currentGroup != nil && attr(t.Attr, "idref") != "" {
					currentGroup.Conflicts = append(currentGroup.Conflicts, attr(t.Attr, "idref"))
				}
			case "select":
				if currentProfile != nil {
					currentProfileSelectID = attr(t.Attr, "idref")
					if attr(t.Attr, "selected") != "false" && currentProfileSelectID != "" {
						currentProfile.SelectedRuleIDs = append(currentProfile.SelectedRuleIDs, currentProfileSelectID)
					}
				}
			}
		case xml.CharData:
			if len(stack) > 0 {
				stack[len(stack)-1].text.Write([]byte(t))
				if len(nodeStack) > 0 {
					nodeStack[len(nodeStack)-1].Text += string(t)
				}
				if currentText != nil {
					currentText.Value += string(t)
				}
			}
		case xml.EndElement:
			name := local(t.Name.Local)
			switch name {
			case "version":
				// XCCDF Rule version is an element, distinct from the optional
				// Rule @version attribute. Only capture a direct Rule child; a
				// nested element inside description/check-content is unrelated.
				if currentRule != nil && len(nodeStack) >= 2 {
					parent := nodeStack[len(nodeStack)-2].Name
					if parent == "Rule" || strings.HasSuffix(parent, ":Rule") {
						currentRule.VersionValue = nodeText(nodeStack[len(nodeStack)-1])
					}
				}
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
			case "check":
				currentCheckSystem = ""
				currentCheckSelector = ""
			case "select":
				currentProfileSelectID = ""
			case "Rule":
				if currentRule != nil && currentBenchmark != nil {
					if len(nodeStack) > 0 {
						currentRule.SourceTree = nodeStack[len(nodeStack)-1]
					}
					for i := range out.SourceEntities {
						entity := &out.SourceEntities[i]
						if entity.XMLName == "Rule" && entity.ID == currentRule.ID {
							entity.VersionValue = currentRule.VersionValue
						}
					}
					currentBenchmark.Rules = append(currentBenchmark.Rules, *currentRule)
					if currentGroup != nil {
						currentGroup.RuleIDs = append(currentGroup.RuleIDs, currentRule.ID)
					}
				}
				currentRule = nil
			case "Group":
				if currentGroup != nil && currentBenchmark != nil {
					if len(nodeStack) > 0 {
						currentGroup.SourceTree = nodeStack[len(nodeStack)-1]
					}
					currentBenchmark.Groups = append(currentBenchmark.Groups, *currentGroup)
				}
				currentGroup = nil
			case "Profile":
				if currentProfile != nil && currentBenchmark != nil {
					if len(nodeStack) > 0 {
						currentProfile.SourceTree = nodeStack[len(nodeStack)-1]
					}
					currentBenchmark.Profiles = append(currentBenchmark.Profiles, *currentProfile)
				}
				currentProfile = nil
			case "Value":
				if currentValue != nil && currentBenchmark != nil {
					if len(nodeStack) > 0 {
						currentValue.SourceTree = nodeStack[len(nodeStack)-1]
					}
					currentBenchmark.Values = append(currentBenchmark.Values, *currentValue)
				}
				currentValue = nil
			case "Benchmark":
				if currentBenchmark != nil {
					if len(nodeStack) > 0 {
						currentBenchmark.SourceTree = nodeStack[len(nodeStack)-1]
						extractBenchmarkMetadata(currentBenchmark, currentBenchmark.SourceTree)
					}
					normalizeBenchmark(currentBenchmark)
					out.Benchmarks = append(out.Benchmarks, *currentBenchmark)
				}
				currentBenchmark = nil
			}
			stack = stack[:len(stack)-1]
			nodeStack = nodeStack[:len(nodeStack)-1]
		}
	}
	if len(out.Benchmarks) == 0 {
		if isOVALDefinitionsDocument(out.SourceDocument) {
			return out, nil
		}
		return Package{}, fmt.Errorf("%s contains no XCCDF Benchmark", name)
	}
	return out, nil
}

func isOVALDefinitionsDocument(document DocumentInfo) bool {
	name := strings.ToLower(document.XMLName)
	namespace := strings.ToLower(document.Namespace)
	return (name == "oval_definitions" || strings.HasSuffix(name, ":oval_definitions")) && strings.Contains(namespace, "oval")
}
func normalizeBenchmark(b *Benchmark) {
	// Preserve source ordering. XCCDF profile and group ordering is source data,
	// not an implementation detail that may be alphabetized away.
}

func nodeText(n *Node) string {
	if n == nil {
		return ""
	}
	return strings.Join(strings.Fields(n.Text), " ")
}
func nodeAttr(n *Node, name string) string {
	if n == nil {
		return ""
	}
	for _, a := range n.Attributes {
		if a.Name == name {
			return a.Value
		}
	}
	return ""
}
func childrenNamed(n *Node, name string) []*Node {
	var out []*Node
	if n == nil {
		return out
	}
	for _, c := range n.Children {
		if c.Name == name {
			out = append(out, c)
		}
	}
	return out
}

func extractBenchmarkMetadata(b *Benchmark, n *Node) {
	if n == nil {
		return
	}
	for _, c := range n.Children {
		switch c.Name {
		case "version":
			b.VersionValue = nodeText(c)
		case "status":
			b.Statuses = append(b.Statuses, Status{Value: nodeText(c), Date: nodeAttr(c, "date"), Attributes: c.Attributes})
		case "metadata":
			b.Metadata = append(b.Metadata, c)
		case "front-matter":
			b.FrontMatter = append(b.FrontMatter, c)
		case "rear-matter":
			b.RearMatter = append(b.RearMatter, c)
		case "notice":
			b.Notices = append(b.Notices, c)
		case "reference":
			b.References = append(b.References, c)
		case "platform":
			b.Platforms = append(b.Platforms, c)
		}
	}
}

func parseRawNode(data []byte) (*Node, []SourceEntity, DocumentInfo, error) {
	dec := xml.NewDecoder(bytes.NewReader(data))
	var stack []*Node
	var root *Node
	var entities []SourceEntity
	var document DocumentInfo
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, nil, DocumentInfo{}, err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			n := &Node{Name: t.Name.Local, Namespace: t.Name.Space, Attributes: attrList(t.Attr)}
			if len(stack) == 0 {
				root = n
				document = DocumentInfo{XMLName: t.Name.Local, Namespace: t.Name.Space, Attributes: attrList(t.Attr)}
			} else {
				stack[len(stack)-1].Children = append(stack[len(stack)-1].Children, n)
			}
			if id := attr(t.Attr, "id"); id != "" {
				entities = append(entities, SourceEntity{XMLName: t.Name.Local, Namespace: t.Name.Space, ID: id})
			}
			stack = append(stack, n)
		case xml.CharData:
			if len(stack) > 0 {
				stack[len(stack)-1].Text += string(t)
			}
		case xml.EndElement:
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
		}
	}
	if root == nil {
		return nil, nil, DocumentInfo{}, fmt.Errorf("external XML has no root element")
	}
	return root, entities, document, nil
}

// embeddedComponentID returns the ID of a component embedded in the primary
// data stream whose source filename corresponds to href.  The source format
// does not require component IDs to equal filenames, so matching is limited
// to component entities and a suffix match; no arbitrary source entity is
// treated as the requested component.
func embeddedComponentID(p Package, href string) string {
	href = strings.TrimSpace(href)
	if i := strings.IndexByte(href, '#'); i >= 0 {
		href = href[i+1:]
	}
	href = filepath.Base(href)
	if href == "" || href == "." {
		return ""
	}
	for _, entity := range p.SourceEntities {
		if entity.XMLName != "component" {
			continue
		}
		if entity.ID == href || strings.HasSuffix(entity.ID, href) {
			return entity.ID
		}
	}
	return ""
}

// loadExternalCPEComponents resolves CPE dictionaries that are supplied as
// sibling source files but are not named by an XCCDF check-content-ref.  XCCDF
// platform references are semantic references to the CPE dictionary; requiring
// the dictionary to be named as an executable check would incorrectly turn a
// valid platform into an unresolved applicability hold.  Only CPE namespace
// documents are admitted, so an ordinary source-root OVAL/OCIL file is never
// imported merely because it happens to be present.
func loadExternalCPEComponents(p Package, sourceRoot string) (Package, error) {
	if sourceRoot == "" || p.SourceTree == nil || p.SourceDocument.XMLName != "Benchmark" {
		return p, nil
	}
	already := map[string]bool{}
	for _, component := range p.SourceComponents {
		already[filepath.Base(component.Path)] = true
	}
	var paths []string
	err := filepath.WalkDir(sourceRoot, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() || !strings.EqualFold(filepath.Ext(path), ".xml") {
			return nil
		}
		if !already[filepath.Base(path)] {
			paths = append(paths, path)
		}
		return nil
	})
	if err != nil {
		return p, err
	}
	sort.Strings(paths)
	type candidate struct {
		path     string
		data     []byte
		root     *Node
		entities []SourceEntity
		document DocumentInfo
	}
	candidates := make([]candidate, 0, len(paths))
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			return p, fmt.Errorf("read CPE source component %s: %w", path, err)
		}
		root, entities, document, err := parseRawNode(data)
		if err != nil {
			return p, fmt.Errorf("parse source component %s: %w", path, err)
		}
		candidates = append(candidates, candidate{path: path, data: data, root: root, entities: entities, document: document})
	}
	cpeReferences := map[string]bool{}
	for _, item := range candidates {
		if !isCPEComponent(item.document.Namespace, item.root) {
			continue
		}
		sum := sha256.Sum256(item.data)
		for i := range item.entities {
			item.entities[i].SourcePath = item.path
		}
		p.SourceEntities = append(p.SourceEntities, item.entities...)
		p.SourceTree.Children = append(p.SourceTree.Children, item.root)
		p.SourceComponents = append(p.SourceComponents, SourceComponent{Path: item.path, SHA256: hex.EncodeToString(sum[:]), Present: true, XMLName: item.document.XMLName})
		p.XMLMembers = append(p.XMLMembers, item.path)
		already[filepath.Base(item.path)] = true
		collectCPECheckHrefs(item.root, cpeReferences)
	}
	// CPE dictionary checks point to OVAL definitions that XCCDF does not
	// repeat as check-content-ref entries. Load only those exact sibling files;
	// importing unrelated OVAL documents would create identity collisions.
	for _, item := range candidates {
		base := filepath.Base(item.path)
		if already[base] || !cpeReferences[base] {
			continue
		}
		sum := sha256.Sum256(item.data)
		for i := range item.entities {
			item.entities[i].SourcePath = item.path
		}
		p.SourceEntities = append(p.SourceEntities, item.entities...)
		p.SourceTree.Children = append(p.SourceTree.Children, item.root)
		p.SourceComponents = append(p.SourceComponents, SourceComponent{Path: item.path, SHA256: hex.EncodeToString(sum[:]), Present: true, XMLName: item.document.XMLName})
		p.XMLMembers = append(p.XMLMembers, item.path)
		already[base] = true
	}
	return p, nil
}

func collectCPECheckHrefs(root *Node, refs map[string]bool) {
	if root == nil {
		return
	}
	if strings.EqualFold(root.Name, "check") {
		if href := strings.TrimSpace(AttributeValue(root, "href")); href != "" {
			refs[filepath.Base(href)] = true
		}
	}
	for _, child := range root.Children {
		collectCPECheckHrefs(child, refs)
	}
}

func isCPEComponent(namespace string, root *Node) bool {
	if root == nil {
		return false
	}
	if strings.Contains(strings.ToLower(namespace), "cpe.mitre.org") {
		return true
	}
	return strings.Contains(strings.ToLower(root.Namespace), "cpe.mitre.org")
}

func loadReferencedComponents(p Package, sourceRoot string, zipMembers map[string][]byte) (Package, error) {
	if p.SourceTree == nil {
		return p, nil
	}
	seen := map[string]bool{}
	for _, benchmark := range p.Benchmarks {
		for _, rule := range benchmark.Rules {
			for _, check := range rule.CheckRefs {
				href := filepath.Base(strings.TrimSpace(check.Href))
				if href == "." || href == "" {
					continue
				}
				if seen[href] {
					continue
				}
				seen[href] = true
				var data []byte
				var path string
				for name, candidate := range zipMembers {
					if filepath.Base(name) == href {
						data = candidate
						path = name
						break
					}
				}
				if data == nil && sourceRoot != "" {
					path = filepath.Join(sourceRoot, href)
					data, _ = os.ReadFile(path)
				}
				if data == nil {
					// A SCAP data stream commonly embeds the referenced OVAL,
					// OCIL, CPE, and XCCDF components in the same XML document.
					// The check-content-ref href is then a filename while the
					// embedded component is addressed by an ID with a producer
					// specific prefix (often "..._comp_").  Do not report an
					// embedded component as missing merely because it is not a
					// separate filesystem member.
					if componentID := embeddedComponentID(p, href); componentID != "" {
						p.SourceComponents = append(p.SourceComponents, SourceComponent{
							Path: href, Present: true, Embedded: true, XMLName: "component",
						})
						continue
					}
					p.SourceComponents = append(p.SourceComponents, SourceComponent{Path: href, Present: false})
					continue
				}
				root, entities, _, err := parseRawNode(data)
				if err != nil {
					return Package{}, fmt.Errorf("parse source component %s: %w", href, err)
				}
				for i := range entities {
					entities[i].SourcePath = path
				}
				p.SourceEntities = append(p.SourceEntities, entities...)
				p.SourceTree.Children = append(p.SourceTree.Children, root)
				sum := sha256.Sum256(data)
				p.SourceComponents = append(p.SourceComponents, SourceComponent{Path: path, SHA256: hex.EncodeToString(sum[:]), Present: true, XMLName: root.Name})
				p.XMLMembers = append(p.XMLMembers, path)
			}
		}
	}
	sort.Strings(p.XMLMembers)
	return p, nil
}
