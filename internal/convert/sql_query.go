package convert

import (
	"fmt"
	"strings"
	"unicode"
)

// normalizeSQLRecordAliases rewrites SQL SELECT aliases to the lowercase,
// stable record-field spelling required by OVAL's Entity*FieldType. SQL
// Server accepts aliases containing spaces, camel-case and uppercase letters,
// while OVAL record names do not. This changes only result labels, not query
// predicates or returned values. Queries without a top-level SELECT/FROM or
// without aliases are left byte-for-byte unchanged.
//
// The scanner is deliberately lexical rather than regex-based: aliases inside
// SQL strings, comments, nested expressions and bracketed identifiers must not
// be rewritten. Unsupported/ambiguous alias collisions are held instead of
// silently producing two native record keys.
func normalizeSQLRecordAliases(query string) (string, error) {
	selectStart, fromStart := topLevelSelectFrom(query)
	if selectStart < 0 || fromStart < 0 || fromStart <= selectStart {
		return query, nil
	}
	listStart := selectStart + len("select")
	parts := splitTopLevelSelectList(query, listStart, fromStart)
	if len(parts) == 0 {
		return query, nil
	}
	used := map[string]struct{}{}
	replacements := make([]sqlAliasReplacement, 0, len(parts))
	for _, part := range parts {
		alias, ok := topLevelAlias(query, part.start, part.end)
		if !ok {
			continue
		}
		canonical := canonicalSQLRecordField(alias.value)
		if canonical == "" {
			return "", fmt.Errorf("SQL result alias %q cannot be represented as a lowercase record field", alias.value)
		}
		if _, exists := used[canonical]; exists {
			return "", fmt.Errorf("SQL result aliases collide after lowercase normalization: %q", canonical)
		}
		used[canonical] = struct{}{}
		if canonical == alias.value {
			continue
		}
		replacements = append(replacements, sqlAliasReplacement{start: alias.start, end: alias.end, text: quoteSQLAlias(canonical, alias.quote)})
	}
	if len(replacements) == 0 {
		return query, nil
	}
	for i := len(replacements) - 1; i >= 0; i-- {
		r := replacements[i]
		query = query[:r.start] + r.text + query[r.end:]
	}
	return query, nil
}

type sqlSelectPart struct{ start, end int }
type sqlAlias struct {
	value string
	start int
	end   int
	quote byte
}
type sqlAliasReplacement struct {
	start, end int
	text       string
}

func canonicalSQLRecordField(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	// Split acronym-to-word and lower-to-upper boundaries before converting
	// punctuation/whitespace to underscores (AuditName -> audit_name).
	var b strings.Builder
	runes := []rune(value)
	for i, r := range runes {
		if i > 0 && unicode.IsUpper(r) {
			prev := runes[i-1]
			var next rune
			if i+1 < len(runes) {
				next = runes[i+1]
			}
			if unicode.IsLower(prev) || unicode.IsDigit(prev) || (unicode.IsUpper(prev) && unicode.IsLower(next)) {
				b.WriteByte('_')
			}
		}
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' {
			b.WriteRune(unicode.ToLower(r))
		} else {
			b.WriteByte('_')
		}
	}
	return strings.Trim(b.String(), "_")
}

func quoteSQLAlias(value string, quote byte) string {
	switch quote {
	case '[', ']':
		return "[" + value + "]"
	case '\'', '"':
		return string(quote) + value + string(quote)
	default:
		return value
	}
}

func topLevelSelectFrom(query string) (selectStart, fromStart int) {
	selectStart, fromStart = -1, -1
	depth := 0
	for i := 0; i < len(query); {
		next, token, ok := sqlToken(query, i)
		if !ok {
			i = next
			continue
		}
		if token == "(" {
			depth++
		} else if token == ")" && depth > 0 {
			depth--
		} else if depth == 0 && strings.EqualFold(token, "select") && selectStart < 0 {
			selectStart = i
		} else if depth == 0 && selectStart >= 0 && strings.EqualFold(token, "from") {
			fromStart = i
			break
		}
		i = next
	}
	return selectStart, fromStart
}

func splitTopLevelSelectList(query string, start, end int) []sqlSelectPart {
	parts := make([]sqlSelectPart, 0, 4)
	partStart, depth := start, 0
	for i := start; i < end; {
		next, token, ok := sqlToken(query, i)
		if !ok {
			i = next
			continue
		}
		if token == "(" {
			depth++
		} else if token == ")" && depth > 0 {
			depth--
		} else if token == "," && depth == 0 {
			parts = append(parts, sqlSelectPart{start: partStart, end: i})
			partStart = next
		}
		i = next
	}
	if partStart < end {
		parts = append(parts, sqlSelectPart{start: partStart, end: end})
	}
	return parts
}

func topLevelAlias(query string, start, end int) (sqlAlias, bool) {
	depth, found := 0, sqlAlias{}
	for i := start; i < end; {
		next, token, ok := sqlToken(query, i)
		if !ok {
			i = next
			continue
		}
		if token == "(" {
			depth++
		} else if token == ")" && depth > 0 {
			depth--
		} else if depth == 0 && strings.EqualFold(token, "as") {
			j := next
			for j < end && unicode.IsSpace(rune(query[j])) {
				j++
			}
			if j >= end {
				return sqlAlias{}, false
			}
			alias := sqlAlias{start: j}
			switch query[j] {
			case '[', '\'', '"':
				alias.quote = query[j]
				close := query[j]
				if close == '[' {
					close = ']'
				}
				j++
				valueStart := j
				for j < end {
					if query[j] == close {
						if j+1 < end && query[j+1] == close && close != '[' {
							j += 2
							continue
						}
						alias.value = query[valueStart:j]
						alias.end = j + 1
						break
					}
					j++
				}
			default:
				valueStart := j
				for j < end && (unicode.IsLetter(rune(query[j])) || unicode.IsDigit(rune(query[j])) || strings.ContainsRune("_$#", rune(query[j]))) {
					j++
				}
				alias.value, alias.end = query[valueStart:j], j
			}
			if alias.end > alias.start && alias.value != "" {
				found = alias
			}
			i = next
			continue
		}
		i = next
	}
	return found, found.end > found.start
}

// sqlToken returns the next lexical token or delimiter. false means the
// scanner skipped whitespace/comments/quoted SQL text, which must not be
// interpreted as keywords or commas.
func sqlToken(query string, i int) (next int, token string, ok bool) {
	if i >= len(query) {
		return i, "", false
	}
	if unicode.IsSpace(rune(query[i])) {
		return i + 1, "", false
	}
	if query[i] == '-' && i+1 < len(query) && query[i+1] == '-' {
		j := i + 2
		for j < len(query) && query[j] != '\n' {
			j++
		}
		return j, "", false
	}
	if query[i] == '/' && i+1 < len(query) && query[i+1] == '*' {
		j := strings.Index(query[i+2:], "*/")
		if j < 0 {
			return len(query), "", false
		}
		return i + 2 + j + 2, "", false
	}
	if strings.ContainsRune("(),", rune(query[i])) {
		return i + 1, string(query[i]), true
	}
	if query[i] == '\'' || query[i] == '"' || query[i] == '[' {
		close := query[i]
		if close == '[' {
			close = ']'
		}
		j := i + 1
		for j < len(query) {
			if query[j] == close {
				if j+1 < len(query) && query[j+1] == close && close != '[' {
					j += 2
					continue
				}
				return j + 1, query[i : j+1], false
			}
			j++
		}
		return len(query), query[i:], false
	}
	if unicode.IsLetter(rune(query[i])) || query[i] == '_' {
		j := i + 1
		for j < len(query) && (unicode.IsLetter(rune(query[j])) || unicode.IsDigit(rune(query[j])) || query[j] == '_') {
			j++
		}
		return j, query[i:j], true
	}
	return i + 1, string(query[i]), true
}
