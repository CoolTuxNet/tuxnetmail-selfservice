package aboutmeta

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// Keys lists all Containerfile ARG keys used to populate static/about.json.
var Keys = []string{
	"PROGRAM",
	"DESCRIPTION_DE",
	"DESCRIPTION_EN",
	"AUTHOR",
	"CONTACT",
	"REPOSITORY",
	"GITHUB",
	"LICENSE",
}

// AboutJSON represents the schema of internal/web/templates/static/about.json.
type AboutJSON struct {
	Program     string            `json:"program"`
	Description map[string]string `json:"description"`
	Author      string            `json:"author"`
	Contact     string            `json:"contact"`
	Repository  string            `json:"repository"`
	GitHub      string            `json:"github"`
	License     string            `json:"license"`
}

var placeholderRE = regexp.MustCompile(`\$\{([A-Z0-9_]+)\}`)

// ParseContainerfileArgs extracts key/value pairs from `ARG KEY="VALUE"` or
// `ARG KEY=VALUE` declarations in a Containerfile. Stage re-declarations
// without `=` (e.g. `ARG VERSION`) are ignored.
func ParseContainerfileArgs(content string) map[string]string {
	args := make(map[string]string)
	normalized := strings.ReplaceAll(content, "\r\n", "\n")
	for _, rawLine := range strings.Split(normalized, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if len(line) <= 4 || !strings.EqualFold(line[:4], "ARG ") {
			continue
		}
		decl := strings.TrimSpace(line[4:])
		key, rawVal, ok := strings.Cut(decl, "=")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		if key == "" {
			continue
		}
		if _, exists := args[key]; exists {
			continue
		}
		val := strings.TrimSpace(rawVal)
		if len(val) >= 2 && val[0] == '"' && val[len(val)-1] == '"' {
			if unquoted, err := strconv.Unquote(val); err == nil {
				val = unquoted
			} else {
				val = val[1 : len(val)-1]
			}
		} else if len(val) >= 2 && val[0] == '\'' && val[len(val)-1] == '\'' {
			val = val[1 : len(val)-1]
		}
		args[key] = val
	}
	return args
}

// Render parses an about.json template, substitutes any ${KEY} placeholders
// from values, validates that all required fields are populated, and returns
// formatted UTF-8 JSON with a trailing newline.
func Render(templateBytes []byte, values map[string]string) ([]byte, error) {
	var doc AboutJSON
	if err := json.Unmarshal(templateBytes, &doc); err != nil {
		return nil, fmt.Errorf("parse about.json template: %w", err)
	}

	var err error
	if doc.Program, err = expandField("program", doc.Program, values); err != nil {
		return nil, err
	}
	if len(doc.Description) == 0 {
		return nil, fmt.Errorf("about.json description map must not be empty")
	}
	expandedDesc := make(map[string]string, len(doc.Description))
	for lang, text := range doc.Description {
		expanded, expErr := expandField("description."+lang, text, values)
		if expErr != nil {
			return nil, expErr
		}
		expandedDesc[lang] = expanded
	}
	if strings.TrimSpace(expandedDesc["de"]) == "" || strings.TrimSpace(expandedDesc["en"]) == "" {
		return nil, fmt.Errorf("about.json must define non-empty description.de and description.en")
	}
	doc.Description = expandedDesc

	if doc.Author, err = expandField("author", doc.Author, values); err != nil {
		return nil, err
	}
	if doc.Contact, err = expandField("contact", doc.Contact, values); err != nil {
		return nil, err
	}
	if doc.Repository, err = expandField("repository", doc.Repository, values); err != nil {
		return nil, err
	}
	if doc.GitHub, err = expandField("github", doc.GitHub, values); err != nil {
		return nil, err
	}
	if doc.License, err = expandField("license", doc.License, values); err != nil {
		return nil, err
	}

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(doc); err != nil {
		return nil, fmt.Errorf("encode about.json: %w", err)
	}
	return buf.Bytes(), nil
}

func expandField(fieldName, input string, values map[string]string) (string, error) {
	matches := placeholderRE.FindAllStringSubmatchIndex(input, -1)
	if len(matches) == 0 {
		trimmed := strings.TrimSpace(input)
		if trimmed == "" {
			return "", fmt.Errorf("about.json field %q must not be empty", fieldName)
		}
		if strings.Contains(trimmed, "${") {
			return "", fmt.Errorf("about.json field %q contains malformed placeholder %q", fieldName, trimmed)
		}
		return trimmed, nil
	}

	var b strings.Builder
	last := 0
	for _, m := range matches {
		b.WriteString(input[last:m[0]])
		key := input[m[2]:m[3]]
		val := strings.TrimSpace(values[key])
		if val == "" {
			return "", fmt.Errorf("missing value for placeholder ${%s} in field %q", key, fieldName)
		}
		b.WriteString(val)
		last = m[1]
	}
	b.WriteString(input[last:])

	result := strings.TrimSpace(b.String())
	if result == "" {
		return "", fmt.Errorf("about.json field %q resolved to empty string", fieldName)
	}
	if strings.Contains(result, "${") {
		return "", fmt.Errorf("about.json field %q still contains unresolved placeholder", fieldName)
	}
	return result, nil
}
