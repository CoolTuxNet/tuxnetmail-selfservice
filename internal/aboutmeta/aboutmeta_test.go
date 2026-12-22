package aboutmeta

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestContainerfileProvidesAllAboutMetadata(t *testing.T) {
	cfBytes, err := os.ReadFile("../../Containerfile")
	if err != nil {
		t.Fatalf("read Containerfile: %v", err)
	}
	args := ParseContainerfileArgs(string(cfBytes))

	required := append([]string{"VERSION", "LICENSE_SPDX"}, Keys...)
	for _, key := range required {
		if strings.TrimSpace(args[key]) == "" {
			t.Fatalf("Containerfile missing required ARG %s", key)
		}
	}

	tplBytes, err := os.ReadFile("../../internal/web/templates/static/about.json")
	if err != nil {
		t.Fatalf("read static/about.json: %v", err)
	}

	rendered, err := Render(tplBytes, args)
	if err != nil {
		t.Fatalf("Render(about.json) failed: %v", err)
	}
	if strings.Contains(string(rendered), "${") {
		t.Fatalf("rendered about.json still contains unresolved placeholder: %s", string(rendered))
	}

	var got AboutJSON
	if err := json.Unmarshal(rendered, &got); err != nil {
		t.Fatalf("unmarshal rendered about.json: %v", err)
	}
	if got.Program != args["PROGRAM"] {
		t.Fatalf("program = %q, want %q", got.Program, args["PROGRAM"])
	}
	if got.Description["de"] != args["DESCRIPTION_DE"] {
		t.Fatalf("description.de = %q, want %q", got.Description["de"], args["DESCRIPTION_DE"])
	}
	if got.Description["en"] != args["DESCRIPTION_EN"] {
		t.Fatalf("description.en = %q, want %q", got.Description["en"], args["DESCRIPTION_EN"])
	}
	if got.Author != args["AUTHOR"] {
		t.Fatalf("author = %q, want %q", got.Author, args["AUTHOR"])
	}
	if got.Contact != args["CONTACT"] {
		t.Fatalf("contact = %q, want %q", got.Contact, args["CONTACT"])
	}
	if got.Repository != args["REPOSITORY"] {
		t.Fatalf("repository = %q, want %q", got.Repository, args["REPOSITORY"])
	}
	if got.GitHub != args["GITHUB"] {
		t.Fatalf("github = %q, want %q", got.GitHub, args["GITHUB"])
	}
	if got.License != args["LICENSE"] {
		t.Fatalf("license = %q, want %q", got.License, args["LICENSE"])
	}

	// Re-rendering already populated JSON must be idempotent.
	renderedAgain, err := Render(rendered, args)
	if err != nil {
		t.Fatalf("idempotent Render failed: %v", err)
	}
	if string(renderedAgain) != string(rendered) {
		t.Fatalf("expected idempotent Render output:\ngot:\n%s\nwant:\n%s", renderedAgain, rendered)
	}
}

func TestRenderEscapesJSONAndRejectsMissingPlaceholders(t *testing.T) {
	tpl := []byte(`{
  "program": "${PROGRAM}",
  "description": {
    "de": "${DESCRIPTION_DE}",
    "en": "${DESCRIPTION_EN}"
  },
  "author": "${AUTHOR}",
  "contact": "${CONTACT}",
  "repository": "${REPOSITORY}",
  "github": "${GITHUB}",
  "license": "${LICENSE}"
}`)

	values := map[string]string{
		"PROGRAM":        `Test "Portal" & Co.`,
		"DESCRIPTION_DE": `Beschreibung mit „Anführungszeichen“ & <Tag>`,
		"DESCRIPTION_EN": `Description with "quotes" & \backslash`,
		"AUTHOR":         "Alex Example",
		"CONTACT":        "dev@example.net",
		"REPOSITORY":     "https://git.example.net/repo",
		"GITHUB":         "https://github.com/example/repo",
		"LICENSE":        "GPL-3.0-or-later",
	}

	out, err := Render(tpl, values)
	if err != nil {
		t.Fatalf("Render failed: %v", err)
	}
	if strings.Contains(string(out), `\u0026`) || strings.Contains(string(out), `\u003c`) {
		t.Fatalf("expected unescaped HTML chars in JSON output, got: %s", string(out))
	}

	var parsed AboutJSON
	if err := json.Unmarshal(out, &parsed); err != nil {
		t.Fatalf("rendered JSON is invalid: %v", err)
	}
	if parsed.Program != values["PROGRAM"] || parsed.Description["en"] != values["DESCRIPTION_EN"] {
		t.Fatalf("round-trip mismatch: %+v", parsed)
	}

	delete(values, "AUTHOR")
	if _, err := Render(tpl, values); err == nil {
		t.Fatal("expected error when placeholder value AUTHOR is missing")
	}
}
