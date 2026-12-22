package main

import (
	"flag"
	"fmt"
	"os"
	"strings"

	"tuxnet-mail/internal/aboutmeta"
)

func main() {
	containerfilePath := flag.String("containerfile", "Containerfile", "path to Containerfile for default ARG values")
	inPath := flag.String("in", "internal/web/templates/static/about.json", "input about.json template path")
	outPath := flag.String("out", "internal/web/templates/static/about.json", "output about.json path")
	flag.Parse()

	values := make(map[string]string)
	if *containerfilePath != "" {
		if rawCF, err := os.ReadFile(*containerfilePath); err == nil {
			for k, v := range aboutmeta.ParseContainerfileArgs(string(rawCF)) {
				values[k] = v
			}
		} else if !os.IsNotExist(err) {
			fmt.Fprintf(os.Stderr, "gen-about: read %s: %v\n", *containerfilePath, err)
			os.Exit(1)
		}
	}

	// Build-time ARG/environment values override Containerfile defaults.
	for _, key := range aboutmeta.Keys {
		if envVal := strings.TrimSpace(os.Getenv(key)); envVal != "" {
			values[key] = envVal
		}
	}

	templateBytes, err := os.ReadFile(*inPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "gen-about: read %s: %v\n", *inPath, err)
		os.Exit(1)
	}

	rendered, err := aboutmeta.Render(templateBytes, values)
	if err != nil {
		fmt.Fprintf(os.Stderr, "gen-about: %v\n", err)
		os.Exit(1)
	}

	if err := os.WriteFile(*outPath, rendered, 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "gen-about: write %s: %v\n", *outPath, err)
		os.Exit(1)
	}
}
