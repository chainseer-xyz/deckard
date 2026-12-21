// Package brutjs imports the Secrets CSV exported by a BrutJS report.
package brutjs

import (
	"bytes"
	"crypto/sha256"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/chainseer-xyz/deckard/internal/ingest"
	"github.com/chainseer-xyz/deckard/internal/model"
)

const Tool = "brutjs"

// Parse treats every column as sensitive, including detector names and URLs.
// The original export stays local. The record number lets an operator find it.
func Parse(data []byte, opts ingest.ParseOptions) ([]ingest.Finding, error) {
	r := csv.NewReader(bytes.NewReader(data))
	header, err := r.Read()
	if err != nil || !slices.Equal(header, []string{"severity", "type", "url", "value"}) {
		return nil, errors.New("expected a BrutJS Secrets CSV with severity,type,url,value")
	}
	seen := make(map[[32]byte]bool)
	var findings []ingest.Finding
	for record := 2; ; record++ {
		row, err := r.Read()
		if err == io.EOF {
			return findings, nil
		}
		if err != nil || slices.ContainsFunc(row, func(s string) bool {
			return strings.TrimSpace(s) == "" || strings.ContainsRune(s, 0)
		}) {
			return nil, fmt.Errorf("invalid BrutJS CSV record %d", record)
		}
		// Severity and export order can change between reports.
		key := sha256.Sum256([]byte(strings.Join(row[1:], "\x00")))
		if seen[key] {
			continue
		}
		if len(findings) >= ingest.MaxFindings {
			return nil, errors.New("BrutJS report exceeds the finding limit")
		}
		seen[key] = true
		findings = append(findings, ingest.Finding{
			Key:         fmt.Sprintf("%x", key),
			Asset:       ingest.Asset{Kind: model.KindCloudResource, Key: opts.Scope},
			Title:       "Possible secret in client-side JavaScript",
			Description: fmt.Sprintf("Review record %d in the original BrutJS Secrets CSV (header is record 1). The match is unverified.", record),
			Severity:    model.SeverityMedium,
			Remediation: "If the value is confidential, rotate it and remove it from the client build.",
			Tags:        ingest.Tags(Tool, "secret"),
			Evidence:    map[string]any{"csv_record": record},
		})
	}
}
