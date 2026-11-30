package alertmanager

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/chainseer-xyz/deckard/internal/config"
	"github.com/chainseer-xyz/deckard/internal/model"
)

func TestExcludeChecksOnlyFiltersAlertmanagerDelivery(t *testing.T) {
	for _, tc := range []struct {
		name, setting string
		onlyExcluded  bool
		want          int
	}{
		{"default", "", false, 8},
		{"exclude exact check", "exclude_checks: [ext.kubescape]", false, 6},
		{"everything excluded", "exclude_checks: [ext.kubescape]", true, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			receiver := newMock(t, nil)
			path := filepath.Join(t.TempDir(), "deckard.yaml")
			if err := os.WriteFile(path, []byte(fmt.Sprintf("notify:\n  alertmanager:\n    urls: [%q]\n    %s\n", receiver.URL, tc.setting)), 0600); err != nil {
				t.Fatal(err)
			}
			cfg, err := config.Load(path, nil)
			if err != nil {
				t.Fatal(err)
			}
			n, _ := newNotifier(t, cfg.Notify.Alertmanager, nil)
			checks := []string{"ext.kubescape", "ext.tetragon", "tls.cert", "ext.kubescape.extra"}
			if tc.onlyExcluded {
				checks = checks[:1]
			}
			var open, resolved []model.Finding
			for _, check := range checks {
				open = append(open, finding(func(f *model.Finding) {
					f.Check = check
					f.Fingerprint = "open-" + check
					f.Severity = model.SeverityCritical
				}))
				resolved = append(resolved, finding(func(f *model.Finding) {
					f.Check = check
					f.Fingerprint = "resolved-" + check
					f.Status = model.StatusResolved
				}))
			}
			beforeOpen := append([]model.Finding(nil), open...)
			beforeResolved := append([]model.Finding(nil), resolved...)
			if err := n.Notify(context.Background(), open, resolved); err != nil {
				t.Fatal(err)
			}
			got := sentFingerprints(receiver)
			if len(got) != tc.want {
				t.Fatalf("delivered %d alerts, want %d: %v", len(got), tc.want, got)
			}
			if tc.setting != "" && (got["open-ext.kubescape"] || got["resolved-ext.kubescape"]) {
				t.Fatal("excluded check reached Alertmanager")
			}
			if !reflect.DeepEqual(open, beforeOpen) || !reflect.DeepEqual(resolved, beforeResolved) {
				t.Fatal("notification filtering modified findings owned by caller")
			}
			if tc.onlyExcluded && receiver.hits.Load() != 0 {
				t.Fatal("sent empty HTTP notification")
			}
		})
	}
}
