package sbx

import (
	"errors"
	"strings"
	"testing"
)

// A stored checkpoint of an unshaped team template (u<32hex>) is allowed through storedImportRefused and validated
// against the host's team template shape in ImportStored. A first-create golden (f<32hex>) stays refused unless
// configured under that name.
func TestAStoredTeamTemplateCheckpointImportPolicy(t *testing.T) {
	team := "u" + strings.Repeat("a", 32)
	if err := storedImportRefused(team, false); err != nil {
		t.Fatalf("team template: %v, want nil", err)
	}
	if err := storedImportRefused(team, true); err != nil {
		t.Fatalf("configured under team template name: %v", err)
	}
	first := "f" + strings.Repeat("b", 32)
	if err := storedImportRefused(first, false); !errors.Is(err, ErrTeamTemplateNotImported) {
		t.Fatalf("first-create template: %v, want ErrTeamTemplateNotImported", err)
	}
	if err := storedImportRefused(first, true); err != nil {
		t.Fatalf("configured under first-create name: %v", err)
	}
	if err := storedImportRefused("default", false); err != nil {
		t.Fatalf("configured template: %v", err)
	}
}
