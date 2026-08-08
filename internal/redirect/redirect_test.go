package redirect

import "testing"

func TestNewRejectsInvalidBypassRoute(t *testing.T) {
	if _, err := New([]string{"8.8.8.8; invalid"}); err == nil {
		t.Fatal("New should reject an invalid bypass route")
	}
}

// TestRedirectValidatesArguments checks that the arguments are validated
// before they reach the rules of the platform.
func TestRedirectValidatesArguments(t *testing.T) {
	r, err := New(nil)
	if err != nil {
		t.Skipf("skipping, no redirector on this machine: %v", err)
	}
	if err := r.Redirect(0, 0, ""); err == nil {
		t.Fatal("Redirect should reject an invalid proxy port")
	}
}
