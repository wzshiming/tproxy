package redirect

import "testing"

func TestNewRejectsInvalidBypassRoute(t *testing.T) {
	if _, err := New([]string{"8.8.8.8; invalid"}); err == nil {
		t.Fatal("New should reject an invalid bypass route")
	}
}
