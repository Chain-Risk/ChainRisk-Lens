package agent

import (
	"strings"
	"testing"
)

func TestDecodeResultRejectsDuplicateKeysAndOversizedResponse(t *testing.T) {
	dup := `{"summary":"a","summary":"b","findings":[],"uncertainty":[],"nextSteps":[]}`
	if _, err := decodeResult(dup); err == nil || !strings.Contains(err.Error(), "duplicate JSON key") {
		t.Fatalf("expected duplicate JSON key error, got %v", err)
	}

	huge := strings.Repeat("a", maxModelResponseBytes+1)
	if _, err := decodeResult(huge); err == nil || !strings.Contains(err.Error(), "exceeds max") {
		t.Fatalf("expected oversized response error, got %v", err)
	}
}
