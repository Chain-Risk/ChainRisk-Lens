package main

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"

	"github.com/Chain-Risk/chainrisk-lens/internal/agent"
	"github.com/Chain-Risk/chainrisk-lens/internal/investigation"
)

func TestSchemaFreezeV1(t *testing.T) {
	// Freeze analyze --format=json schemaVersion "v1" envelope & required keys.
	var analyzeBuf bytes.Buffer
	if err := run([]string{"analyze", fixtureSBOMPath(t), "--target", "library@2.3.4", "--format", "json"}, &analyzeBuf); err != nil {
		t.Fatalf("analyze json error = %v", err)
	}
	var analyzeMap map[string]any
	if err := json.Unmarshal(analyzeBuf.Bytes(), &analyzeMap); err != nil {
		t.Fatal(err)
	}
	if analyzeMap["schemaVersion"] != "v1" {
		t.Fatalf("analyze schemaVersion = %v, want v1", analyzeMap["schemaVersion"])
	}
	for _, key := range []string{"schemaVersion", "target", "impacts", "maxDepth", "cycle"} {
		if _, ok := analyzeMap[key]; !ok {
			t.Errorf("analyze JSON v1 missing required key %q", key)
		}
	}

	// Freeze investigate --format=json schemaVersion "v1" envelope & required keys.
	var invBuf bytes.Buffer
	fake := &fakeInvestigator{result: fakeInvestigationResult()}
	err := runWithProviderFactory(context.Background(), []string{
		"investigate", fixtureSBOMPath(t), "--target", "library@2.3.4", "--question", "Impact?", "--format", "json",
	}, &invBuf, func(agent.ProviderConfig, *agent.ProviderConfig) (investigation.Investigator, error) {
		return fake, nil
	})
	if err != nil {
		t.Fatalf("investigate json error = %v", err)
	}
	var invMap map[string]any
	if err := json.Unmarshal(invBuf.Bytes(), &invMap); err != nil {
		t.Fatal(err)
	}
	if invMap["schemaVersion"] != "v1" {
		t.Fatalf("investigate schemaVersion = %v, want v1", invMap["schemaVersion"])
	}
	for _, key := range []string{"schemaVersion", "question", "target", "summary", "findings", "uncertainty", "nextSteps"} {
		if _, ok := invMap[key]; !ok {
			t.Errorf("investigate JSON v1 missing required key %q", key)
		}
	}
}
