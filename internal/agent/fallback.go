package agent

import (
	"context"
	"errors"
	"fmt"

	"github.com/Chain-Risk/chainrisk-lens/internal/investigation"
)

// FallbackInvestigator runs a primary investigator (typically a local
// fine-tuned specialist) and escalates to a fallback investigator only when the
// primary fails or returns a result that fails evidence validation.
// Caller context cancellation is never retried against the fallback.
type FallbackInvestigator struct {
	primary  investigation.Investigator
	fallback investigation.Investigator
}

// NewFallback creates a hybrid primary -> fallback investigator.
func NewFallback(primary, fallback investigation.Investigator) (*FallbackInvestigator, error) {
	if primary == nil {
		return nil, errors.New("primary investigator is nil")
	}
	if fallback == nil {
		return nil, errors.New("fallback investigator is nil")
	}
	return &FallbackInvestigator{primary: primary, fallback: fallback}, nil
}

// Investigate executes the primary investigator and escalates to fallback on
// runtime or evidence-validation failure.
func (f *FallbackInvestigator) Investigate(ctx context.Context, request investigation.Request, evidence investigation.Evidence) (investigation.Result, error) {
	if f == nil || f.primary == nil || f.fallback == nil {
		return investigation.Result{}, errors.New("fallback investigator is not configured")
	}
	if ctx == nil {
		return investigation.Result{}, errors.New("investigation context is nil")
	}
	if err := ctx.Err(); err != nil {
		return investigation.Result{}, err
	}

	result, primaryErr := f.primary.Investigate(ctx, request, evidence)
	if primaryErr == nil {
		valErr := result.Validate(evidence)
		if valErr == nil {
			return result, nil
		}
		primaryErr = fmt.Errorf("validate primary result: %w", valErr)
	}
	if err := ctx.Err(); err != nil {
		return investigation.Result{}, err
	}

	fbResult, fbErr := f.fallback.Investigate(ctx, request, evidence)
	if fbErr != nil {
		return investigation.Result{}, fmt.Errorf("primary failed (%w); fallback failed (%w)", primaryErr, fbErr)
	}
	if valErr := fbResult.Validate(evidence); valErr != nil {
		return investigation.Result{}, fmt.Errorf("primary failed (%w); fallback validation failed (%w)", primaryErr, valErr)
	}
	return fbResult, nil
}
