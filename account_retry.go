package cloudsigma

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Account retry timing is distinct from target-specific bearer cookies. The
// marker cannot be an impersonation UUID and the fixed binding deliberately
// does not depend on credentials: server rate limits apply to the account even
// when its password changes. Callers hold the account lock around these calls.
const (
	accountRetryTarget = "\x00cloudsigma-account-retry-v1"
	acceptedOTPTarget  = "\x00cloudsigma-accepted-otp-v1:"
)

func accountRetryKey(key SessionKey) SessionKey {
	return SessionKey{
		Endpoint:              normalizedAuthEndpoint(key.Endpoint),
		Username:              strings.ToLower(strings.TrimSpace(key.Username)),
		Impersonate:           accountRetryTarget,
		CredentialFingerprint: "account-retry-v1",
	}
}

func legacyAccountRetryKey(key SessionKey) SessionKey {
	return SessionKey{
		Endpoint:              key.Endpoint,
		Username:              key.Username,
		Impersonate:           accountRetryTarget,
		CredentialFingerprint: "account-retry-v1",
	}
}

// loadRetryBounded is Load with RetryNotBefore at most maxRetryAfter ahead. A
// later deadline, persisted before that cap existed, is also rewritten: bounded
// in memory only, it would block every start until it passed. Callers hold the
// account lock.
func (s *FileSessionStore) loadRetryBounded(ctx context.Context, key SessionKey) (SessionRecord, error) {
	record, err := s.Load(ctx, key)
	bound := s.now().Add(maxRetryAfter)
	if !record.RetryNotBefore.After(bound) {
		return record, err
	}
	record.RetryNotBefore = bound
	if err != nil {
		record.Cookies = nil // Save refuses the expired cookies Load reported
	}
	if saveErr := s.Save(ctx, key, record); saveErr != nil {
		return SessionRecord{}, saveErr
	}
	return record, err
}

func (s *FileSessionStore) loadAccountRetry(ctx context.Context, key SessionKey) (time.Time, error) {
	canonicalKey := accountRetryKey(key)
	deadline, err := s.loadRetryDeadline(ctx, canonicalKey)
	if err != nil {
		return time.Time{}, err
	}
	legacyKey := legacyAccountRetryKey(key)
	if legacyKey.Endpoint == canonicalKey.Endpoint && legacyKey.Username == canonicalKey.Username {
		return deadline, nil
	}
	legacy, err := s.loadRetryDeadline(ctx, legacyKey)
	if err != nil {
		return time.Time{}, err
	}
	if legacy.After(deadline) {
		deadline = legacy
	}
	return deadline, nil
}

// loadRetryDeadline returns one entry's deadline, zero when there is none. A
// corrupt entry may have held any deadline up to the cap, so it is replaced by
// the longest one: login waits that out instead of failing until someone
// deletes the file.
func (s *FileSessionStore) loadRetryDeadline(ctx context.Context, key SessionKey) (time.Time, error) {
	record, err := s.loadRetryBounded(ctx, key)
	if errors.Is(err, ErrSessionCacheNotFound) {
		return time.Time{}, nil
	}
	if errors.Is(err, ErrSessionCacheCorrupt) {
		deadline := s.now().Add(maxRetryAfter)
		return deadline, s.Save(ctx, key, SessionRecord{RetryNotBefore: deadline})
	}
	return record.RetryNotBefore, err
}

func (s *FileSessionStore) saveAccountRetry(ctx context.Context, key SessionKey, deadline time.Time) error {
	if deadline.IsZero() {
		return nil
	}
	previous, err := s.loadAccountRetry(ctx, key)
	if err != nil {
		return err
	}
	if previous.After(deadline) {
		deadline = previous
	}
	return s.Save(ctx, accountRetryKey(key), SessionRecord{RetryNotBefore: deadline})
}

func acceptedOTPKey(key SessionKey, binding string) SessionKey {
	return SessionKey{
		Endpoint:              normalizedAuthEndpoint(key.Endpoint),
		Username:              strings.ToLower(strings.TrimSpace(key.Username)),
		Impersonate:           acceptedOTPTarget + binding,
		CredentialFingerprint: "accepted-otp-v1",
	}
}

func (s *FileSessionStore) loadAcceptedOTPStep(ctx context.Context, key SessionKey, binding string) (int64, bool, error) {
	record, err := s.Load(ctx, acceptedOTPKey(key, binding))
	if errors.Is(err, ErrSessionCacheNotFound) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	if record.OTPSecretBinding != binding {
		return 0, false, fmt.Errorf("%w: accepted OTP binding mismatch", ErrSessionCacheCorrupt)
	}
	return record.AcceptedOTPStep, true, nil
}

func (s *FileSessionStore) saveAcceptedOTPStep(ctx context.Context, key SessionKey, binding string, step int64) error {
	storeKey := acceptedOTPKey(key, binding)
	previous, ok, err := s.loadAcceptedOTPStep(ctx, key, binding)
	if err != nil {
		return err
	}
	if ok && previous > step {
		step = previous
	}
	return s.Save(ctx, storeKey, SessionRecord{
		AcceptedOTPStep:  step,
		OTPSecretBinding: binding,
	})
}
