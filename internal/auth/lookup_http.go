package auth

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/golang-jwt/jwt/v5"
	corev1 "k8s.io/api/core/v1"

	"github.com/kdex-tech/host-manager/internal/utils"
)

const (
	HTTPLookupSecretType = "http-lookup-auth"

	defaultHTTPLookupTimeout = 2 * time.Second
	minSharedSecretBytes     = 32

	// maxAuthHookResponseBytes bounds the response of an auth hook (the HTTP
	// lookup's credential check and claim resolution, and an event hook),
	// read into memory. Their timeouts bound time, not bytes. A response is
	// a decision and a subject's claims, a few KiB even with a long group
	// list, and those claims end up in tokens and cookies far smaller; 1MiB
	// only refuses a broken or hostile endpoint.
	maxAuthHookResponseBytes = 1 << 20
)

type httpLookup struct {
	url string
	// resolveURL is the optional password-less subject->claims endpoint used by
	// ResolveClaims (kdex-tech/host-manager#138). Empty when the Secret omits
	// data.resolve-url — the token bridge then simply gets no fresh backend
	// claims (no regression). See resolve-entitlements in user-credential-check.
	resolveURL   string
	sharedSecret []byte
	timeout      time.Duration
	client       *http.Client
}

var _ Lookup = (*httpLookup)(nil)

type credentialCheckRequest struct {
	Subject  string `json:"subject"`
	Password string `json:"password"`
}

type credentialCheckResponse struct {
	OK       bool           `json:"ok"`
	Claims   map[string]any `json:"claims,omitempty"`
	Reason   string         `json:"reason,omitempty"`
	NextStep *string        `json:"next_step,omitempty"`
}

// NewHTTPLookup constructs a Lookup that POSTs credentials to an external HTTP
// endpoint identified by the Secret's data.url field, signing requests with
// HMAC-SHA256 using data.shared-secret as the key.
func NewHTTPLookup(secret corev1.Secret) (*httpLookup, error) {
	url := string(secret.Data["url"])
	if url == "" {
		return nil, errors.New("http-lookup-auth Secret missing required 'url' data field")
	}

	sharedSecret := secret.Data["shared-secret"]
	if len(sharedSecret) < minSharedSecretBytes {
		return nil, fmt.Errorf("http-lookup-auth Secret 'shared-secret' must be at least %d bytes (got %d)",
			minSharedSecretBytes, len(sharedSecret))
	}

	timeout := defaultHTTPLookupTimeout
	if raw := string(secret.Data["timeout-ms"]); raw != "" {
		ms, err := strconv.Atoi(raw)
		if err != nil {
			return nil, fmt.Errorf("http-lookup-auth Secret 'timeout-ms' is not a valid integer: %w", err)
		}
		timeout = time.Duration(ms) * time.Millisecond
	}

	return &httpLookup{
		url:          url,
		resolveURL:   string(secret.Data["resolve-url"]),
		sharedSecret: sharedSecret,
		timeout:      timeout,
		client:       &http.Client{Timeout: timeout},
	}, nil
}

type resolveClaimsResponse struct {
	Claims map[string]any `json:"claims,omitempty"`
}

// ResolveClaims performs a password-less, subject-only lookup of the subject's
// backend claims against resolveURL, signed with the same
// HMAC contract as FindInternal. Returns (nil, nil) when resolveURL is not
// configured, so a host without the endpoint wired simply gets no fresh backend
// claims. See kdex-tech/host-manager#138.
func (hl *httpLookup) ResolveClaims(subject string) (jwt.MapClaims, error) {
	return hl.resolveClaims(context.Background(), subject)
}

// resolveClaims is ResolveClaims for a caller that has a context.
//
// The Lookup interface's ResolveClaims takes no context and has three
// implementations and a dozen callers, so it keeps its signature; this is the
// same request with the caller's own context on it, for a caller whose request
// can be abandoned before the backend answers and should not leave a socket
// held open for the full timeout after it is.
func (hl *httpLookup) resolveClaims(ctx context.Context, subject string) (jwt.MapClaims, error) {
	if hl.resolveURL == "" || subject == "" {
		return nil, nil
	}

	body, err := json.Marshal(struct {
		Subject string `json:"subject"`
	}{Subject: subject})
	if err != nil {
		return nil, fmt.Errorf("httpLookup: marshal resolve request: %w", err)
	}

	ts := strconv.FormatInt(time.Now().UnixMilli(), 10)
	sig := computeSignature(hl.sharedSecret, ts, body)

	// The timeout bounds the request whether or not the caller's context has
	// a deadline of its own; the caller's cancellation ends it sooner.
	ctx, cancel := context.WithTimeout(ctx, hl.timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, hl.resolveURL, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("httpLookup: build resolve request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-K-CNAS-Lookup-Timestamp", ts)
	req.Header.Set("X-K-CNAS-Lookup-Signature", sig)

	resp, err := hl.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("httpLookup: resolve request: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("httpLookup: resolve returned status %d", resp.StatusCode)
	}

	var parsed resolveClaimsResponse
	if err := decodeAuthHookResponse(resp.Body, &parsed); err != nil {
		return nil, fmt.Errorf("httpLookup: decode resolve response: %w", err)
	}
	if len(parsed.Claims) == 0 {
		return nil, nil
	}
	return jwt.MapClaims(parsed.Claims), nil
}

func (hl *httpLookup) Type() string {
	return HTTP
}

func (hl *httpLookup) FindInternal(subject string, password string) (bool, jwt.MapClaims, error) {
	body, err := json.Marshal(credentialCheckRequest{Subject: subject, Password: password})
	if err != nil {
		return false, nil, fmt.Errorf("%w: httpLookup: marshal request: %w", ErrLookupUnavailable, err)
	}

	ts := strconv.FormatInt(time.Now().UnixMilli(), 10)
	sig := computeSignature(hl.sharedSecret, ts, body)

	ctx, cancel := context.WithTimeout(context.Background(), hl.timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, hl.url, bytes.NewReader(body))
	if err != nil {
		return false, nil, fmt.Errorf("%w: httpLookup: build request: %w", ErrLookupUnavailable, err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-K-CNAS-Lookup-Timestamp", ts)
	req.Header.Set("X-K-CNAS-Lookup-Signature", sig)

	resp, err := hl.client.Do(req)
	if err != nil {
		return false, nil, fmt.Errorf("%w: httpLookup: request: %w", ErrLookupUnavailable, err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return false, nil, fmt.Errorf("%w: httpLookup: server returned status %d", ErrLookupUnavailable, resp.StatusCode)
	}

	var parsed credentialCheckResponse
	if err := decodeAuthHookResponse(resp.Body, &parsed); err != nil {
		return false, nil, fmt.Errorf("%w: httpLookup: decode response: %w", ErrLookupUnavailable, err)
	}

	if !parsed.OK {
		reason := parsed.Reason
		if reason == "" {
			reason = "invalid_credentials"
		}
		return false, nil, fmt.Errorf("httpLookup: credential check failed: %s", reason)
	}

	claims := jwt.MapClaims(parsed.Claims)
	if claims == nil {
		claims = jwt.MapClaims{}
	}
	if parsed.NextStep != nil && *parsed.NextStep != "" {
		claims["next_step"] = *parsed.NextStep
	}
	return true, claims, nil
}

// decodeAuthHookResponse reads an auth hook's response body whole, bounded by
// maxAuthHookResponseBytes, and unmarshals it into v. Read whole, a body's
// transport error is never dropped with the bytes that came before it, and
// anything after its one JSON value is an error.
func decodeAuthHookResponse(body io.Reader, v any) error {
	data, err := utils.ReadAllLimited(body, maxAuthHookResponseBytes)
	if err != nil {
		return err
	}
	return json.Unmarshal(data, v)
}

// computeSignature returns hex(hmac-sha256(secret, timestamp + "." + body)).
// The format is mirrored by the credential-check function for verification.
func computeSignature(secret []byte, timestamp string, body []byte) string {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(timestamp))
	mac.Write([]byte("."))
	mac.Write(body)
	return hex.EncodeToString(mac.Sum(nil))
}
