package version

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	// DefaultReleaseURL is the GitHub Releases API endpoint for the latest stable sshc release.
	DefaultReleaseURL = "https://api.github.com/repos/bestony/sshc/releases/latest"
	// DefaultCheckTimeout is the end-to-end timeout applied to release update checks.
	DefaultCheckTimeout = 5 * time.Second

	maxReleaseBodyBytes = 1 << 20 // 1 MiB
)

const (
	// ErrCodeUnreachable indicates network failure or timeout while contacting the release endpoint.
	ErrCodeUnreachable = "unreachable"
	// ErrCodeUpdateCheckFailed indicates an unexpected HTTP status or unreadable/invalid release payload.
	ErrCodeUpdateCheckFailed = "update_check_failed"
)

// CheckError describes a structured failure from CheckLatest.
type CheckError struct {
	Code       string
	Detail     string
	StatusCode int
	Err        error
}

func (e *CheckError) Error() string {
	if e == nil {
		return ""
	}
	if e.Detail != "" {
		return fmt.Sprintf("%s: %s", e.Code, e.Detail)
	}
	if e.Err != nil {
		return fmt.Sprintf("%s: %v", e.Code, e.Err)
	}
	return e.Code
}

func (e *CheckError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// CheckOptions configures CheckLatest for production, GUI, and synthetic test callers.
type CheckOptions struct {
	EndpointURL string
	HTTPClient  *http.Client
	Timeout     time.Duration
	UserAgent   string
}

// CheckResult holds the outcome of checking the latest stable release against a current version.
type CheckResult struct {
	Current         SemVer
	Latest          SemVer
	UpdateAvailable *bool // nil when Current.IsDev() skips comparison
	ReleaseURL      string
}

type githubReleasePayload struct {
	TagName    string `json:"tag_name"`
	HTMLURL    string `json:"html_url"`
	Draft      bool   `json:"draft"`
	Prerelease bool   `json:"prerelease"`
}

// CheckLatest queries GitHub (or an injected endpoint) for the latest stable release
// without downloading binaries, writing to disk, or attaching user credentials.
func CheckLatest(ctx context.Context, current SemVer, opts CheckOptions) (*CheckResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	endpoint := opts.EndpointURL
	if endpoint == "" {
		endpoint = DefaultReleaseURL
	}
	parsedEndpoint, err := url.Parse(endpoint)
	if err != nil || (parsedEndpoint.Scheme != "https" && parsedEndpoint.Scheme != "http") || parsedEndpoint.Host == "" {
		return nil, &CheckError{
			Code:   ErrCodeUpdateCheckFailed,
			Detail: fmt.Sprintf("invalid release endpoint %q", endpoint),
			Err:    err,
		}
	}

	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = DefaultCheckTimeout
	}
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, &CheckError{
			Code:   ErrCodeUpdateCheckFailed,
			Detail: err.Error(),
			Err:    err,
		}
	}
	ua := opts.UserAgent
	if ua == "" {
		ua = "sshc/" + current.String()
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("User-Agent", ua)

	client := opts.HTTPClient
	if client == nil {
		tr := cloneDefaultTransport()
		defer tr.CloseIdleConnections()
		client = &http.Client{Transport: tr}
	}

	resp, err := client.Do(req)
	if resp != nil && resp.Body != nil {
		defer resp.Body.Close()
	}
	if err != nil {
		return nil, &CheckError{
			Code:   ErrCodeUnreachable,
			Detail: err.Error(),
			Err:    err,
		}
	}

	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, &CheckError{
			Code:       ErrCodeUpdateCheckFailed,
			StatusCode: resp.StatusCode,
			Detail:     fmt.Sprintf("HTTP %d", resp.StatusCode),
		}
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxReleaseBodyBytes+1))
	if err != nil {
		if reqCtx.Err() != nil || isNetworkReadError(err) {
			return nil, &CheckError{
				Code:   ErrCodeUnreachable,
				Detail: err.Error(),
				Err:    err,
			}
		}
		return nil, &CheckError{
			Code:   ErrCodeUpdateCheckFailed,
			Detail: err.Error(),
			Err:    err,
		}
	}
	if len(body) > maxReleaseBodyBytes {
		return nil, &CheckError{
			Code:   ErrCodeUpdateCheckFailed,
			Detail: "release response exceeds 1 MiB limit",
		}
	}

	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, &CheckError{
			Code:   ErrCodeUpdateCheckFailed,
			Detail: "release response is not a JSON object",
		}
	}

	var payload githubReleasePayload
	if err := json.Unmarshal(trimmed, &payload); err != nil {
		return nil, &CheckError{
			Code:   ErrCodeUpdateCheckFailed,
			Detail: fmt.Sprintf("invalid release JSON: %v", err),
			Err:    err,
		}
	}

	if payload.Draft || payload.Prerelease {
		return nil, &CheckError{
			Code:   ErrCodeUpdateCheckFailed,
			Detail: "release is marked draft or prerelease",
		}
	}

	if payload.TagName == "" {
		return nil, &CheckError{
			Code:   ErrCodeUpdateCheckFailed,
			Detail: "missing tag_name in release response",
		}
	}
	rawTag := strings.TrimPrefix(payload.TagName, "v")
	latest, err := Parse(rawTag)
	if err != nil || latest.PreRelease != "" || latest.Build != "" {
		return nil, &CheckError{
			Code:   ErrCodeUpdateCheckFailed,
			Detail: fmt.Sprintf("invalid stable release tag %q", payload.TagName),
			Err:    err,
		}
	}

	parsedReleaseURL, err := url.Parse(payload.HTMLURL)
	if err != nil || (parsedReleaseURL.Scheme != "https" && parsedReleaseURL.Scheme != "http") || parsedReleaseURL.Host == "" {
		return nil, &CheckError{
			Code:   ErrCodeUpdateCheckFailed,
			Detail: fmt.Sprintf("invalid release html_url %q", payload.HTMLURL),
			Err:    err,
		}
	}

	var updateAvailable *bool
	if !current.IsDev() {
		avail := latest.Compare(current) > 0
		updateAvailable = &avail
	}

	return &CheckResult{
		Current:         current,
		Latest:          latest,
		UpdateAvailable: updateAvailable,
		ReleaseURL:      payload.HTMLURL,
	}, nil
}

func cloneDefaultTransport() *http.Transport {
	if base, ok := http.DefaultTransport.(*http.Transport); ok && base != nil {
		return base.Clone()
	}
	return &http.Transport{Proxy: http.ProxyFromEnvironment}
}

func isNetworkReadError(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return true
	}
	var netErr net.Error
	return errors.As(err, &netErr)
}
