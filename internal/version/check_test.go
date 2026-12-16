package version

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func mustParseVer(t *testing.T, raw string) SemVer {
	t.Helper()
	v, err := Parse(raw)
	if err != nil {
		t.Fatalf("Parse(%q): %v", raw, err)
	}
	return v
}

func TestCheckLatestDefaults(t *testing.T) {
	if DefaultReleaseURL != "https://api.github.com/repos/bestony/sshc/releases/latest" {
		t.Fatalf("DefaultReleaseURL = %q", DefaultReleaseURL)
	}
	if DefaultCheckTimeout != 5*time.Second {
		t.Fatalf("DefaultCheckTimeout = %v, want 5s", DefaultCheckTimeout)
	}
}

func TestCheckLatestVersionsAndDev(t *testing.T) {
	var gotAccept, gotUA, gotAPIVer, gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAccept = r.Header.Get("Accept")
		gotUA = r.Header.Get("User-Agent")
		gotAPIVer = r.Header.Get("X-GitHub-Api-Version")
		gotAuth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"tag_name":"v1.2.0","html_url":"https://github.com/bestony/sshc/releases/tag/v1.2.0","draft":false,"prerelease":false}`)
	}))
	defer srv.Close()

	cases := []struct {
		name      string
		current   string
		wantAvail *bool
	}{
		{name: "newer_available", current: "1.0.0", wantAvail: ptrBool(true)},
		{name: "same_version", current: "1.2.0", wantAvail: ptrBool(false)},
		{name: "ahead_of_latest", current: "1.3.0", wantAvail: ptrBool(false)},
		{name: "prerelease_below_stable", current: "1.2.0-rc.1", wantAvail: ptrBool(true)},
		{name: "dev_build", current: "0.0.0-dev", wantAvail: nil},
		{name: "dev_build_with_meta", current: "0.0.0-dev+abc", wantAvail: nil},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res, err := CheckLatest(context.Background(), mustParseVer(t, tc.current), CheckOptions{
				EndpointURL: srv.URL,
			})
			if err != nil {
				t.Fatalf("CheckLatest(%s) error: %v", tc.current, err)
			}
			if res.Current.String() != tc.current {
				t.Errorf("Current = %q, want %q", res.Current.String(), tc.current)
			}
			if res.Latest.String() != "1.2.0" {
				t.Errorf("Latest = %q, want 1.2.0", res.Latest.String())
			}
			if res.ReleaseURL != "https://github.com/bestony/sshc/releases/tag/v1.2.0" {
				t.Errorf("ReleaseURL = %q", res.ReleaseURL)
			}
			if tc.wantAvail == nil {
				if res.UpdateAvailable != nil {
					t.Errorf("UpdateAvailable = %v, want nil", *res.UpdateAvailable)
				}
			} else if res.UpdateAvailable == nil || *res.UpdateAvailable != *tc.wantAvail {
				t.Errorf("UpdateAvailable = %v, want %v", res.UpdateAvailable, *tc.wantAvail)
			}
		})
	}

	if gotAccept != "application/vnd.github+json" {
		t.Errorf("Accept header = %q", gotAccept)
	}
	if !strings.HasPrefix(gotUA, "sshc/") {
		t.Errorf("User-Agent = %q", gotUA)
	}
	if gotAPIVer != "2022-11-28" {
		t.Errorf("X-GitHub-Api-Version = %q", gotAPIVer)
	}
	if gotAuth != "" {
		t.Errorf("unexpected Authorization header %q", gotAuth)
	}
}

func TestCheckLatestTagWithoutVPrefix(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprint(w, `{"tag_name":"2.0.0","html_url":"https://github.com/bestony/sshc/releases/tag/2.0.0"}`)
	}))
	defer srv.Close()

	res, err := CheckLatest(context.Background(), mustParseVer(t, "1.9.0"), CheckOptions{EndpointURL: srv.URL})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.Latest.String() != "2.0.0" || res.UpdateAvailable == nil || !*res.UpdateAvailable {
		t.Fatalf("unexpected result: %+v", res)
	}
}

func TestCheckLatestUpdateCheckFailedCases(t *testing.T) {
	cases := []struct {
		name       string
		statusCode int
		body       string
		wantStatus int
	}{
		{name: "http_403", statusCode: http.StatusForbidden, body: `{"message":"rate limited"}`, wantStatus: 403},
		{name: "http_404", statusCode: http.StatusNotFound, body: `{"message":"Not Found"}`, wantStatus: 404},
		{name: "http_429", statusCode: http.StatusTooManyRequests, body: `{}`, wantStatus: 429},
		{name: "http_500", statusCode: http.StatusInternalServerError, body: `error`, wantStatus: 500},
		{name: "http_503", statusCode: http.StatusServiceUnavailable, body: `unavailable`, wantStatus: 503},
		{name: "empty_body", statusCode: http.StatusOK, body: ``},
		{name: "null_json", statusCode: http.StatusOK, body: `null`},
		{name: "array_json", statusCode: http.StatusOK, body: `[]`},
		{name: "malformed_json", statusCode: http.StatusOK, body: `{"tag_name":"v1.2.0"`},
		{name: "missing_tag", statusCode: http.StatusOK, body: `{"html_url":"https://github.com/bestony/sshc/releases/tag/v1.2.0"}`},
		{name: "invalid_tag", statusCode: http.StatusOK, body: `{"tag_name":"vv1.2.0","html_url":"https://github.com/bestony/sshc/releases/tag/v1.2.0"}`},
		{name: "prerelease_tag", statusCode: http.StatusOK, body: `{"tag_name":"v1.2.0-rc.1","html_url":"https://github.com/bestony/sshc/releases/tag/v1.2.0-rc.1"}`},
		{name: "build_meta_tag", statusCode: http.StatusOK, body: `{"tag_name":"v1.2.0+123","html_url":"https://github.com/bestony/sshc/releases/tag/v1.2.0"}`},
		{name: "draft_true", statusCode: http.StatusOK, body: `{"tag_name":"v1.2.0","html_url":"https://github.com/bestony/sshc/releases/tag/v1.2.0","draft":true}`},
		{name: "prerelease_true", statusCode: http.StatusOK, body: `{"tag_name":"v1.2.0","html_url":"https://github.com/bestony/sshc/releases/tag/v1.2.0","prerelease":true}`},
		{name: "missing_html_url", statusCode: http.StatusOK, body: `{"tag_name":"v1.2.0"}`},
		{name: "relative_html_url", statusCode: http.StatusOK, body: `{"tag_name":"v1.2.0","html_url":"/bestony/sshc/releases/tag/v1.2.0"}`},
		{name: "javascript_html_url", statusCode: http.StatusOK, body: `{"tag_name":"v1.2.0","html_url":"javascript:alert(1)"}`},
		{name: "oversized_body", statusCode: http.StatusOK, body: `{"tag_name":"v1.2.0","html_url":"https://github.com/bestony/sshc/releases/tag/v1.2.0","body":"` + strings.Repeat("a", maxReleaseBodyBytes) + `"}`},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(tc.statusCode)
				_, _ = fmt.Fprint(w, tc.body)
			}))
			defer srv.Close()

			_, err := CheckLatest(context.Background(), mustParseVer(t, "1.0.0"), CheckOptions{EndpointURL: srv.URL})
			var ce *CheckError
			if !errors.As(err, &ce) {
				t.Fatalf("expected *CheckError, got %T (%v)", err, err)
			}
			if ce.Code != ErrCodeUpdateCheckFailed {
				t.Errorf("Code = %q, want %q (err=%v)", ce.Code, ErrCodeUpdateCheckFailed, ce)
			}
			if tc.wantStatus != 0 && ce.StatusCode != tc.wantStatus {
				t.Errorf("StatusCode = %d, want %d", ce.StatusCode, tc.wantStatus)
			}
		})
	}
}

func TestCheckLatestUnreachableAndTimeouts(t *testing.T) {
	t.Run("transport_error", func(t *testing.T) {
		client := &http.Client{
			Transport: roundTripFunc(func(_ *http.Request) (*http.Response, error) {
				return nil, errors.New("dial tcp: network is unreachable")
			}),
		}
		_, err := CheckLatest(context.Background(), mustParseVer(t, "1.0.0"), CheckOptions{
			EndpointURL: "https://api.github.com/repos/bestony/sshc/releases/latest",
			HTTPClient:  client,
		})
		var ce *CheckError
		if !errors.As(err, &ce) || ce.Code != ErrCodeUnreachable {
			t.Fatalf("expected unreachable CheckError, got %v", err)
		}
	})

	t.Run("header_timeout", func(t *testing.T) {
		done := make(chan struct{})
		srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			select {
			case <-r.Context().Done():
			case <-done:
			}
		}))
		defer func() {
			close(done)
			srv.Close()
		}()

		start := time.Now()
		_, err := CheckLatest(context.Background(), mustParseVer(t, "1.0.0"), CheckOptions{
			EndpointURL: srv.URL,
			Timeout:     150 * time.Millisecond,
		})
		elapsed := time.Since(start)
		var ce *CheckError
		if !errors.As(err, &ce) || ce.Code != ErrCodeUnreachable {
			t.Fatalf("expected unreachable CheckError on header timeout, got %v", err)
		}
		if elapsed > 2*time.Second {
			t.Fatalf("header timeout took too long: %v", elapsed)
		}
	})

	t.Run("body_timeout", func(t *testing.T) {
		done := make(chan struct{})
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = fmt.Fprint(w, `{"tag_name":"v1.2.0",`)
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
			select {
			case <-r.Context().Done():
			case <-done:
			}
		}))
		defer func() {
			close(done)
			srv.Close()
		}()

		start := time.Now()
		_, err := CheckLatest(context.Background(), mustParseVer(t, "1.0.0"), CheckOptions{
			EndpointURL: srv.URL,
			Timeout:     150 * time.Millisecond,
		})
		elapsed := time.Since(start)
		var ce *CheckError
		if !errors.As(err, &ce) || ce.Code != ErrCodeUnreachable {
			t.Fatalf("expected unreachable CheckError on body timeout, got %v", err)
		}
		if elapsed > 2*time.Second {
			t.Fatalf("body timeout took too long: %v", elapsed)
		}
	})

	t.Run("default_context_deadline_is_5s", func(t *testing.T) {
		var remaining time.Duration
		client := &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				dl, ok := r.Context().Deadline()
				if !ok {
					t.Error("expected request context to have deadline")
				} else {
					remaining = time.Until(dl)
				}
				return nil, errors.New("simulated offline")
			}),
		}
		_, err := CheckLatest(context.Background(), mustParseVer(t, "1.0.0"), CheckOptions{
			EndpointURL: "https://api.github.com/repos/bestony/sshc/releases/latest",
			HTTPClient:  client,
		})
		var ce *CheckError
		if !errors.As(err, &ce) || ce.Code != ErrCodeUnreachable {
			t.Fatalf("expected unreachable CheckError, got %v", err)
		}
		if remaining < 4*time.Second || remaining > DefaultCheckTimeout {
			t.Fatalf("expected deadline ~5s, got remaining=%v", remaining)
		}
	})
}

func ptrBool(v bool) *bool { return &v }
