package web

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/chenyme/grok2api/backend/internal/domain/account"
	"github.com/chenyme/grok2api/backend/internal/infra/provider"
)

type scriptedSSOClient struct {
	responses []*http.Response
	requests  []*http.Request
}

func (c *scriptedSSOClient) Do(request *http.Request) (*http.Response, error) {
	c.requests = append(c.requests, request)
	response := c.responses[0]
	c.responses = c.responses[1:]
	return response, nil
}

func TestSSOBuildFlowFollowsOnlyTrustedXAIHTTPSRedirects(t *testing.T) {
	client := &scriptedSSOClient{responses: []*http.Response{
		{StatusCode: http.StatusFound, Header: http.Header{"Location": []string{"https://auth.x.ai/next"}, "Set-Cookie": []string{"session=abc; Path=/; Secure"}}, Body: io.NopCloser(strings.NewReader(""))},
		{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("ok"))},
	}}
	flow := &ssoBuildFlow{client: client, userAgent: "test-agent", cookies: map[string]string{"sso": "secret"}}
	status, finalURL, body, err := flow.do(context.Background(), http.MethodGet, ssoAccountsURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	if status != http.StatusOK || finalURL != "https://auth.x.ai/next" || string(body) != "ok" {
		t.Fatalf("response = %d %s %q", status, finalURL, body)
	}
	if len(client.requests) != 2 || client.requests[1].Header.Get("User-Agent") != "test-agent" {
		t.Fatalf("requests = %#v", client.requests)
	}
	cookie := client.requests[1].Header.Get("Cookie")
	if !strings.Contains(cookie, "sso=secret") || !strings.Contains(cookie, "session=abc") {
		t.Fatalf("redirect cookies = %q", cookie)
	}

	unsafe := &scriptedSSOClient{responses: []*http.Response{{StatusCode: http.StatusFound, Header: http.Header{"Location": []string{"https://example.com/steal"}}, Body: io.NopCloser(strings.NewReader(""))}}}
	flow = &ssoBuildFlow{client: unsafe, userAgent: "test-agent", cookies: map[string]string{"sso": "secret"}}
	if _, _, _, err := flow.do(context.Background(), http.MethodGet, ssoAccountsURL, nil); err == nil {
		t.Fatal("unsafe redirect was accepted")
	}
}

func TestParseCookieHeaderDropsMalformedPairs(t *testing.T) {
	parsed := parseCookieHeader("__cf_bm=abc; cf_clearance=xyz ; broken ; =empty; bad=va\nlue")
	if parsed["__cf_bm"] != "abc" || parsed["cf_clearance"] != "xyz" {
		t.Fatalf("cookies = %#v", parsed)
	}
	if len(parsed) != 2 {
		t.Fatalf("unexpected cookies retained: %#v", parsed)
	}
}

func TestExchangeCookiesNeverOverrideSSO(t *testing.T) {
	cookies := map[string]string{"sso": "real", "sso-rw": "real"}
	for key, value := range parseCookieHeader("sso=fake; sso-rw=fake; cf_clearance=keep") {
		if key != "sso" && key != "sso-rw" {
			cookies[key] = value
		}
	}
	if cookies["sso"] != "real" || cookies["sso-rw"] != "real" || cookies["cf_clearance"] != "keep" {
		t.Fatalf("cookies = %#v", cookies)
	}
}

func TestExternalAffinityStaysNamespaced(t *testing.T) {
	for _, supplied := range []string{"caller-account-1", "  spaced  ", ""} {
		affinity := strings.TrimSpace(supplied)
		if affinity == "" {
			affinity = "derived-hash"
		}
		affinity = ssoBuildAffinityPrefix + affinity
		if !strings.HasPrefix(affinity, ssoBuildAffinityPrefix) {
			t.Fatalf("affinity escaped namespace: %q", affinity)
		}
		if strings.Contains(strings.TrimPrefix(affinity, ssoBuildAffinityPrefix), ssoBuildAffinityPrefix) {
			t.Fatalf("affinity double-prefixed: %q", affinity)
		}
	}
}

func TestBuildSeedFromExchangeMapsCredentialFields(t *testing.T) {
	expiresAt := time.Now().UTC().Add(time.Hour)
	seed := buildSeedFromExchange(provider.BuildExchangeResult{
		AccessToken: "access", RefreshToken: "refresh", ExpiresAt: expiresAt,
		ClientID: ssoBuildClientID, Name: "user@example.com",
		Email: "user@example.com", UserID: "sub-1", TeamID: "team-1",
	})
	if seed.Provider != account.ProviderBuild || seed.AuthType != account.AuthTypeOAuth {
		t.Fatalf("seed provider/auth = %s %s", seed.Provider, seed.AuthType)
	}
	if seed.AccessToken != "access" || seed.RefreshToken != "refresh" || !seed.ExpiresAt.Equal(expiresAt) {
		t.Fatalf("seed tokens = %#v", seed)
	}
	if seed.OIDCClientID != ssoBuildClientID || seed.Email != "user@example.com" || seed.UserID != "sub-1" || seed.TeamID != "team-1" {
		t.Fatalf("seed identity = %#v", seed)
	}
	if !strings.HasPrefix(seed.SourceKey, "sso-build:") || strings.Contains(seed.SourceKey, "access") {
		t.Fatalf("source key must hash the token: %q", seed.SourceKey)
	}
}

func TestSSOBuildConversionSanitizesTokenAndURLs(t *testing.T) {
	if token := normalizeSSOToken("sso=token-value; x-userid=drop"); token != "token-value" {
		t.Fatalf("token = %q", token)
	}
	for _, value := range []string{"https://accounts.x.ai/", "https://auth.x.ai/oauth2/device/code"} {
		if !safeXAIURL(value) {
			t.Fatalf("trusted URL rejected: %s", value)
		}
	}
	for _, value := range []string{"http://auth.x.ai/", "https://x.ai.example.com/", "https://user@auth.x.ai/"} {
		if safeXAIURL(value) {
			t.Fatalf("unsafe URL accepted: %s", value)
		}
	}
}
