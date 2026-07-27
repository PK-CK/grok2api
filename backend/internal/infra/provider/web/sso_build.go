package web

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	accountdomain "github.com/chenyme/grok2api/backend/internal/domain/account"
	egressdomain "github.com/chenyme/grok2api/backend/internal/domain/egress"
	infraegress "github.com/chenyme/grok2api/backend/internal/infra/egress"
	"github.com/chenyme/grok2api/backend/internal/infra/provider"
	"github.com/chenyme/grok2api/backend/internal/infra/security"
)

const (
	ssoBuildClientID = "b1a00492-073a-47ea-816f-4c329264a828"
	// ssoBuildScope 与 Grok Build 客户端保持一致；缺少 workspaces 权限时上游可能拒绝授权。
	ssoBuildScope  = "openid profile email offline_access grok-cli:access api:access conversations:read conversations:write workspaces:read workspaces:write"
	ssoAccountsURL = "https://accounts.x.ai/"
	ssoDeviceURL   = "https://auth.x.ai/oauth2/device/code"
	ssoVerifyURL   = "https://auth.x.ai/oauth2/device/verify"
	ssoApproveURL  = "https://auth.x.ai/oauth2/device/approve"
	ssoTokenURL    = "https://auth.x.ai/oauth2/token"
	maxAuthBody    = 2 << 20
	// ssoBuildReferrer 与 ssoBuildSurface 复刻 Grok Build 客户端在设备流中声明的来源，
	// 上游据此识别调用方，缺失时授权可能被判定为非法客户端。
	ssoBuildReferrer = "grok-build"
	ssoBuildSurface  = "ui"
	// ssoBuildAffinityPrefix 隔离外部传入的出口粘滞键，使其不与账号自身身份空间冲突。
	ssoBuildAffinityPrefix = "sso-build-ext:"
)

type ssoBuildHTTPClient interface {
	Do(*http.Request) (*http.Response, error)
}

type ssoBuildFlow struct {
	client    ssoBuildHTTPClient
	userAgent string
	cookies   map[string]string
	// buildClientVersion 为空时不声明版本，避免伪造出一个上游不认识的值。
	buildClientVersion string
}

// applyDeviceHeaders 让设备流请求携带与 Grok Build 客户端一致的标识。
// 仅用于直接对 auth.x.ai 的设备码与令牌请求；模拟浏览器的同意页步骤不得携带，
// 否则请求特征会自相矛盾。
func (f *ssoBuildFlow) applyDeviceHeaders(req *http.Request) {
	if f.buildClientVersion != "" {
		req.Header.Set("x-grok-client-version", f.buildClientVersion)
	}
	req.Header.Set("x-grok-client-surface", ssoBuildSurface)
}

// ExchangeSSOForBuild 在不依赖已入库账号的前提下完成 xAI Device OAuth，返回 Build 令牌。
// 供外部项目在注册拿到 sso/sso-rw 后直接换取 Grok Build OAuth 凭据。
func (a *Adapter) ExchangeSSOForBuild(ctx context.Context, input provider.BuildExchangeInput) (provider.BuildExchangeResult, error) {
	token := normalizeSSOToken(input.SSOToken)
	if token == "" {
		return provider.BuildExchangeResult{}, provider.ErrUnauthorized
	}
	// 出口粘滞键由外部传入，统一收敛到独立命名空间，避免与账号自身的出口身份互相影响。
	affinity := strings.TrimSpace(input.Affinity)
	if affinity == "" {
		affinity = security.HashToken(token)
	}
	affinity = ssoBuildAffinityPrefix + affinity
	lease, err := a.egress.Acquire(ctx, egressdomain.ScopeWeb, affinity)
	if err != nil {
		return provider.BuildExchangeResult{}, err
	}
	defer lease.Release()
	return a.exchangeWithLease(ctx, lease, token, input.CloudflareCookies, input.Name)
}

func (a *Adapter) ConvertToBuild(ctx context.Context, credential accountdomain.Credential) (provider.CredentialSeed, error) {
	if credential.Provider != accountdomain.ProviderWeb || credential.AuthType != accountdomain.AuthTypeSSO {
		return provider.CredentialSeed{}, fmt.Errorf("仅 Grok Web SSO 账号支持转换")
	}
	token, err := a.cipher.Decrypt(credential.EncryptedAccessToken)
	if err != nil {
		return provider.CredentialSeed{}, fmt.Errorf("解密 Grok Web SSO: %w", err)
	}
	token = normalizeSSOToken(token)
	if token == "" {
		return provider.CredentialSeed{}, provider.ErrUnauthorized
	}
	lease, err := a.egress.AcquireCredential(ctx, egressdomain.ScopeWeb, credential)
	if err != nil {
		return provider.CredentialSeed{}, err
	}
	defer lease.Release()
	result, err := a.exchangeWithLease(ctx, lease, token, "", credential.Name)
	if err != nil {
		return provider.CredentialSeed{}, err
	}
	return buildSeedFromExchange(result), nil
}

// exchangeWithLease 在给定出口租约上执行完整 Device OAuth，并统一上报出口健康度。
func (a *Adapter) exchangeWithLease(ctx context.Context, lease *infraegress.Lease, token, cloudflareCookies, name string) (provider.BuildExchangeResult, error) {
	requestCtx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	cookies := map[string]string{"sso": token, "sso-rw": token}
	for key, value := range parseCookieHeader(cloudflareCookies) {
		if key != "sso" && key != "sso-rw" {
			cookies[key] = value
		}
	}
	flow := &ssoBuildFlow{
		client: lease, userAgent: lease.UserAgent, cookies: cookies,
		buildClientVersion: strings.TrimSpace(a.config().BuildClientVersion),
	}
	result, err := flow.exchange(requestCtx, name)
	if err != nil {
		a.egress.Feedback(context.WithoutCancel(ctx), lease.NodeID, conversionStatus(err), err)
		return provider.BuildExchangeResult{}, err
	}
	a.egress.Feedback(context.WithoutCancel(ctx), lease.NodeID, http.StatusOK, nil)
	return result, nil
}

// buildSeedFromExchange 将交换结果转换为账号入库所需的凭据种子。
func buildSeedFromExchange(r provider.BuildExchangeResult) provider.CredentialSeed {
	return provider.CredentialSeed{
		Provider: accountdomain.ProviderBuild, AuthType: accountdomain.AuthTypeOAuth,
		Name: r.Name, Email: r.Email, UserID: r.UserID, TeamID: r.TeamID,
		SourceKey: "sso-build:" + security.HashToken(r.AccessToken), OIDCClientID: r.ClientID,
		AccessToken: r.AccessToken, RefreshToken: r.RefreshToken, ExpiresAt: r.ExpiresAt,
	}
}

// parseCookieHeader 解析 "a=1; b=2" 形式的 Cookie 串，忽略无法解析的片段。
func parseCookieHeader(value string) map[string]string {
	result := make(map[string]string)
	for _, part := range strings.Split(value, ";") {
		name, content, found := strings.Cut(strings.TrimSpace(part), "=")
		name = strings.TrimSpace(name)
		if !found || name == "" {
			continue
		}
		content = strings.TrimSpace(content)
		if strings.ContainsAny(name+content, "\r\n\x00") {
			continue
		}
		result[name] = content
	}
	return result
}

func (f *ssoBuildFlow) exchange(ctx context.Context, fallbackName string) (provider.BuildExchangeResult, error) {
	status, finalURL, _, err := f.do(ctx, http.MethodGet, ssoAccountsURL, nil, false)
	if err != nil {
		return provider.BuildExchangeResult{}, err
	}
	if status == http.StatusUnauthorized || strings.Contains(finalURL, "sign-in") || strings.Contains(finalURL, "sign-up") {
		return provider.BuildExchangeResult{}, provider.ErrUnauthorized
	}
	if status < 200 || status >= 400 {
		return provider.BuildExchangeResult{}, fmt.Errorf("校验 Grok Web SSO 失败: %w", conversionHTTPError{status: status})
	}

	form := url.Values{"client_id": {ssoBuildClientID}, "scope": {ssoBuildScope}, "referrer": {ssoBuildReferrer}}
	status, _, body, err := f.do(ctx, http.MethodPost, ssoDeviceURL, form, true)
	if err != nil {
		return provider.BuildExchangeResult{}, err
	}
	if status < 200 || status >= 300 {
		return provider.BuildExchangeResult{}, fmt.Errorf("xAI Device Flow 启动失败: %w", conversionHTTPError{status: status})
	}
	var device struct {
		DeviceCode              string `json:"device_code"`
		UserCode                string `json:"user_code"`
		VerificationURIComplete string `json:"verification_uri_complete"`
		Interval                int    `json:"interval"`
		ExpiresIn               int    `json:"expires_in"`
	}
	if err := json.Unmarshal(body, &device); err != nil {
		return provider.BuildExchangeResult{}, fmt.Errorf("解析 xAI Device Flow: %w", err)
	}
	if device.DeviceCode == "" || device.UserCode == "" || !safeXAIURL(device.VerificationURIComplete) {
		return provider.BuildExchangeResult{}, fmt.Errorf("xAI Device Flow 返回字段不完整")
	}
	if device.Interval <= 0 {
		device.Interval = 5
	}
	if device.ExpiresIn <= 0 {
		device.ExpiresIn = 1800
	}

	status, finalURL, _, err = f.do(ctx, http.MethodGet, device.VerificationURIComplete, nil, false)
	if err != nil {
		return provider.BuildExchangeResult{}, err
	}
	if status < 200 || status >= 400 {
		return provider.BuildExchangeResult{}, fmt.Errorf("打开 Device Flow 验证页失败: %w", conversionHTTPError{status: status})
	}
	status, finalURL, _, err = f.do(ctx, http.MethodPost, ssoVerifyURL, url.Values{"user_code": {device.UserCode}}, false)
	if err != nil {
		return provider.BuildExchangeResult{}, err
	}
	if status < 200 || status >= 400 {
		return provider.BuildExchangeResult{}, fmt.Errorf("SSO 自动验证 Device Flow 失败: %w", conversionHTTPError{status: status})
	}
	if !strings.Contains(finalURL, "consent") {
		return provider.BuildExchangeResult{}, fmt.Errorf("SSO 自动验证 Device Flow 失败")
	}
	status, finalURL, _, err = f.do(ctx, http.MethodPost, ssoApproveURL, url.Values{
		"user_code": {device.UserCode}, "action": {"allow"}, "principal_type": {"User"}, "principal_id": {""},
	}, false)
	if err != nil {
		return provider.BuildExchangeResult{}, err
	}
	if status < 200 || status >= 400 {
		return provider.BuildExchangeResult{}, fmt.Errorf("SSO 自动批准 Device Flow 失败: %w", conversionHTTPError{status: status})
	}
	if !strings.Contains(finalURL, "done") {
		return provider.BuildExchangeResult{}, fmt.Errorf("SSO 自动批准 Device Flow 失败")
	}

	token, err := f.pollToken(ctx, device.DeviceCode, time.Duration(device.Interval)*time.Second, time.Duration(device.ExpiresIn)*time.Second)
	if err != nil {
		return provider.BuildExchangeResult{}, err
	}
	claims := decodeBuildClaims(firstValue(token.IDToken, token.AccessToken))
	userID := claimString(claims, "sub")
	email := claimString(claims, "email")
	teamID := claimString(claims, "team_id")
	name := strings.TrimSpace(fallbackName)
	if name == "" {
		name = "Grok Web account"
	}
	return provider.BuildExchangeResult{
		AccessToken: token.AccessToken, RefreshToken: token.RefreshToken, IDToken: token.IDToken,
		ExpiresAt: token.ExpiresAt, ClientID: ssoBuildClientID, Scope: ssoBuildScope,
		Name:  firstValue(email, name+" Build", userID, "Grok Build account"),
		Email: email, UserID: userID, TeamID: teamID,
	}, nil
}

type ssoBuildToken struct {
	AccessToken  string
	RefreshToken string
	IDToken      string
	ExpiresAt    time.Time
}

func (f *ssoBuildFlow) pollToken(ctx context.Context, deviceCode string, interval, expiresIn time.Duration) (ssoBuildToken, error) {
	if interval < time.Second {
		interval = time.Second
	}
	deadline := time.Now().Add(min(expiresIn, 75*time.Second))
	for time.Now().Before(deadline) {
		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ssoBuildToken{}, ctx.Err()
		case <-timer.C:
		}
		status, _, body, err := f.do(ctx, http.MethodPost, ssoTokenURL, url.Values{
			"grant_type": {"urn:ietf:params:oauth:grant-type:device_code"}, "client_id": {ssoBuildClientID}, "device_code": {deviceCode},
		}, true)
		if err != nil {
			return ssoBuildToken{}, err
		}
		var payload struct {
			AccessToken      string `json:"access_token"`
			RefreshToken     string `json:"refresh_token"`
			IDToken          string `json:"id_token"`
			ExpiresIn        int    `json:"expires_in"`
			Error            string `json:"error"`
			ErrorDescription string `json:"error_description"`
		}
		if err := json.Unmarshal(body, &payload); err != nil {
			return ssoBuildToken{}, fmt.Errorf("解析 xAI OAuth Token: %w", err)
		}
		if status >= 200 && status < 300 && payload.AccessToken != "" {
			if payload.ExpiresIn <= 0 {
				payload.ExpiresIn = 3600
			}
			return ssoBuildToken{AccessToken: payload.AccessToken, RefreshToken: payload.RefreshToken, IDToken: payload.IDToken, ExpiresAt: time.Now().UTC().Add(time.Duration(payload.ExpiresIn) * time.Second)}, nil
		}
		switch payload.Error {
		case "authorization_pending":
			continue
		case "slow_down":
			interval += 5 * time.Second
			continue
		case "access_denied", "expired_token":
			return ssoBuildToken{}, provider.ErrAuthorizationDenied
		default:
			if status >= 400 {
				return ssoBuildToken{}, fmt.Errorf("xAI OAuth Token 失败 (%s): %w", firstValue(payload.ErrorDescription, payload.Error), conversionHTTPError{status: status})
			}
			return ssoBuildToken{}, fmt.Errorf("xAI OAuth Token 失败: %s", firstValue(payload.ErrorDescription, payload.Error, strconv.Itoa(status)))
		}
	}
	return ssoBuildToken{}, fmt.Errorf("xAI Device Flow 轮询超时")
}

// do 发起一次 xAI 请求并跟随受信重定向。deviceFlow 为真时附加 Grok Build 客户端标识，
// 仅设备码与令牌两步应当置真。
func (f *ssoBuildFlow) do(ctx context.Context, method, endpoint string, form url.Values, deviceFlow bool) (int, string, []byte, error) {
	if !safeXAIURL(endpoint) {
		return 0, "", nil, fmt.Errorf("xAI OAuth URL 不安全")
	}
	currentURL := endpoint
	currentMethod := method
	currentForm := form
	for redirects := 0; redirects <= 8; redirects++ {
		var body io.Reader
		if currentForm != nil {
			body = strings.NewReader(currentForm.Encode())
		}
		request, err := http.NewRequestWithContext(ctx, currentMethod, currentURL, body)
		if err != nil {
			return 0, "", nil, err
		}
		request.Header.Set("Accept", "application/json, text/html;q=0.9, */*;q=0.8")
		request.Header.Set("Accept-Language", "zh-CN,zh;q=0.9,en;q=0.8")
		request.Header.Set("User-Agent", f.userAgent)
		request.Header.Set("Cookie", f.cookieHeader())
		if deviceFlow {
			f.applyDeviceHeaders(request)
		}
		if currentForm != nil {
			request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		response, err := f.client.Do(request)
		if err != nil {
			return 0, "", nil, err
		}
		f.captureCookies(response)
		data, readErr := io.ReadAll(io.LimitReader(response.Body, maxAuthBody+1))
		_ = response.Body.Close()
		if readErr != nil {
			return response.StatusCode, currentURL, nil, readErr
		}
		if len(data) > maxAuthBody {
			return response.StatusCode, currentURL, nil, fmt.Errorf("xAI OAuth 响应超过 2 MiB")
		}
		if response.StatusCode < 300 || response.StatusCode > 399 {
			return response.StatusCode, currentURL, data, nil
		}
		location := strings.TrimSpace(response.Header.Get("Location"))
		if location == "" {
			return response.StatusCode, currentURL, data, fmt.Errorf("xAI OAuth 重定向缺少 Location")
		}
		base, _ := url.Parse(currentURL)
		next, err := url.Parse(location)
		if err != nil {
			return response.StatusCode, currentURL, data, err
		}
		currentURL = base.ResolveReference(next).String()
		if !safeXAIURL(currentURL) {
			return response.StatusCode, currentURL, data, fmt.Errorf("xAI OAuth 重定向到非受信域名")
		}
		if response.StatusCode == http.StatusSeeOther || ((response.StatusCode == http.StatusMovedPermanently || response.StatusCode == http.StatusFound) && currentMethod != http.MethodGet && currentMethod != http.MethodHead) {
			currentMethod = http.MethodGet
			currentForm = nil
		}
	}
	return 0, currentURL, nil, fmt.Errorf("xAI OAuth 重定向次数过多")
}

func (f *ssoBuildFlow) captureCookies(response *http.Response) {
	for _, cookie := range response.Cookies() {
		name := strings.TrimSpace(cookie.Name)
		value := strings.TrimSpace(cookie.Value)
		if name == "" || len(name) > 128 || len(value) > 16384 || strings.ContainsAny(name+value, "\r\n\x00") {
			continue
		}
		if cookie.MaxAge < 0 {
			delete(f.cookies, name)
			continue
		}
		f.cookies[name] = value
	}
}

func (f *ssoBuildFlow) cookieHeader() string {
	keys := make([]string, 0, len(f.cookies))
	for key := range f.cookies {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, key := range keys {
		parts = append(parts, key+"="+f.cookies[key])
	}
	return strings.Join(parts, "; ")
}

func safeXAIURL(raw string) bool {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme != "https" || parsed.User != nil || parsed.Hostname() == "" {
		return false
	}
	host := strings.ToLower(parsed.Hostname())
	return host == "x.ai" || strings.HasSuffix(host, ".x.ai")
}

func normalizeSSOToken(value string) string {
	value = strings.TrimSpace(value)
	if strings.HasPrefix(strings.ToLower(value), "sso=") {
		value = strings.TrimSpace(value[len("sso="):])
	}
	if token, _, found := strings.Cut(value, ";"); found {
		value = strings.TrimSpace(token)
	}
	return strings.NewReplacer("\r", "", "\n", "", "\x00", "").Replace(value)
}

func decodeBuildClaims(token string) map[string]any {
	parts := strings.Split(token, ".")
	if len(parts) < 2 {
		return nil
	}
	data, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil
	}
	var claims map[string]any
	if json.Unmarshal(data, &claims) != nil {
		return nil
	}
	return claims
}

func claimString(claims map[string]any, key string) string {
	value, _ := claims[key].(string)
	return strings.TrimSpace(value)
}

func firstValue(values ...string) string {
	for _, value := range values {
		if value = strings.TrimSpace(value); value != "" {
			return value
		}
	}
	return ""
}

type conversionHTTPError struct{ status int }

func (e conversionHTTPError) Error() string { return fmt.Sprintf("xAI OAuth HTTP %d", e.status) }

func conversionStatus(err error) int {
	var statusErr conversionHTTPError
	if errors.As(err, &statusErr) {
		return statusErr.status
	}
	if errors.Is(err, provider.ErrUnauthorized) {
		return http.StatusUnauthorized
	}
	return 0
}

var _ provider.BuildCredentialConverter = (*Adapter)(nil)
var _ provider.WebSSOBuildExchanger = (*Adapter)(nil)
var _ ssoBuildHTTPClient = (*infraegress.Lease)(nil)
