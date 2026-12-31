package auth

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/flanksource/clicky/remote/oidcclient"
	"github.com/flanksource/commons/logger"
	"golang.org/x/oauth2"
)

const (
	EnvOIDCIssuer         = "OIDC_ISSUER"
	EnvOIDCClientID       = "OIDC_CLIENT_ID"
	EnvOIDCClientSecret   = "OIDC_CLIENT_SECRET"
	EnvOIDCRedirectURL    = "OIDC_REDIRECT_URL"
	EnvOIDCAllowedDomains = "OIDC_ALLOWED_DOMAINS"

	callbackPath  = "/auth/callback"
	sessionCookie = "recon_session"
	loginCookie   = "recon_login"
	sessionTTL    = 12 * time.Hour
	loginTTL      = 10 * time.Minute

	googleIssuer = "https://accounts.google.com"
)

// OIDCConfig identifies recon to an OpenID Connect provider, and says whom of
// the provider's accounts to let in. All values are optional together.
type OIDCConfig struct {
	Issuer         string
	ClientID       string
	ClientSecret   string
	RedirectURL    string
	AllowedDomains []string
}

// OIDCFromEnvironment reads the settings, and refuses an incomplete set.
func OIDCFromEnvironment(lookup func(string) (string, bool)) (OIDCConfig, error) {
	config := OIDCConfig{
		Issuer:       environmentValue(lookup, EnvOIDCIssuer),
		ClientID:     environmentValue(lookup, EnvOIDCClientID),
		ClientSecret: environmentValue(lookup, EnvOIDCClientSecret),
		RedirectURL:  environmentValue(lookup, EnvOIDCRedirectURL),
	}
	for domain := range strings.SplitSeq(environmentValue(lookup, EnvOIDCAllowedDomains), ",") {
		if domain = strings.ToLower(strings.TrimSpace(domain)); domain != "" {
			config.AllowedDomains = append(config.AllowedDomains, domain)
		}
	}
	return config, config.Validate()
}

func (c OIDCConfig) Enabled() bool {
	return c.Issuer != "" || c.ClientID != "" || c.ClientSecret != "" || c.RedirectURL != "" || len(c.AllowedDomains) > 0
}

// Validate requires the domains too: without them, every account of a public
// provider such as Google could use this deployment.
func (c OIDCConfig) Validate() error {
	if !c.Enabled() {
		return nil
	}
	var missing []string
	for _, setting := range []struct {
		name string
		set  bool
	}{
		{EnvOIDCIssuer, c.Issuer != ""},
		{EnvOIDCClientID, c.ClientID != ""},
		{EnvOIDCClientSecret, c.ClientSecret != ""},
		{EnvOIDCRedirectURL, c.RedirectURL != ""},
		{EnvOIDCAllowedDomains, len(c.AllowedDomains) > 0},
	} {
		if !setting.set {
			missing = append(missing, setting.name)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("incomplete OIDC configuration: missing %s", strings.Join(missing, ", "))
	}

	redirect, err := url.Parse(c.RedirectURL)
	if err != nil {
		return fmt.Errorf("%s: %w", EnvOIDCRedirectURL, err)
	}
	if redirect.Host == "" || redirect.Path != callbackPath {
		return fmt.Errorf("%s must be this server's address with the path %s, not %q", EnvOIDCRedirectURL, callbackPath, c.RedirectURL)
	}
	if redirect.Scheme != "https" && (redirect.Scheme != "http" || !isLoopback(redirect.Hostname())) {
		return fmt.Errorf("%s must use https, not %q", EnvOIDCRedirectURL, c.RedirectURL)
	}
	return nil
}

func isLoopback(host string) bool {
	return host == "localhost" || net.ParseIP(host).IsLoopback()
}

// User is who signed in with OIDC.
type User struct {
	Email string `json:"email"`
	Name  string `json:"name,omitempty"`
}

type userKey struct{}

// OIDC signs people in with the authorization code flow and keeps their
// sessions. They are in memory only, so a restart sends people through the
// provider again.
type OIDC struct {
	config   OIDCConfig
	oauth    oauth2.Config
	verifier *oidc.IDTokenVerifier
	client   *http.Client
	csrf     *http.CrossOriginProtection

	mu       sync.Mutex
	sessions map[string]session
}

type session struct {
	user    User
	expires time.Time
}

// login is what a browser keeps while its person is at the provider. It binds
// the answer to the browser that asked.
type login struct {
	State    string `json:"state"`
	Nonce    string `json:"nonce"`
	Verifier string `json:"verifier"`
	Next     string `json:"next"`
}

// NewOIDC discovers the provider. The context has to live as long as the
// server, because the provider's keys are fetched with it.
func NewOIDC(ctx context.Context, config OIDCConfig) (*OIDC, error) {
	if !config.Enabled() {
		return nil, errors.New("OIDC is not configured")
	}
	if err := config.Validate(); err != nil {
		return nil, err
	}
	client := &http.Client{Timeout: 30 * time.Second}
	provider, err := oidc.NewProvider(oidc.ClientContext(ctx, client), config.Issuer)
	if err != nil {
		return nil, fmt.Errorf("discover OIDC provider %s: %w", config.Issuer, err)
	}
	return &OIDC{
		config: config,
		oauth: oauth2.Config{
			ClientID: config.ClientID, ClientSecret: config.ClientSecret, RedirectURL: config.RedirectURL,
			Endpoint: provider.Endpoint(), Scopes: []string{oidc.ScopeOpenID, "email", "profile"},
		},
		verifier: provider.Verifier(&oidc.Config{ClientID: config.ClientID}),
		client:   client,
		csrf:     http.NewCrossOriginProtection(),
		sessions: map[string]session{},
	}, nil
}

// RegisterHandlers mounts what has to answer before somebody is signed in.
func (o *OIDC) RegisterHandlers(mux *http.ServeMux) {
	mux.HandleFunc("GET /auth/login", o.login)
	mux.HandleFunc("GET "+callbackPath, o.callback)
	mux.HandleFunc("POST /auth/logout", o.logout)
	mux.Handle("GET /api/auth/config", o.configHandler())
}

// Protect requires a session. Everybody who has one can do everything.
func (o *OIDC) Protect(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, ok := o.user(r)
		if !ok {
			writeError(w, http.StatusUnauthorized, "authentication required")
			return
		}
		if err := o.csrf.Check(r); err != nil {
			writeError(w, http.StatusForbidden, "cross-origin request not allowed")
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), userKey{}, user)))
	})
}

// configHandler tells the browser how to sign in, and who is.
func (o *OIDC) configHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		response := struct {
			Enabled  bool   `json:"enabled"`
			Provider string `json:"provider"`
			User     *User  `json:"user,omitempty"`
		}{Enabled: true, Provider: "oidc"}
		if user, ok := o.user(r); ok {
			response.User = &user
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(w).Encode(response)
	})
}

func (o *OIDC) login(w http.ResponseWriter, r *http.Request) {
	verifier, challenge, err := oidcclient.GeneratePKCE()
	if err != nil {
		o.fail(w, http.StatusInternalServerError, "Sign-in could not start.", err)
		return
	}
	pending := login{
		State: oidcclient.RandomBase64(32), Nonce: oidcclient.RandomBase64(32),
		Verifier: verifier, Next: localPath(r.URL.Query().Get("next")),
	}
	value, err := json.Marshal(pending)
	if err != nil {
		o.fail(w, http.StatusInternalServerError, "Sign-in could not start.", err)
		return
	}
	o.setCookie(w, loginCookie, base64.RawURLEncoding.EncodeToString(value), loginTTL)
	http.Redirect(w, r, o.oauth.AuthCodeURL(pending.State,
		oidc.Nonce(pending.Nonce),
		oauth2.SetAuthURLParam("code_challenge", challenge),
		oauth2.SetAuthURLParam("code_challenge_method", "S256"),
	), http.StatusFound)
}

func (o *OIDC) callback(w http.ResponseWriter, r *http.Request) {
	pending, err := readLogin(r)
	o.setCookie(w, loginCookie, "", -1)
	query := r.URL.Query()
	if err != nil || subtle.ConstantTimeCompare([]byte(pending.State), []byte(query.Get("state"))) != 1 {
		o.fail(w, http.StatusBadRequest, "This sign-in is no longer valid. Open recon and sign in again.", err)
		return
	}
	if refusal := query.Get("error"); refusal != "" {
		o.fail(w, http.StatusUnauthorized, "The identity provider refused the sign-in: "+refusal, nil)
		return
	}

	ctx := oidc.ClientContext(r.Context(), o.client)
	tokens, err := o.oauth.Exchange(ctx, query.Get("code"), oauth2.VerifierOption(pending.Verifier))
	if err != nil {
		o.fail(w, http.StatusBadGateway, "The identity provider did not complete the sign-in.", err)
		return
	}
	raw, _ := tokens.Extra("id_token").(string)
	token, err := o.verifier.Verify(ctx, raw)
	if err == nil && subtle.ConstantTimeCompare([]byte(token.Nonce), []byte(pending.Nonce)) != 1 {
		err = errors.New("nonce mismatch")
	}
	if err != nil {
		o.fail(w, http.StatusUnauthorized, "The identity provider's answer could not be verified.", err)
		return
	}
	var identity claims
	if err := token.Claims(&identity); err != nil {
		o.fail(w, http.StatusUnauthorized, "The identity provider's answer could not be read.", err)
		return
	}
	user, err := o.config.authorize(identity)
	if err != nil {
		o.fail(w, http.StatusForbidden, "This account may not use recon.", err)
		return
	}

	o.setCookie(w, sessionCookie, o.start(user), sessionTTL)
	http.Redirect(w, r, pending.Next, http.StatusFound)
}

func (o *OIDC) logout(w http.ResponseWriter, r *http.Request) {
	if err := o.csrf.Check(r); err != nil {
		writeError(w, http.StatusForbidden, "cross-origin request not allowed")
		return
	}
	if cookie, err := r.Cookie(sessionCookie); err == nil {
		o.mu.Lock()
		delete(o.sessions, cookie.Value)
		o.mu.Unlock()
	}
	o.setCookie(w, sessionCookie, "", -1)
	w.WriteHeader(http.StatusNoContent)
}

// claims are what a verified token says about a person.
type claims struct {
	Email         string `json:"email"`
	EmailVerified bool   `json:"email_verified"`
	Name          string `json:"name"`
	HostedDomain  string `json:"hd"`
}

func (c OIDCConfig) authorize(identity claims) (User, error) {
	if !identity.EmailVerified {
		return User{}, fmt.Errorf("the provider has not verified the address %q", identity.Email)
	}
	local, domain, _ := strings.Cut(identity.Email, "@")
	if local == "" || !slices.Contains(c.AllowedDomains, strings.ToLower(domain)) {
		return User{}, fmt.Errorf("%q is not in an allowed domain", identity.Email)
	}
	// A personal Google account can have a company address, and outlives the
	// person's Workspace account. Only the Workspace's own accounts have hd.
	if c.Issuer == googleIssuer && !slices.Contains(c.AllowedDomains, strings.ToLower(identity.HostedDomain)) {
		return User{}, fmt.Errorf("%q is not a Google Workspace account of an allowed domain", identity.Email)
	}
	return User{Email: strings.ToLower(identity.Email), Name: identity.Name}, nil
}

func (o *OIDC) start(user User) string {
	id, now := oidcclient.RandomBase64(32), time.Now()
	o.mu.Lock()
	defer o.mu.Unlock()
	for old, session := range o.sessions {
		if now.After(session.expires) {
			delete(o.sessions, old)
		}
	}
	o.sessions[id] = session{user: user, expires: now.Add(sessionTTL)}
	return id
}

func (o *OIDC) user(r *http.Request) (User, bool) {
	cookie, err := r.Cookie(sessionCookie)
	if err != nil {
		return User{}, false
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	session, ok := o.sessions[cookie.Value]
	if !ok || time.Now().After(session.expires) {
		return User{}, false
	}
	return session.user, true
}

func (o *OIDC) setCookie(w http.ResponseWriter, name, value string, ttl time.Duration) {
	maxAge := int(ttl.Seconds())
	if ttl < 0 {
		maxAge = -1
	}
	http.SetCookie(w, &http.Cookie{
		Name: name, Value: value, Path: "/", MaxAge: maxAge, HttpOnly: true,
		Secure: strings.HasPrefix(o.config.RedirectURL, "https://"),
		// Strict would withhold the cookies on the way back from the provider.
		SameSite: http.SameSiteLaxMode,
	})
}

func (o *OIDC) fail(w http.ResponseWriter, status int, message string, err error) {
	if err != nil {
		logger.Warnf("OIDC sign-in: %s %v", message, err)
	}
	http.Error(w, message, status)
}

func readLogin(r *http.Request) (login, error) {
	cookie, err := r.Cookie(loginCookie)
	if err != nil {
		return login{}, err
	}
	value, err := base64.RawURLEncoding.DecodeString(cookie.Value)
	if err != nil {
		return login{}, err
	}
	var pending login
	if err := json.Unmarshal(value, &pending); err != nil {
		return login{}, err
	}
	if pending.State == "" || pending.Nonce == "" {
		return login{}, errors.New("incomplete sign-in cookie")
	}
	pending.Next = localPath(pending.Next)
	return pending, nil
}

// localPath keeps a page of this server, and turns everything else into "/".
// Browsers read a backslash as a slash and drop control characters.
func localPath(next string) string {
	if !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") || strings.HasPrefix(next, `/\`) {
		return "/"
	}
	// http.Redirect resolves "..", which can move a later backslash to the front.
	if strings.Contains(next, `\`) ||
		strings.ContainsFunc(next, func(r rune) bool { return r < ' ' || r == 0x7f }) {
		return "/"
	}
	return next
}
