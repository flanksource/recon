package auth_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/flanksource/clicky/remote/oidcclient"
	"github.com/go-jose/go-jose/v4"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/flanksource/recon/internal/auth"
)

func TestAuth(t *testing.T) {
	RegisterFailHandler(Fail)
	RunSpecs(t, "auth")
}

const (
	clientID     = "recon-client"
	clientSecret = "test-client-secret"
)

// identityProvider signs in everybody who asks, as the claims say.
type identityProvider struct {
	*httptest.Server
	signer jose.Signer
	claims map[string]any
	// tamper changes the token after it is signed.
	tamper func(string) string
	form   url.Values
	secret string
	query  url.Values
}

func newIdentityProvider() *identityProvider {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	Expect(err).NotTo(HaveOccurred())
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: jose.JSONWebKey{Key: key, KeyID: "test"}}, nil)
	Expect(err).NotTo(HaveOccurred())

	idp := &identityProvider{signer: signer}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                                idp.URL,
			"authorization_endpoint":                idp.URL + "/authorize",
			"token_endpoint":                        idp.URL + "/token",
			"jwks_uri":                              idp.URL + "/keys",
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	mux.HandleFunc("GET /keys", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{
			{Key: key.Public(), KeyID: "test", Algorithm: "RS256", Use: "sig"},
		}})
	})
	mux.HandleFunc("GET /authorize", func(w http.ResponseWriter, r *http.Request) {
		idp.query = r.URL.Query()
		http.Redirect(w, r, idp.query.Get("redirect_uri")+"?code=code&state="+url.QueryEscape(idp.query.Get("state")), http.StatusFound)
	})
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		idp.form = r.PostForm
		_, idp.secret, _ = r.BasicAuth()
		if idp.secret == "" {
			idp.secret = r.PostForm.Get("client_secret")
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "access", "token_type": "Bearer", "id_token": idp.token(),
		})
	})
	idp.Server = httptest.NewServer(mux)
	DeferCleanup(idp.Close)
	return idp
}

func (idp *identityProvider) token() string {
	claims := map[string]any{
		"iss": idp.URL, "aud": clientID, "sub": "42",
		"iat": time.Now().Unix(), "exp": time.Now().Add(time.Hour).Unix(),
		"nonce": idp.query.Get("nonce"),
		"email": "ada@example.com", "email_verified": true, "name": "Ada",
	}
	for name, value := range idp.claims {
		claims[name] = value
	}
	payload, err := json.Marshal(claims)
	Expect(err).NotTo(HaveOccurred())
	signed, err := idp.signer.Sign(payload)
	Expect(err).NotTo(HaveOccurred())
	token, err := signed.CompactSerialize()
	Expect(err).NotTo(HaveOccurred())
	if idp.tamper != nil {
		return idp.tamper(token)
	}
	return token
}

type app struct {
	*httptest.Server
	idp    *identityProvider
	client *http.Client
}

// newApp serves the sign-in in front of an API that answers with who asks.
func newApp() *app {
	idp := newIdentityProvider()
	mux := http.NewServeMux()
	server := httptest.NewServer(mux)
	DeferCleanup(server.Close)

	signIn, err := auth.NewOIDC(context.Background(), auth.OIDCConfig{
		Issuer: idp.URL, ClientID: clientID, ClientSecret: clientSecret,
		RedirectURL:    server.URL + "/auth/callback",
		AllowedDomains: []string{"example.com"},
	})
	Expect(err).NotTo(HaveOccurred())

	signIn.RegisterHandlers(mux)
	mux.Handle("/api/", signIn.Protect(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, auth.UserID(r.Context()))
	})))
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "page "+r.URL.RequestURI())
	})

	jar, err := cookiejar.New(nil)
	Expect(err).NotTo(HaveOccurred())
	return &app{Server: server, idp: idp, client: &http.Client{Jar: jar}}
}

func (a *app) get(path string) (int, string) {
	response, err := a.client.Get(a.URL + path)
	Expect(err).NotTo(HaveOccurred())
	return read(response)
}

func (a *app) send(method, path string, header http.Header) (int, string) {
	request, err := http.NewRequest(method, a.URL+path, nil)
	Expect(err).NotTo(HaveOccurred())
	for name, values := range header {
		request.Header[name] = values
	}
	response, err := a.client.Do(request)
	Expect(err).NotTo(HaveOccurred())
	return read(response)
}

func read(response *http.Response) (int, string) {
	defer func() { _ = response.Body.Close() }()
	body, err := io.ReadAll(response.Body)
	Expect(err).NotTo(HaveOccurred())
	return response.StatusCode, string(body)
}

var _ = Describe("OIDC sign-in", func() {
	It("refuses the API without a session", func() {
		status, body := newApp().get("/api/v1/scan")
		Expect(status).To(Equal(http.StatusUnauthorized))
		Expect(body).To(ContainSubstring("authentication required"))
	})

	It("signs a person in, returns them to their page and names them to the API", func() {
		app := newApp()
		status, body := app.get("/auth/login?next=" + url.QueryEscape("/scans?phase=done"))
		Expect(status).To(Equal(http.StatusOK))
		Expect(body).To(Equal("page /scans?phase=done"))

		status, body = app.get("/api/v1/scan")
		Expect(status).To(Equal(http.StatusOK))
		Expect(body).To(Equal("ada@example.com"))
	})

	It("proves to the provider who the client is, with PKCE and its secret", func() {
		app := newApp()
		app.get("/auth/login")
		Expect(app.idp.secret).To(Equal(clientSecret))
		Expect(app.idp.query.Get("code_challenge_method")).To(Equal("S256"))
		Expect(oidcclient.PKCEChallenge(app.idp.form.Get("code_verifier"))).To(Equal(app.idp.query.Get("code_challenge")))
	})

	It("ends the session at sign-out", func() {
		app := newApp()
		app.get("/auth/login")
		status, _ := app.send(http.MethodPost, "/auth/logout", nil)
		Expect(status).To(Equal(http.StatusNoContent))
		status, _ = app.get("/api/v1/scan")
		Expect(status).To(Equal(http.StatusUnauthorized))
	})

	DescribeTable("refuses who the provider doesn't vouch for", func(status int, claims map[string]any, tamper func(string) string) {
		app := newApp()
		app.idp.claims, app.idp.tamper = claims, tamper
		got, _ := app.get("/auth/login")
		Expect(got).To(Equal(status))
		got, _ = app.get("/api/v1/scan")
		Expect(got).To(Equal(http.StatusUnauthorized))
	},
		Entry("another domain", http.StatusForbidden, map[string]any{"email": "eve@evil.example"}, nil),
		Entry("a domain that ends like an allowed one", http.StatusForbidden, map[string]any{"email": "eve@notexample.com"}, nil),
		Entry("a subdomain", http.StatusForbidden, map[string]any{"email": "eve@sub.example.com"}, nil),
		Entry("an address with two @", http.StatusForbidden, map[string]any{"email": "eve@evil.example@"}, nil),
		Entry("an unverified address", http.StatusForbidden, map[string]any{"email_verified": false}, nil),
		Entry("no address", http.StatusForbidden, map[string]any{"email": ""}, nil),
		Entry("another nonce", http.StatusUnauthorized, map[string]any{"nonce": "other"}, nil),
		Entry("another audience", http.StatusUnauthorized, map[string]any{"aud": "other"}, nil),
		Entry("another issuer", http.StatusUnauthorized, map[string]any{"iss": "https://evil.example"}, nil),
		Entry("an expired token", http.StatusUnauthorized, map[string]any{"exp": time.Now().Add(-time.Hour).Unix()}, nil),
		Entry("a bad signature", http.StatusUnauthorized, nil, func(token string) string {
			return token[:strings.LastIndex(token, ".")] + "." + strings.Repeat("A", 342)
		}),
	)

	It("refuses a callback that this browser didn't start", func() {
		app := newApp()
		status, _ := app.get("/auth/callback?code=code&state=forged")
		Expect(status).To(Equal(http.StatusBadRequest))
		Expect(app.idp.form).To(BeNil(), "the code must not be exchanged")
	})

	It("reports a refusal by the provider", func() {
		app := newApp()
		app.client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		response, err := app.client.Get(app.URL + "/auth/login")
		Expect(err).NotTo(HaveOccurred())
		location, err := response.Location()
		Expect(err).NotTo(HaveOccurred())
		status, body := app.get("/auth/callback?error=access_denied&state=" + url.QueryEscape(location.Query().Get("state")))
		Expect(status).To(Equal(http.StatusUnauthorized))
		Expect(body).To(ContainSubstring("access_denied"))
	})

	DescribeTable("never sends people to another site", func(next string) {
		_, body := newApp().get("/auth/login?next=" + url.QueryEscape(next))
		Expect(body).To(Equal("page /"))
	},
		Entry("a URL", "https://evil.example/"),
		Entry("a URL without a scheme", "//evil.example/"),
		Entry("a backslash", `/\evil.example/`),
		Entry("a backslash that moves to the front", `/x/../\evil.example/`),
		Entry("a tab that browsers drop", "/\t/evil.example/"),
		Entry("a relative path", "evil"),
	)

	It("refuses a change that another site sends with the person's cookie", func() {
		app := newApp()
		app.get("/auth/login")
		crossSite := http.Header{"Sec-Fetch-Site": {"cross-site"}}
		status, _ := app.send(http.MethodPost, "/api/v1/scan", crossSite)
		Expect(status).To(Equal(http.StatusForbidden))
		status, _ = app.send(http.MethodPost, "/auth/logout", crossSite)
		Expect(status).To(Equal(http.StatusForbidden))
		status, _ = app.send(http.MethodPost, "/api/v1/scan", http.Header{"Sec-Fetch-Site": {"same-origin"}})
		Expect(status).To(Equal(http.StatusOK))
	})
})

var _ = Describe("OIDC settings", func() {
	settings := map[string]string{
		auth.EnvOIDCIssuer: "https://idp.example.com", auth.EnvOIDCClientID: "id", auth.EnvOIDCClientSecret: "secret",
		auth.EnvOIDCRedirectURL: "https://recon.example.com/auth/callback", auth.EnvOIDCAllowedDomains: "Example.com, example.org",
	}
	read := func(change map[string]string) (auth.OIDCConfig, error) {
		return auth.OIDCFromEnvironment(func(name string) (string, bool) {
			if value, ok := change[name]; ok {
				return value, true
			}
			value, ok := settings[name]
			return value, ok
		})
	}

	It("reads them", func() {
		Expect(read(nil)).To(Equal(auth.OIDCConfig{
			Issuer: "https://idp.example.com", ClientID: "id", ClientSecret: "secret",
			RedirectURL:    "https://recon.example.com/auth/callback",
			AllowedDomains: []string{"example.com", "example.org"},
		}))
	})

	It("is off without any", func() {
		config, err := auth.OIDCFromEnvironment(func(string) (string, bool) { return "", false })
		Expect(err).NotTo(HaveOccurred())
		Expect(config.Enabled()).To(BeFalse())
	})

	DescribeTable("refuses", func(change map[string]string, message string) {
		_, err := read(change)
		Expect(err).To(MatchError(ContainSubstring(message)))
	},
		Entry("a missing secret", map[string]string{auth.EnvOIDCClientSecret: ""}, auth.EnvOIDCClientSecret),
		Entry("no domains, which would let in every account of the provider", map[string]string{auth.EnvOIDCAllowedDomains: " , "}, auth.EnvOIDCAllowedDomains),
		Entry("another callback path", map[string]string{auth.EnvOIDCRedirectURL: "https://recon.example.com/"}, "/auth/callback"),
		Entry("a callback without encryption", map[string]string{auth.EnvOIDCRedirectURL: "http://recon.example.com/auth/callback"}, "https"),
	)

	It("allows a callback without encryption on this machine", func() {
		_, err := read(map[string]string{auth.EnvOIDCRedirectURL: "http://localhost:8280/auth/callback"})
		Expect(err).NotTo(HaveOccurred())
	})
})
