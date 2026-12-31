package auth

import (
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

var _ = Describe("Google accounts", func() {
	google := OIDCConfig{Issuer: googleIssuer, AllowedDomains: []string{"example.com"}}

	It("lets in the Workspace's accounts", func() {
		Expect(google.authorize(claims{Email: "Ada@Example.com", EmailVerified: true, HostedDomain: "example.com", Name: "Ada"})).
			To(Equal(User{Email: "ada@example.com", Name: "Ada"}))
	})

	DescribeTable("refuses a company address that isn't in the Workspace", func(hostedDomain string) {
		_, err := google.authorize(claims{Email: "ada@example.com", EmailVerified: true, HostedDomain: hostedDomain})
		Expect(err).To(MatchError(ContainSubstring("not a Google Workspace account")))
	},
		Entry("a personal account", ""),
		Entry("another Workspace", "evil.example"),
	)
})
