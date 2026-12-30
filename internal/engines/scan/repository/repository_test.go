package repository

import (
	"testing"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/flanksource/recon/internal/api"
	"github.com/flanksource/recon/internal/engines"
)

func TestRepository(t *testing.T) {
	RegisterFailHandler(Fail)
	RunSpecs(t, "repository")
}

func subject(arguments map[string]any) engines.ProviderContext {
	return engines.ProviderContext{
		ID: "acme-api", Provider: Provider, CredentialMode: api.CredentialAmbient, Arguments: arguments,
	}
}

var _ = Describe("a git-repository target", func() {
	It("reads the revision it names", func() {
		targets, err := Targets("osv-scanner", []engines.ProviderContext{
			subject(map[string]any{"repository": " https://github.com/acme/api.git ", "commit": "abc123"}),
		})
		Expect(err).ToNot(HaveOccurred())
		Expect(targets).To(Equal([]Target{{
			ID: "acme-api", URL: "https://github.com/acme/api.git", RefKind: "commit", Ref: "abc123",
		}}))
	})

	DescribeTable("refuses a target it could only guess at",
		func(arguments map[string]any, message string) {
			_, err := Targets("osv-scanner", []engines.ProviderContext{subject(arguments)})
			Expect(err).To(MatchError(ContainSubstring(message)))
		},
		Entry("no repository", map[string]any{"repository": " "}, "repository is required"),
		Entry("two revisions", map[string]any{"repository": "u", "branch": "main", "tag": "v1"}, "names both a tag and a branch"),
	)

	It("refuses a duplicate, an empty run and another provider's target", func() {
		one := subject(map[string]any{"repository": "u"})
		_, err := Targets("osv-scanner", []engines.ProviderContext{one, one})
		Expect(err).To(MatchError(ContainSubstring("duplicate provider context")))

		_, err = Targets("osv-scanner", nil)
		Expect(err).To(MatchError(ContainSubstring("no in-memory provider contexts")))

		one.Provider = "container-image"
		_, err = Targets("osv-scanner", []engines.ProviderContext{one})
		Expect(err).To(MatchError(ContainSubstring("uses provider container-image, not git-repository")))
	})

	It("is one resource however the clone URL is spelled", func() {
		key := Resource("acme-api", "https://github.com/acme/api").Key()
		Expect(key).To(Equal(api.ResourceKey{Provider: "git", Scope: "acme-api", UID: "https://github.com/acme/api"}))
		Expect(Resource("acme-api", "https://github.com/acme/api.git").Key()).To(Equal(key))
		Expect(Resource("acme-api", "https://github.com/acme/api/").Key()).To(Equal(key))
	})
})
