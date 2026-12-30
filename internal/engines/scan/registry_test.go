package scan

import (
	"testing"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/flanksource/recon/internal/engines"
)

func TestScan(t *testing.T) {
	RegisterFailHandler(Fail)
	RunSpecs(t, "scan engines")
}

// providerEngine is an engine reduced to what provider resolution reads.
type providerEngine struct {
	Engine
	spec engines.Spec
}

func (e providerEngine) Spec() engines.Spec { return e.spec }

func reading(name, field string) Engine {
	context := engines.JSONSchema{"properties": engines.JSONSchema{field: engines.JSONSchema{"type": "string"}}}
	return providerEngine{spec: engines.Spec{Name: name, Options: engines.OptionCatalog{
		Discriminator: "provider",
		Variants:      []engines.OptionVariant{{ID: "git-repository", ContextSchema: &context}},
	}}}
}

var _ = Describe("resolving the engine for a provider", func() {
	It("lets engines that agree on the context share one", func() {
		engine, err := sharedEngine("git-repository", []Engine{reading("one", "repository"), reading("two", "repository")})
		Expect(err).ToNot(HaveOccurred())
		Expect(engine.Spec().Name).To(Equal("one"))
	})

	It("refuses engines that disagree, naming both", func() {
		_, err := sharedEngine("git-repository", []Engine{reading("one", "repository"), reading("two", "url")})
		Expect(err).To(MatchError(`scan engines one and two define different context options for provider "git-repository"`))
	})

	It("says when nothing reads the provider", func() {
		_, err := sharedEngine("floppy-disk", []Engine{reading("one", "repository")})
		Expect(err).To(MatchError(ContainSubstring("no scan engine defines context options")))
	})
})
