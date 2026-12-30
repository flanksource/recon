package catalog

import (
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"sync"
)

// The catalogue is not committed. Images and tagged releases generate it from
// the pinned Prowler commit; catalog.generated.txt is what lets every other build
// compile without it.
//
//go:generate go run ../../../../../hack/gen-prowler -repo ../../../../.. -catalog

//go:embed catalog.generated.*
var generated embed.FS

// ArtifactPath is the generated catalogue's file within this package.
const ArtifactPath = "catalog.generated.json.xz"

// ErrNotGenerated reports a build made without the catalogue.
var ErrNotGenerated = errors.New(
	"this build has no Prowler check catalogue: run `go generate ./internal/engines/scan/prowler/catalog` and rebuild")

var loadEmbedded = newEmbeddedLoader(generated)

func newEmbeddedLoader(source fs.FS) func() (*Catalog, error) {
	return sync.OnceValues(func() (*Catalog, error) {
		data, err := fs.ReadFile(source, ArtifactPath)
		if errors.Is(err, fs.ErrNotExist) {
			return nil, ErrNotGenerated
		}
		if err != nil {
			return nil, fmt.Errorf("read the embedded prowler catalogue: %w", err)
		}
		loaded, err := Unmarshal(data)
		if err != nil {
			return nil, err
		}
		if err := loaded.ValidatePinned(); err != nil {
			return nil, err
		}
		return loaded, nil
	})
}

func Embedded() (*Catalog, error) { return loadEmbedded() }

// Generated reports whether this build has the catalogue, without loading it.
func Generated() bool {
	_, err := fs.Stat(generated, ArtifactPath)
	return err == nil
}
