package install

import (
	"strings"
	"testing"

	"github.com/zoncaesaradmin/appliance-ctl/internal/bundle"
)

type sharedImageEntrySource struct {
	entries []bundle.Entry
}

func (s sharedImageEntrySource) Entries(component string) []bundle.Entry {
	if component != "oci-images" {
		return nil
	}
	return s.entries
}

func TestRequiredOfferingSvcImageReferenceAllowsIdenticalPackDuplicates(t *testing.T) {
	ref := "registry.local/offering-svc@sha256:" + strings.Repeat("a", 64)
	got, err := requiredOfferingSvcImageReference(sharedImageEntrySource{entries: []bundle.Entry{
		{Component: "oci-images", ImageReference: ref},
		{Component: "oci-images", ImageReference: ref},
	}})
	if err != nil {
		t.Fatalf("identical shared offering image references should resolve: %v", err)
	}
	if got != ref {
		t.Fatalf("resolved offering image = %q, want %q", got, ref)
	}
}

func TestRequiredOfferingSvcImageReferenceRejectsConflictingPackReferences(t *testing.T) {
	refA := "registry.local/offering-svc@sha256:" + strings.Repeat("a", 64)
	refB := "registry.local/offering-svc@sha256:" + strings.Repeat("b", 64)
	if _, err := requiredOfferingSvcImageReference(sharedImageEntrySource{entries: []bundle.Entry{
		{Component: "oci-images", ImageReference: refA},
		{Component: "oci-images", ImageReference: refB},
	}}); err == nil {
		t.Fatal("conflicting offering image references should be rejected")
	}
}
