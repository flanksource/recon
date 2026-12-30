package repository

import (
	"slices"

	"github.com/flanksource/recon/internal/api"
	"github.com/flanksource/recon/internal/ocsf"
)

// Record is what an engine reports about a repository, before it is rendered as
// an OCSF Detection Finding.
type Record struct {
	Engine      string
	Target      Target
	CheckID     string
	Title       string
	Desc        string
	Severity    api.Severity
	Class       string
	MatchedAt   string
	Tags        []string
	Time        int64
	Remediation string
	References  []string
	Vulnerable  []ocsf.Vulnerability
}

// Finding renders the record against the repository's shared resource.
func (r Record) Finding() api.Finding {
	tags := slices.Clone(r.Tags)
	slices.Sort(tags)
	tags = slices.Compact(tags)

	finding := api.Finding{
		DetectionFinding: ocsf.DetectionFinding{
			ClassUID:    ocsf.ClassUID,
			CategoryUID: ocsf.CategoryUID,
			ActivityID:  ocsf.ActivityIDCreate,
			TypeUID:     ocsf.TypeUID(ocsf.ActivityIDCreate),
			SeverityID:  api.SeverityID(r.Severity),
			StatusID:    ocsf.StatusIDNew,
			Time:        r.Time,
			FindingInfo: &ocsf.FindingInfo{
				UID: r.CheckID, Title: r.Title, Desc: r.Desc,
				Types: append([]string{r.Class}, tags...),
			},
			Metadata: &ocsf.Metadata{
				Version:   ocsf.Version,
				EventCode: r.CheckID,
				Product:   &ocsf.Product{Name: r.Engine, VendorName: api.Vendor},
			},
			Vulnerabilities: r.Vulnerable,
		},
		TargetID:  r.Target.ID,
		CheckID:   r.CheckID,
		Engine:    r.Engine,
		Host:      Normalize(r.Target.URL),
		MatchedAt: r.MatchedAt,
		Tags:      tags,
		Resources: []api.ResourceRef{Resource(r.Target.ID, r.Target.URL).Ref()},
	}
	if r.Remediation != "" || len(r.References) > 0 {
		finding.Remediation = &ocsf.Remediation{Desc: r.Remediation, References: r.References}
	}
	return finding
}
