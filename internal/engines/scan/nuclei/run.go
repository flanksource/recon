package nuclei

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"time"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/gologger/levels"
	"github.com/projectdiscovery/gologger/writer"
	nuclei "github.com/projectdiscovery/nuclei/v3/lib"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"

	"github.com/flanksource/recon/internal/api"
	"github.com/flanksource/recon/internal/ocsf"
	"github.com/flanksource/recon/internal/engines"
	"github.com/flanksource/recon/internal/engines/scan"
)

// EngineName is what this engine is called, in the one place that decides it.
//
// Not to be confused with a nuclei result.s `type`, which is the protocol a
// template spoke — http, dns, ssl. Both used to be written to the same column.
const EngineName = "nuclei"

// Run executes one scan in this process.
//
// Nuclei is linked in rather than spawned, so there is no output to parse and no
// exit code to interpret: findings arrive as values, progress as counters, and
// cancellation is the context. What the runtime still gets on disk is the JSONL
// result file, written here — it is the run's evidence, and it outlives the
// process that produced it.
func (Engine) Run(ctx context.Context, run engines.Run, sink scan.Sink) error {
	opts, err := Options(run.Config)
	if err != nil {
		return err
	}

	// -max-time is a process soft-kill on the command line. There is no process
	// to kill here, so it becomes the deadline it always meant.
	if limit, ok := run.Config["max-time"].(string); ok && limit != "" {
		budget, err := time.ParseDuration(limit)
		if err != nil {
			return fmt.Errorf("nuclei option \"max-time\": not a duration: %w", err)
		}
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, budget)
		defer cancel()
	}

	targets, err := os.Open(run.In)
	if err != nil {
		return fmt.Errorf("read scan input: %w", err)
	}
	defer func() { _ = targets.Close() }()

	results, err := os.Create(run.Out)
	if err != nil {
		return fmt.Errorf("create findings file: %w", err)
	}
	defer func() { _ = results.Close() }()

	// Traffic is counted for every scan rather than behind nuclei's -http-stats
	// flag. That flag is read by nuclei's own command-line runner, which recon
	// does not go through, so honouring it would mean carrying an option that
	// only ever switched on a panel the scan page shows unconditionally.
	traffic := newHTTPStats()

	engine, err := nuclei.NewNucleiEngineCtx(ctx,
		nuclei.WithOptions(opts),
		nuclei.UseStatsWriter(newProgress(sink, traffic)),
		nuclei.UseOutputWriter(traffic),
		nuclei.WithLogger(sinkLogger(sink)),
		// A scan must never rewrite the templates underneath itself: the preview
		// the user approved was computed against what is on disk now. This is the
		// option that does it — WithTemplateUpdateCallback's disable flag is
		// stored but never read by the SDK (nuclei v3.11.1).
		nuclei.DisableUpdateCheck(),
	)
	if err != nil {
		return fmt.Errorf("configure nuclei: %w", err)
	}
	defer engine.Close()

	// Never probed. Probing exists to find a scheme for a bare host, and it does
	// so by prepending one unconditionally — nuclei's ProbeURL does not notice an
	// input that already has one. Recon resolves every endpoint to a full URL
	// before it gets here, so probing would turn http://host:5000 into
	// http://http://host:5000 and every finding would name a host that does not
	// exist.
	engine.LoadTargetsFromReader(targets, false)

	// Every endpoint the run was pointed at, recorded whether or not a template
	// fires against it. Read from the same file nuclei was handed rather than
	// synthesised from the findings, because findings only exist where
	// something was wrong: an endpoint nothing matched would otherwise be
	// indistinguishable from one that was never scanned.
	//
	// No verdicts. A template that matched nothing did not pass — that is
	// already this codebase's position in api.ScanStats.PassRecorded — so
	// nothing here ever resolves an earlier finding, and an open finding on a
	// nuclei endpoint stays open with an ageing last_seen, which is the truth.
	if err := emitEndpoints(run.In, sink); err != nil {
		return err
	}

	collected := newCollector(sink, results)
	err = engine.ExecuteCallbackWithCtx(ctx, collected.Event)

	// Reported even when the scan failed: what it skipped is usually why.
	if reportErr := collected.Report(); err == nil && reportErr != nil {
		return fmt.Errorf("record findings: %w", reportErr)
	}
	if err != nil {
		return fmt.Errorf("nuclei scan: %w", err)
	}
	return nil
}

// convert turns one nuclei result into the record written to disk and the
// normalised finding the UI renders.
//
// Both come from the same event so they cannot disagree. The record keeps
// nuclei's own JSON shape — the result file is read by things that are not
// recon — minus the base64 copy of the whole template nuclei attaches to every
// finding, which is large and which nothing reads.
func convert(event *output.ResultEvent) (map[string]any, api.Finding, error) {
	raw := map[string]any{}
	if encoded, err := json.Marshal(event); err == nil {
		_ = json.Unmarshal(encoded, &raw)
		delete(raw, "template-encoded")
	}

	name := event.Info.Name
	if name == "" {
		name = event.TemplateID
	}

	var reference []string
	if event.Info.Reference != nil {
		reference = event.Info.Reference.ToSlice()
	}

	host := hostOf(event)
	resource, err := resultResource(event)
	if err != nil {
		return nil, api.Finding{}, err
	}

	tags := orEmpty(event.Info.Tags.ToSlice())
	matched := firstNonEmpty(event.Matched, event.URL, host)

	evidences, err := eventEvidence(event, matched)
	if err != nil {
		return nil, api.Finding{}, err
	}

	finding := api.Finding{
		DetectionFinding: ocsf.DetectionFinding{
			ClassUID:    ocsf.ClassUID,
			CategoryUID: ocsf.CategoryUID,
			ActivityID:  ocsf.ActivityIDCreate,
			TypeUID:     ocsf.TypeUID(ocsf.ActivityIDCreate),
			SeverityID:  api.SeverityID(api.ParseSeverity(event.Info.SeverityHolder.Severity.String())),
			StatusID:    ocsf.StatusIDNew,
			Time:        event.Timestamp.UnixMilli(),
			IsAlert:     true,

			FindingInfo: &ocsf.FindingInfo{
				UID:     event.TemplateID,
				Title:   name,
				Desc:    event.Info.Description,
				Types:   tags,
				SrcURL:  firstNonEmpty(reference...),
				UIDAlt:  event.TemplatePath,
			},
			// No profile: nuclei probes a URL, so it has no cloud account to
			// name and must not be held to declaring one.
			Metadata: &ocsf.Metadata{
				Version:   ocsf.Version,
				EventCode: event.TemplateID,
				Product: &ocsf.Product{
					Name:       EngineName,
					VendorName: api.Vendor,
				},
			},
			Impact:    event.Info.Impact,
			Evidences: evidences,
			// The protocol the template spoke, which used to be stored in the
			// column named for the engine — where prowler wrote "prowler" and
			// nuclei wrote "http", so one column meant two things.
			Unmapped: eventUnmapped(event),
		},
		CheckID:   event.TemplateID,
		Engine:    EngineName,
		Host:      host,
		MatchedAt: matched,
		Tags:      tags,
		Resources: []api.ResourceRef{resource.Ref()},
	}
	if event.Info.Remediation != "" || len(reference) > 0 {
		finding.Remediation = &ocsf.Remediation{
			Desc:       event.Info.Remediation,
			References: reference,
		}
	}
	return raw, finding, nil
}

// eventEvidence is what nuclei saw, in the place OCSF defines for it.
//
// An evidence entry has to carry one of the attributes OCSF's at_least_one
// constraint names, so a finding with no exchange to show produces no entry
// rather than an empty one that would fail validation.
func eventEvidence(event *output.ResultEvent, matched string) ([]ocsf.Evidences, error) {
	evidence := ocsf.Evidences{Name: event.MatcherName}
	if matched != "" {
		evidence.URL = &ocsf.URL{URLString: matched}
	}
	endpoint, err := resolvedEndpoint(event)
	if err != nil {
		return nil, err
	}
	evidence.DstEndpoint = endpoint
	if event.Request != "" {
		evidence.HTTPRequest = &ocsf.HTTPRequest{Args: event.Request}
	}
	if event.Response != "" {
		evidence.HTTPResponse = &ocsf.HTTPResponse{Message: event.Response}
	}
	if event.CURLCommand != "" || len(event.ExtractedResults) > 0 {
		data := map[string]any{}
		if event.CURLCommand != "" {
			data["curl"] = event.CURLCommand
		}
		if len(event.ExtractedResults) > 0 {
			data["extracted"] = event.ExtractedResults
		}
		if encoded, err := json.Marshal(data); err == nil {
			evidence.Data = encoded
		}
	}
	if evidence.URL == nil && evidence.HTTPRequest == nil &&
		evidence.HTTPResponse == nil && evidence.Data == nil {
		return nil, nil
	}
	return []ocsf.Evidences{evidence}, nil
}

// resolvedEndpoint is the address the template actually reached, which a URL
// alone does not say: behind a load balancer or a wildcard DNS record, which of
// several hosts answered is the fact that makes a finding reproducible.
func resolvedEndpoint(event *output.ResultEvent) (*ocsf.NetworkEndpoint, error) {
	if event.IP == "" && event.Port == "" {
		return nil, nil
	}
	endpoint := &ocsf.NetworkEndpoint{IP: event.IP, Hostname: event.Host}
	if event.Port != "" {
		port, err := strconv.Atoi(event.Port)
		if err != nil {
			return nil, fmt.Errorf("nuclei result %s reported port %q, which is not a number: %w",
				event.TemplateID, event.Port, err)
		}
		endpoint.Port = port
	}
	return endpoint, nil
}

// eventUnmapped keeps what nuclei reports that OCSF has no field for.
func eventUnmapped(event *output.ResultEvent) map[string]any {
	unmapped := map[string]any{}
	if event.Type != "" {
		unmapped["protocol"] = event.Type
	}
	if event.MatcherName != "" {
		unmapped["matcher_name"] = event.MatcherName
	}
	if len(event.Info.Authors.ToSlice()) > 0 {
		unmapped["authors"] = event.Info.Authors.ToSlice()
	}
	if len(unmapped) == 0 {
		return nil
	}
	return unmapped
}

func resultResource(event *output.ResultEvent) (api.Resource, error) {
	identity := event.URL
	if identity == "" && event.Type != "http" && event.Type != "https" {
		identity = event.Host
	}
	if identity == "" {
		return api.Resource{}, fmt.Errorf("nuclei result %s has no canonical input URL", event.TemplateID)
	}
	return endpointResource(identity), nil
}

// sinkLogger routes nuclei's own logging into the run's output stream, which is
// what the live console renders. Without it a linked-in scan would be silent
// where the subprocess was chatty, and "nothing is happening" and "it is
// working" would look identical.
func sinkLogger(sink scan.Sink) *gologger.Logger {
	logger := gologger.DefaultLogger
	instance := &gologger.Logger{}
	*instance = *logger
	instance.SetMaxLevel(levels.LevelInfo)
	instance.SetWriter(&sinkWriter{sink: sink})
	return instance
}

type sinkWriter struct {
	sink scan.Sink
}

func (w *sinkWriter) Write(data []byte, level levels.Level) {
	if len(data) == 0 {
		return
	}
	w.sink.Log(string(data) + "\n")
}

var _ writer.Writer = (*sinkWriter)(nil)

// hostOf names the host a result concerns. Nuclei leaves Host unset on some
// protocols, where the only address is the URL the template matched at.
func hostOf(event *output.ResultEvent) string {
	if event.Host != "" {
		return event.Host
	}
	return engines.HostOf(firstNonEmpty(event.Matched, event.URL))
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return ""
}

func orEmpty(values []string) []string {
	if values == nil {
		return []string{}
	}
	return values
}
