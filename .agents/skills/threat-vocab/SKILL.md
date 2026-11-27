---
name: threat-vocab
description: Design, review, or apply a consistent threat vocabulary to recon's security checks and findings. Use when classifying exposures, weaknesses, vulnerabilities, or possible attacker behavior across scanner sources.
---

# Threat vocabulary

Build or apply a consistent vocabulary for the security condition a check describes, while preserving what its evidence actually establishes. Use the requested vocabulary or an existing project convention when one exists. Recon does not currently define a canonical cross-engine threat taxonomy; identify new terms as proposals, not established product fields.

## Understand the source

1. Establish whether the input is a check definition, a historical finding, or a current finding state. A check describes what could be detected; a finding normally records evidence from a run; a state is the latest verdict for a resource, engine, and check. A `synthetic` finding describes the check rather than observed evidence. A check's existence or a resolved state does not prove a present exposure, and an old open state need not reflect the current situation.
2. Inspect the relevant source and scope: the engine and `checkId`, template or control definition, title, description, tags, resource, status, evidence, and references. For recon records, start with `internal/api/finding.go`, `internal/api/finding_state.go`, `internal/api/template.go`, and the relevant adapter under `internal/engines/scan/`. Check the original engine artifact when the normalized record omits detail.
3. Distinguish the observed condition from its possible consequences and from any actual adversary activity. Keep the source's stated severity and lifecycle separate from the threat category. If evidence is missing or contradictory, say what is unknown and leave the mapping unresolved rather than guessing.

`Finding` embeds an OCSF Detection Finding: `finding_info` holds the check description, `evidences` the supporting artifacts, `resources` the subjects, and `vulnerabilities` the vulnerability classifications. Recon's `tags` also appear in `finding_info.types`; they include scanner-specific labels and are not a canonical taxonomy. Prowler may also supply categories in `unmapped`; Trivy can place CWE IDs in tags. Inspect each engine rather than assuming identical coverage or semantics.

## Define or map terms

- Keep separate dimensions for the affected asset, exposed condition or weakness, attacker action, potential impact, and severity or lifecycle. A single finding can support more than one term, but assign only those its evidence supports.
- For a new vocabulary, give each term a stable identifier, human label, definition, inclusion and exclusion boundaries, and representative examples. Reuse compatible existing terms and aliases; propose additions only for material gaps. Record relationships to external standards separately from the local term.
- Map to the most specific supported term. Record the original engine and check ID, the source evidence or reference, the chosen term, and whether the mapping is directly stated or inferred. Report ambiguous and unmapped inputs with the missing evidence or competing interpretations.
- Treat [CVE](https://www.cve.org/) as a specific disclosed vulnerability, [CWE](https://cwe.mitre.org/) as a weakness category, and [MITRE ATT&CK](https://attack.mitre.org/resources/faq/) as adversary tactics and techniques. A weakness does not imply a CVE, and a possible ATT&CK technique does not prove exploitation. Verify an external identifier and its meaning against its authoritative source before asserting the mapping.
- Keep current OCSF constraints and provenance when a requested implementation changes persisted records: inspect `internal/ocsf/validate.go` and the generated schema. In particular, do not put both `cve` and `cwe` on the same vulnerability object; a CWE associated with a CVE may be represented within the CVE object. Do not replace source tags, alter check or resource identity, change severity, or modify lifecycle state merely to classify a finding.

## Check the result

When designing a vocabulary or mapping a collection, test proposed terms against representative checks from the requested scope, including an ambiguous or unmapped case. Check both overly broad and overly narrow matches and state any limits on coverage. For each mapped item, present the source, supported term, evidence, confidence, and any unresolved alternatives in the format the user requested.

For example, `templates/cloud/gcs-public-bucket.yaml` describes a check for anonymous bucket listing and explicitly names CWE-284. It supports a proposed public-access exposure category and a source-provided weakness reference; the template alone does not establish that a bucket is currently exposed or that data was stolen. `templates/baseline/security-headers.yaml` tests several different header conditions, so its check description alone does not establish which specific header failed in a given run.

Classifying supplied evidence does not require running a scan or changing the database. When using a live datastore or making persistent changes, verify which environment the command selects and whether it applies migrations. Do not expose secrets or sensitive evidence in the resulting vocabulary or examples.
