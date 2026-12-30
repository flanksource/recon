{{- define "recon.fullname" -}}
{{- if contains .Chart.Name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name .Chart.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}

{{- define "recon.selectorLabels" -}}
app.kubernetes.io/name: {{ .Chart.Name }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "recon.serviceAccountName" -}}
{{- if .Values.serviceAccount.create -}}
{{- default (include "recon.fullname" .) .Values.serviceAccount.name -}}
{{- else -}}
{{- default "default" .Values.serviceAccount.name -}}
{{- end -}}
{{- end -}}

{{/*
The facet server reconctl forwards renders to. The subchart's Service name
mirrors facet.fullname in the flanksource/facet chart.
*/}}
{{- define "recon.facetURL" -}}
{{- $facet := .Values.facet -}}
{{- if $facet.enabled -}}
{{- if $facet.url -}}
{{- fail "facet.url points at an external facet server, so set facet.enabled=false to stop deploying one" -}}
{{- end -}}
{{- $name := "" -}}
{{- if $facet.fullnameOverride -}}
{{- $name = $facet.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- $base := default "facet" $facet.nameOverride -}}
{{- if contains $base .Release.Name -}}
{{- $name = .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- $name = printf "%s-%s" .Release.Name $base | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}
{{- $port := 3010 -}}
{{- if and $facet.service $facet.service.port -}}
{{- $port = $facet.service.port -}}
{{- end -}}
{{- printf "http://%s:%v" $name $port -}}
{{- else -}}
{{- $facet.url -}}
{{- end -}}
{{- end -}}

{{- define "recon.validateDatabase" -}}
{{- if and .Values.database.url .Values.database.existingSecret.name -}}
{{- fail "set database.url or database.existingSecret, not both" -}}
{{- end -}}
{{- if and .Values.database.existingSecret.name (not .Values.database.existingSecret.key) -}}
{{- fail "database.existingSecret.key is required with database.existingSecret.name" -}}
{{- end -}}
{{- end -}}

{{- define "recon.dataClaimName" -}}
{{- default (include "recon.fullname" .) .Values.persistence.existingClaim -}}
{{- end -}}

{{/*
The kubelet reaches a pod by its address, so a server that only listens on
loopback has to be checked from inside the container.
*/}}
{{- define "recon.healthCheck" -}}
{{- if .Values.service.enabled -}}
httpGet:
  path: /health
  port: http
{{- else -}}
exec:
  command: [curl, --fail, --silent, --show-error, --max-time, "5", --output, /dev/null, "http://127.0.0.1:{{ .Values.service.port }}/health"]
timeoutSeconds: 6
{{- end -}}
{{- end -}}
