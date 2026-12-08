{{/*
Expand the name of the chart.
*/}}
{{- define "sshgw.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Create a default fully qualified app name.
We truncate at 63 chars because some Kubernetes name fields are limited to this (by the DNS naming spec).
If release name contains chart name it will be used as a full name.
*/}}
{{- define "sshgw.fullname" -}}
{{- if .Values.fullnameOverride }}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- $name := default .Chart.Name .Values.nameOverride }}
{{- if contains $name .Release.Name }}
{{- .Release.Name | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" }}
{{- end }}
{{- end }}
{{- end }}

{{/*
Namespace for generated references.
Always uses the Helm release namespace.
*/}}
{{- define "sshgw.namespaceName" -}}
{{- .Release.Namespace }}
{{- end }}

{{/*
Namespace where SSHGateways and the gateway identity Secret live.
Defaults to the Helm release namespace when gateway.namespace is empty.
*/}}
{{- define "sshgw.gatewayNamespace" -}}
{{- .Values.gateway.namespace | default .Release.Namespace }}
{{- end }}

{{/*
Resolved manager container image (repository:tag, or repository@digest when
repository already carries an @digest).
*/}}
{{- define "sshgw.managerImage" -}}
{{- $repo := .Values.manager.image.repository | default "controller" -}}
{{- if contains "@" $repo -}}
{{- $repo -}}
{{- else -}}
{{- printf "%s:%s" $repo (.Values.manager.image.tag | default .Chart.AppVersion) -}}
{{- end -}}
{{- end }}

{{/*
Whether the controller manager and its RBAC/Service/NetworkPolicy are enabled.
*/}}
{{- define "sshgw.managerEnabled" -}}
{{- if or (not (hasKey .Values.manager "enabled")) (.Values.manager.enabled) -}}
true
{{- end -}}
{{- end }}

{{/*
Resolved gateway proxy container image. Defaults to the manager image (which
bundles both /manager and standalone /sshgw-proxy), or can be overridden with a
standalone zero-k8s sshgw-proxy image.
*/}}
{{- define "sshgw.gatewayImage" -}}
{{- if .Values.gateway.image -}}
{{- .Values.gateway.image -}}
{{- else -}}
{{- include "sshgw.managerImage" . -}}
{{- end -}}
{{- end }}

{{/*
Resource name with proper truncation for Kubernetes 63-character limit.
Takes a dict with:
  - .suffix: Resource name suffix (e.g., "metrics", "webhook")
  - .context: Template context (root context with .Values, .Release, etc.)
Dynamically calculates safe truncation to ensure total name length <= 63 chars.
*/}}
{{- define "sshgw.resourceName" -}}
{{- $fullname := include "sshgw.fullname" .context }}
{{- $suffix := .suffix }}
{{- $maxLen := sub 62 (len $suffix) | int }}
{{- if gt (len $fullname) $maxLen }}
{{- printf "%s-%s" (trunc $maxLen $fullname | trimSuffix "-") $suffix | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- printf "%s-%s" $fullname $suffix | trunc 63 | trimSuffix "-" }}
{{- end }}
{{- end }}

{{/*
ServiceAccount name to use.
When enabled, use the chart's ServiceAccount name.
When disabled, serviceAccount.name must be set; use "default" to pick the namespace default ServiceAccount.
*/}}
{{- define "sshgw.serviceAccountName" -}}
{{- if .Values.serviceAccount.enabled }}
{{- include "sshgw.resourceName" (dict "suffix" "controller-manager" "context" .) }}
{{- else }}
{{- required "serviceAccount.name is required when serviceAccount.enabled=false (set name: default explicitly to use the namespace default ServiceAccount)" .Values.serviceAccount.name }}
{{- end }}
{{- end }}
