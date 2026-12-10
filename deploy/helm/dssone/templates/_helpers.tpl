{{/* Names and labels shared by every template. */}}

{{- define "dssone.name" -}}
{{- .Chart.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "dssone.fullname" -}}
{{- if contains .Chart.Name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name .Chart.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}

{{- define "dssone.labels" -}}
app.kubernetes.io/name: {{ include "dssone.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Values.image.tag | default .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" }}
{{- end -}}

{{- define "dssone.selector" -}}
app.kubernetes.io/name: {{ include "dssone.name" .root }}
app.kubernetes.io/instance: {{ .root.Release.Name }}
app.kubernetes.io/component: {{ .component }}
{{- end -}}

{{- define "dssone.image" -}}
{{ .Values.image.repository }}:{{ .Values.image.tag | default .Chart.AppVersion }}
{{- end -}}

{{- define "dssone.serviceAccountName" -}}
{{- if .Values.serviceAccount.create -}}
{{- .Values.serviceAccount.name | default (include "dssone.fullname" .) -}}
{{- else -}}
{{- .Values.serviceAccount.name | default "default" -}}
{{- end -}}
{{- end -}}

{{/*
dssone.env: the non-secret settings every server pod shares, as the server's
own DLP_* environment variables, followed by the existing Secret holding the
secret ones under the same names.
*/}}
{{- define "dssone.env" -}}
env:
  - name: TZ
    value: UTC
  {{- if .Values.objectStore.persistence.enabled }}
  - name: DLP_OBJECTSTORE_DIR
    value: /var/lib/dssone/objects
  {{- end }}
  {{- range $k, $v := .Values.extraEnv }}
  - name: {{ $k }}
    value: {{ $v | quote }}
  {{- end }}
envFrom:
  - secretRef:
      name: {{ required "existingSecret is required: a Secret whose keys are the DLP_* variable names" .Values.existingSecret }}
{{- end -}}

{{/* dssone.args: the flags every role shares. */}}
{{- define "dssone.commonArgs" -}}
- "-tenancy={{ .Values.tenancy }}"
- "-addr=0.0.0.0:8080"
- "-base-url={{ required "baseURL is required" .Values.baseURL }}"
- "-environment={{ .Values.environment }}"
{{- with .Values.region }}
- "-region={{ . }}"
{{- end }}
{{- with .Values.smtp.host }}
- "-smtp-host={{ . }}"
- "-smtp-port={{ $.Values.smtp.port }}"
- "-smtp-from={{ $.Values.smtp.from }}"
{{- end }}
{{- if .Values.metrics.enabled }}
- "-metrics-addr=0.0.0.0:{{ .Values.metrics.port }}"
{{- end }}
{{- end -}}

{{- define "dssone.agentArgs" -}}
- "-agent-addr=0.0.0.0:8443"
- "-agent-cert=/run/agent-tls/tls.crt"
- "-agent-key=/run/agent-tls/tls.key"
- "-agent-url={{ .Values.agentURL }}"
{{- end -}}

{{- define "dssone.probes" -}}
readinessProbe:
  httpGet: {path: /readyz, port: http}
  periodSeconds: 10
  failureThreshold: 3
livenessProbe:
  httpGet: {path: /healthz, port: http}
  periodSeconds: 20
  failureThreshold: 6
startupProbe:
  httpGet: {path: /healthz, port: http}
  periodSeconds: 5
  failureThreshold: 60
{{- end -}}

{{- define "dssone.podDefaults" -}}
serviceAccountName: {{ include "dssone.serviceAccountName" . }}
securityContext:
  {{- toYaml .Values.podSecurityContext | nindent 2 }}
{{- with .Values.imagePullSecrets }}
imagePullSecrets:
  {{- toYaml . | nindent 2 }}
{{- end }}
{{- with .Values.nodeSelector }}
nodeSelector:
  {{- toYaml . | nindent 2 }}
{{- end }}
{{- with .Values.tolerations }}
tolerations:
  {{- toYaml . | nindent 2 }}
{{- end }}
{{- with .Values.affinity }}
affinity:
  {{- toYaml . | nindent 2 }}
{{- end }}
{{- end -}}
