{{- define "agentrelay.fullname" -}}
{{- if contains .Chart.Name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name .Chart.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}

{{- define "agentrelay.labels" -}}
app.kubernetes.io/name: agentrelay
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/component: agentrelay
app.kubernetes.io/version: {{ default .Chart.AppVersion .Values.image.tag | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{- define "agentrelay.image" -}}
{{- printf "%s/%s/agentrelay:%s" .Values.image.registry .Values.image.repository (default .Chart.AppVersion .Values.image.tag) -}}
{{- end -}}

{{- define "agentrelay.keep" -}}
{{- $root := index . 0 -}}{{- $name := index . 1 -}}{{- $key := index . 2 -}}{{- $gen := index . 3 -}}
{{- $s := lookup "v1" "Secret" $root.Release.Namespace $name -}}
{{- if and $s (index $s.data $key) -}}{{ index $s.data $key | b64dec }}{{- else -}}{{ $gen }}{{- end -}}
{{- end -}}
