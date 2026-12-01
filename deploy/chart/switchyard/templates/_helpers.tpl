{{- define "switchyard.name" -}}
{{- .Release.Name | trunc 49 | trimSuffix "-" -}}
{{- end -}}

{{- define "switchyard.selector" -}}
app.kubernetes.io/name: switchyard
app.kubernetes.io/instance: {{ .root.Release.Name | quote }}
app.kubernetes.io/component: {{ .component }}
{{- end -}}

{{- define "switchyard.containerSecurity" -}}
allowPrivilegeEscalation: false
readOnlyRootFilesystem: true
capabilities:
  drop: ["ALL"]
{{- end -}}

{{- define "switchyard.ports" -}}
{{- if eq .component "api" -}}
{{- range $name, $port := .root.Values.api.ports -}}
{{- if gt (int $port) 0 }}
- name: {{ $name }}
  {{ $.field }}: {{ $port }}
  protocol: TCP
  {{- if eq $.field "port" }}
  targetPort: {{ $name }}
  {{- end }}
{{- end -}}
{{- end -}}
{{- else if eq .component "compiler" }}
- name: compile
  {{ .field }}: {{ .root.Values.compiler.port }}
  protocol: TCP
  {{- if eq .field "port" }}
  targetPort: compile
  {{- end }}
{{- end -}}
{{- end -}}
