{{- define "mcp-enterprise-guard.name" -}}
mcp-enterprise-guard
{{- end -}}

{{- define "mcp-enterprise-guard.fullname" -}}
{{- printf "%s" (include "mcp-enterprise-guard.name" .) -}}
{{- end -}}
