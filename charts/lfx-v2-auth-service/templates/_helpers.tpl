{{- /*
Copyright The Linux Foundation and each contributor to LFX.
SPDX-License-Identifier: MIT
*/ -}}

{{- /*
CloudNativePG app-secret name. The operator creates "<clusterName>-app" with
host, port, username, password and dbname keys.
*/ -}}
{{- define "lfx-v2-auth-service.cloudNativePGAppSecret" -}}
{{- $name := required (printf "database.cloudNativePG.clusterName is required when database.mode=%q (got empty)" .Values.database.mode) .Values.database.cloudNativePG.clusterName -}}
{{- printf "%s-app" $name -}}
{{- end -}}
