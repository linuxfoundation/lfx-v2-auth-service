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

{{- /*
Renders "true" when the pod gets a database connection, which is what makes the
service start the user replica. The connection comes from database.mode, or from
a DATABASE_URL or PGHOST set in app.environment or app.extraEnv.
*/ -}}
{{- define "lfx-v2-auth-service.databaseConfigured" -}}
{{- $configured := or (eq .Values.database.mode "database") (eq .Values.database.mode "cluster+database") (and (eq .Values.database.mode "external") .Values.database.external.secretName) -}}
{{- $names := list "DATABASE_URL" "PGHOST" -}}
{{- range $name, $config := .Values.app.environment -}}
{{- if and (has $name $names) $config (or $config.value $config.valueFrom) -}}{{- $configured = true -}}{{- end -}}
{{- end -}}
{{- range .Values.app.extraEnv -}}
{{- if and (has .name $names) (or .value .valueFrom) -}}{{- $configured = true -}}{{- end -}}
{{- end -}}
{{- if $configured -}}true{{- end -}}
{{- end -}}

{{- /*
Renders "true" when the Auth0 events consumer runs: either CDP provisioning is
enabled, or a database is configured for the user replica and the user
repository is Auth0 (the replica mirrors Authelia directly instead). The
consumer needs the cursor bucket, the ServiceAccount and the Lease RBAC.
*/ -}}
{{- define "lfx-v2-auth-service.eventsConsumerEnabled" -}}
{{- $database := include "lfx-v2-auth-service.databaseConfigured" . -}}
{{- $auth0 := ne .Values.app.environment.USER_REPOSITORY_TYPE.value "authelia" -}}
{{- if or .Values.provisioningConsumer.enabled (and $database $auth0) -}}true{{- end -}}
{{- end -}}
