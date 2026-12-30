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

An unknown mode fails the render: a mistyped one would otherwise pass the
connection settings to the pod without the TLS mode, the cursor bucket and the
RBAC that go with them.
*/ -}}
{{- define "lfx-v2-auth-service.databaseConfigured" -}}
{{- if not (has .Values.database.mode (list "database" "cluster+database" "external")) -}}
{{- fail (printf "database.mode must be \"database\", \"cluster+database\" or \"external\" (got %q)" (toString .Values.database.mode)) -}}
{{- end -}}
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
Renders the USER_REPOSITORY_TYPE the container gets. app.extraEnv is rendered
after app.environment, and the last entry with a name is the one that applies.
The type decides which resources are created, so it must be known at render
time: a valueFrom reference fails the render rather than silently leaving them
out.
*/ -}}
{{- define "lfx-v2-auth-service.repositoryType" -}}
{{- $config := default dict .Values.app.environment.USER_REPOSITORY_TYPE -}}
{{- $type := default "" $config.value -}}
{{- $reference := and (not $config.value) $config.valueFrom -}}
{{- range .Values.app.extraEnv -}}
{{- if eq .name "USER_REPOSITORY_TYPE" -}}
{{- $type = default "" .value -}}
{{- $reference = .valueFrom -}}
{{- end -}}
{{- end -}}
{{- if $reference -}}
{{- fail "USER_REPOSITORY_TYPE must be a plain value, not a valueFrom reference: the chart uses it to decide which resources to create" -}}
{{- end -}}
{{- $type -}}
{{- end -}}

{{- /*
Renders "true" when the Auth0 events consumer runs: either CDP provisioning is
enabled, or a database is configured for the user replica and the user
repository is Auth0 (no other repository serves the users it reports). The
consumer needs the cursor bucket, the ServiceAccount and the Lease RBAC.
*/ -}}
{{- define "lfx-v2-auth-service.eventsConsumerEnabled" -}}
{{- $database := include "lfx-v2-auth-service.databaseConfigured" . -}}
{{- $auth0 := eq (include "lfx-v2-auth-service.repositoryType" .) "auth0" -}}
{{- if or .Values.provisioningConsumer.enabled (and $database $auth0) -}}true{{- end -}}
{{- end -}}
