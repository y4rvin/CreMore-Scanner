{{- define "cremore.labels" -}}
app.kubernetes.io/name: cremore
app.kubernetes.io/instance: {{ .root.Release.Name }}
app.kubernetes.io/component: {{ .component }}
app.kubernetes.io/managed-by: {{ .root.Release.Service }}
{{- end }}

{{- define "cremore.selector" -}}
app.kubernetes.io/name: cremore
app.kubernetes.io/instance: {{ .root.Release.Name }}
app.kubernetes.io/component: {{ .component }}
{{- end }}

{{/* Pod 공통: 키 파일 주인 uid, 기본 seccomp */}}
{{- define "cremore.podSecurity" -}}
runAsNonRoot: true
runAsUser: {{ .Values.uid }}
runAsGroup: {{ .Values.uid }}
fsGroup: {{ .Values.uid }}
seccompProfile: {type: RuntimeDefault}
{{- end }}

{{/* 컨테이너 공통(읽기 전용 루트는 Compose가 read_only로 둔 서비스만 — 각 템플릿이 더한다) */}}
{{- define "cremore.noEscalation" -}}
allowPrivilegeEscalation: false
capabilities: {drop: [ALL]}
{{- end }}

{{- define "cremore.dnsEgress" -}}
- to:
    - namespaceSelector: {{- toYaml .Values.networkPolicy.dns.namespaceSelector | nindent 8 }}
      podSelector: {{- toYaml .Values.networkPolicy.dns.podSelector | nindent 8 }}
  ports:
    - {protocol: UDP, port: 53}
    - {protocol: TCP, port: 53}
{{- end }}

{{/* 서버 인증서 CN: 회사 규칙(commonName) 또는 cremore-<역할>.<installName> */}}
{{- define "cremore.identityCN" -}}
{{- $si := .root.Values.serverIdentity -}}
{{- $one := index $si .role -}}
{{- $one.commonName | default (ternary (printf "cremore-%s.%s" .role $si.installName) "" (ne $si.installName "")) -}}
{{- end }}

{{/* 수집 쪽 서버 인증서와 AWS Roles Anywhere — api·worker와 도입 전 점검 Pod(helm test)가 같은 것을 쓴다. 인자는 차트 루트 */}}
{{- define "cremore.collectorIdentityEnv" -}}
- {name: CREMORE_SERVER_IDENTITY_CERT_FILE, value: /run/cremore-server-identity/tls.crt}
- {name: CREMORE_SERVER_IDENTITY_KEY_FILE, value: /run/cremore-server-identity/tls.key}
- {name: CREMORE_SERVER_IDENTITY_RENEWAL, value: {{ include "cremore.identityRenewal" . | quote }}}
- {name: CREMORE_SERVER_IDENTITY_CN, value: {{ include "cremore.identityCN" (dict "root" . "role" "collector") | quote }}}
{{- if .Values.serverIdentity.collector.rolesAnywhere.roleArn }}
- {name: AWS_PROFILE, value: cremore-roles-anywhere}
- {name: AWS_CONFIG_FILE, value: /run/cremore-roles-anywhere/aws-config}
- {name: AWS_SHARED_CREDENTIALS_FILE, value: /dev/null}
- {name: AWS_ROLES_ANYWHERE_CONFIG, value: /run/cremore-roles-anywhere/roles-anywhere.json}
{{- end }}
{{- end }}

{{- define "cremore.collectorIdentityMounts" -}}
- {name: server-identity, mountPath: /run/cremore-server-identity, readOnly: true}
{{- if .Values.serverIdentity.collector.rolesAnywhere.roleArn }}
- {name: roles-anywhere, mountPath: /run/cremore-roles-anywhere, readOnly: true}
- {name: signing-helper, mountPath: /opt/cremore-helper, readOnly: true}
{{- end }}
{{- end }}

{{- define "cremore.collectorIdentityVolumes" -}}
- name: server-identity
  secret: {secretName: {{ .Values.serverIdentity.collector.secretName }}, defaultMode: 0440}
{{- if .Values.serverIdentity.collector.rolesAnywhere.roleArn }}
- name: roles-anywhere
  configMap: {name: collector-roles-anywhere, defaultMode: 0444}
- name: signing-helper
  emptyDir: {sizeLimit: 256Mi}
{{- end }}
{{- end }}

{{/* 서명 도우미를 받아 SHA-256을 대조하는 initContainer(관리 구역의 송신 프록시·회사 CA를 그대로 쓴다) */}}
{{- define "cremore.signingHelperInit" -}}
- name: signing-helper
  image: {{ .Values.images.api | quote }}
  imagePullPolicy: {{ .Values.images.pullPolicy }}
  command: [python, -m, cremore.main_roles_anywhere, --fetch-helper, /opt/cremore-helper/aws_signing_helper,
            --url, {{ .Values.serverIdentity.signingHelper.url | quote }}, --sha256, {{ .Values.serverIdentity.signingHelper.sha256 | quote }}]
  envFrom:
    - configMapRef: {name: management-env}
  securityContext:
    readOnlyRootFilesystem: true
    {{- include "cremore.noEscalation" . | nindent 4 }}
  volumeMounts:
    - {name: signing-helper, mountPath: /opt/cremore-helper}
    - {name: secrets, mountPath: /run/cremore-secrets, readOnly: true}
    - {name: tmp, mountPath: /tmp}
{{- end }}

{{/* 서버 인증서 갱신 방식(설정 값을 그대로 보인다) */}}
{{- define "cremore.identityRenewal" -}}
{{- .Values.serverIdentity.renewal | default (ternary "cert_manager" "manual" (gt (len .Values.serverIdentity.issuerRef) 0)) -}}
{{- end }}