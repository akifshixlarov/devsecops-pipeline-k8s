apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: verify-__POLICY_SUFFIX__-image-signature
  annotations:
    policies.kyverno.io/title: Require Cosign keyless signature
    policies.kyverno.io/category: Supply Chain Security
    policies.kyverno.io/severity: critical
spec:
  validationFailureAction: Enforce
  background: false
  failurePolicy: Fail
  webhookTimeoutSeconds: 30
  rules:
    - name: verify-github-oidc-signature
      match:
        any:
          - resources:
              kinds:
                - Pod
              namespaces:
                - __NAMESPACE__
      verifyImages:
        - imageReferences:
            - '__IMAGE_PATTERN__'
          mutateDigest: true
          verifyDigest: true
          required: true
          attestors:
            - count: 1
              entries:
                - keyless:
                    subject: '__CERT_IDENTITY_REGEXP__'
                    issuer: '__CERT_OIDC_ISSUER__'
                    rekor:
                      url: https://rekor.sigstore.dev
                      ignoreTlog: false
---
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: verify-__POLICY_SUFFIX__-sbom-attestation
  annotations:
    policies.kyverno.io/title: Require signed SBOM attestation
    policies.kyverno.io/category: Supply Chain Security
    policies.kyverno.io/severity: high
spec:
  validationFailureAction: Enforce
  background: false
  failurePolicy: Fail
  webhookTimeoutSeconds: 30
  rules:
    - name: require-sbom-attestation
      match:
        any:
          - resources:
              kinds:
                - Pod
              namespaces:
                - __NAMESPACE__
      verifyImages:
        - imageReferences:
            - '__IMAGE_PATTERN__'
          required: true
          attestations:
            - type: https://cyclonedx.org/bom
              attestors:
                - count: 1
                  entries:
                    - keyless:
                        subject: '__CERT_IDENTITY_REGEXP__'
                        issuer: '__CERT_OIDC_ISSUER__'
                        rekor:
                          url: https://rekor.sigstore.dev
                          ignoreTlog: false
