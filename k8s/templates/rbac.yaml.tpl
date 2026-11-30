apiVersion: v1
kind: ServiceAccount
metadata:
  name: ci-deployer
  namespace: __NAMESPACE__
  labels:
    app.kubernetes.io/part-of: __NAMESPACE__
automountServiceAccountToken: false
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: ci-deployer-role
  namespace: __NAMESPACE__
rules:
  - apiGroups: ["apps"]
    resources: ["deployments"]
    verbs: ["get", "list", "watch", "create", "update", "patch"]
  - apiGroups: ["apps"]
    resources: ["replicasets"]
    verbs: ["get", "list", "watch"]
  - apiGroups: [""]
    resources: ["pods", "events"]
    verbs: ["get", "list", "watch"]
  - apiGroups: ["policy"]
    resources: ["poddisruptionbudgets"]
    verbs: ["get", "list", "watch", "create", "update", "patch"]
  - apiGroups: [""]
    resources: ["services"]
    verbs: ["get", "list", "watch", "create", "update", "patch"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: ci-deployer-binding
  namespace: __NAMESPACE__
subjects:
  - kind: ServiceAccount
    name: ci-deployer
    namespace: __NAMESPACE__
roleRef:
  kind: Role
  name: ci-deployer-role
  apiGroup: rbac.authorization.k8s.io
---
apiVersion: v1
kind: ServiceAccount
metadata:
  name: app-sa
  namespace: __NAMESPACE__
  labels:
    app.kubernetes.io/part-of: __NAMESPACE__
automountServiceAccountToken: false
