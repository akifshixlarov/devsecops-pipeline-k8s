apiVersion: policy/v1
kind: PodDisruptionBudget
metadata:
  name: __SERVICE_NAME__
  namespace: __NAMESPACE__
spec:
  minAvailable: 1
  selector:
    matchLabels:
      app.kubernetes.io/name: __SERVICE_NAME__
