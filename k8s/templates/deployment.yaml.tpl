apiVersion: apps/v1
kind: Deployment
metadata:
  name: __SERVICE_NAME__
  namespace: __NAMESPACE__
  labels:
    app.kubernetes.io/name: __SERVICE_NAME__
    app.kubernetes.io/part-of: __NAMESPACE__
  annotations:
    devsecops.io/git-commit: "__GIT_COMMIT__"
    devsecops.io/pipeline-run: "__PIPELINE_RUN_URL__"
spec:
  replicas: 2
  revisionHistoryLimit: 5
  selector:
    matchLabels:
      app.kubernetes.io/name: __SERVICE_NAME__
  strategy:
    type: RollingUpdate
    rollingUpdate:
      maxUnavailable: 0
      maxSurge: 1
  template:
    metadata:
      labels:
        app.kubernetes.io/name: __SERVICE_NAME__
    spec:
      serviceAccountName: app-sa
      automountServiceAccountToken: false
      enableServiceLinks: false
      hostNetwork: false
      hostPID: false
      hostIPC: false
      securityContext:
        runAsNonRoot: true
        runAsUser: __UID__
        runAsGroup: __GID__
        fsGroup: __GID__
        seccompProfile:
          type: RuntimeDefault
      containers:
        - name: __SERVICE_NAME__
          image: "__IMAGE_REF__"
          imagePullPolicy: IfNotPresent
          ports:
            - name: http
              containerPort: __PORT__
              protocol: TCP
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities:
              drop:
                - ALL
            runAsNonRoot: true
            runAsUser: __UID__
            runAsGroup: __GID__
            seccompProfile:
              type: RuntimeDefault
          resources:
            requests:
              cpu: 50m
              memory: 96Mi
            limits:
              memory: 256Mi
              ephemeral-storage: 512Mi
__PROBES_YAML__
          env:
            - name: PORT
              value: "__PORT__"
__VOLUME_MOUNTS_YAML__
__VOLUMES_YAML__
      topologySpreadConstraints:
        - maxSkew: 1
          topologyKey: kubernetes.io/hostname
          whenUnsatisfiable: ScheduleAnyway
          labelSelector:
            matchLabels:
              app.kubernetes.io/name: __SERVICE_NAME__
