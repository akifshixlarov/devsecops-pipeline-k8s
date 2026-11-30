apiVersion: v1
kind: Service
metadata:
  name: __SERVICE_NAME__
  namespace: __NAMESPACE__
  labels:
    app.kubernetes.io/name: __SERVICE_NAME__
spec:
  type: ClusterIP
  selector:
    app.kubernetes.io/name: __SERVICE_NAME__
  ports:
    - name: http
      port: 80
      targetPort: http
      protocol: TCP
