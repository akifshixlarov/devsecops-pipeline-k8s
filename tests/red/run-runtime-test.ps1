# run-runtime-test.ps1 — Phase 8A Live Local Kind + Tetragon v1.7.1 RED/GREEN Test
# Reuses existing 'kind-runtime-security-lab' cluster and Tetragon v1.7.1 without
# modifying container_runtime_security's dev/staging/prod workloads or policies.
$ErrorActionPreference = "Stop"

$RepoRoot = (Resolve-Path "$PSScriptRoot\..\..").Path
$VerifyScript = Join-Path $RepoRoot "ci\runtime-verify.py"
$PolicyDir = Join-Path $RepoRoot "k8s\runtime\tetragon"
$NsFile = Join-Path $RepoRoot "k8s\bootstrap\namespace.yaml"
$ReportDir = Join-Path $RepoRoot "reports\phase8a"
New-Item -ItemType Directory -Force -Path $ReportDir | Out-Null

$Passed = 0
$Failed = 0
function Assert-Check($Name, [bool]$Condition, $Detail) {
    if ($Condition) {
        $script:Passed++
        Write-Host "  [PASS] $Name ($Detail)" -ForegroundColor Green
    } else {
        $script:Failed++
        Write-Host "  [FAIL] $Name ($Detail)" -ForegroundColor Red
    }
}

function Get-UtcNowIso {
    return (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ss.fffZ")
}

function Start-TetraCapture($OutFile) {
    if (Test-Path $OutFile) { Remove-Item $OutFile -Force }
    $proc = Start-Process -FilePath "kubectl" -ArgumentList "exec -n kube-system ds/tetragon -c tetragon -- tetra getevents -o json" -RedirectStandardOutput $OutFile -WindowStyle Hidden -PassThru
    Start-Sleep -Seconds 2
    return $proc
}

function Stop-TetraCapture($Proc) {
    Start-Sleep -Seconds 2
    if ($Proc -and -not $Proc.HasExited) {
        Stop-Process -Id $Proc.Id -Force -ErrorAction SilentlyContinue
    }
    Start-Sleep -Milliseconds 300
}

Write-Host "=== Phase 8A: Tetragon v1.7.1 Runtime Security (kind-runtime-security-lab) ===" -ForegroundColor Cyan

# 1. Verify existing cluster & Tetragon DaemonSet
$ctx = kubectl config current-context
Assert-Check "Active context is kind-runtime-security-lab" ($ctx -eq "kind-runtime-security-lab") $ctx
$ready = kubectl get ds -n kube-system tetragon -o jsonpath="{.status.numberReady}"
Assert-Check "Tetragon DaemonSet ready" ([int]$ready -ge 1) "ready=$ready"

# 2. Ensure capstone namespace & apply TracingPolicyNamespaced manifests
kubectl apply -f $NsFile | Out-Null
kubectl apply -f $PolicyDir | Out-Null
$tpList = kubectl get tracingpoliciesnamespaced -n capstone -o jsonpath="{.items[*].metadata.name}"
Assert-Check "4 capstone TracingPolicyNamespaced applied" (
    $tpList -match "capstone-block-shell" -and
    $tpList -match "capstone-protect-sensitive-files" -and
    $tpList -match "capstone-block-network-tools" -and
    $tpList -match "capstone-detect-egress-connect"
) $tpList

# 3. Ensure application image is present in kind-runtime-security-lab & deploy hardened GREEN pod
$imgTag = "devsecops-pipeline-k8s:local"
$hasAppImg = (docker exec runtime-security-lab-control-plane crictl images 2>$null | Select-String "devsecops-pipeline-k8s\s+local")
if (-not $hasAppImg) {
    $ErrorActionPreference = "Continue"
    $null = kind load docker-image $imgTag --name runtime-security-lab 2>&1
    $ErrorActionPreference = "Stop"
}

$logFile = Join-Path $ReportDir "tetragon-events.json"
$greenStart = Get-UtcNowIso
$cap = Start-TetraCapture $logFile
@"
apiVersion: v1
kind: Pod
metadata:
  name: capstone-app-phase8a
  namespace: capstone
  labels:
    app.kubernetes.io/name: capstone-app
spec:
  automountServiceAccountToken: false
  securityContext:
    runAsNonRoot: true
    runAsUser: 65532
    runAsGroup: 65532
    seccompProfile:
      type: RuntimeDefault
  containers:
    - name: app
      image: $imgTag
      imagePullPolicy: Never
      ports:
        - containerPort: 3000
      securityContext:
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        capabilities:
          drop: ["ALL"]
"@ | kubectl apply -f - | Out-Null

kubectl wait -n capstone pod/capstone-app-phase8a --for=condition=Ready --timeout=60s | Out-Null

# Health check via port-forward
$pf = Start-Process -FilePath "kubectl" -ArgumentList "port-forward -n capstone pod/capstone-app-phase8a 13000:3000" -PassThru -WindowStyle Hidden
Start-Sleep -Seconds 2
$healthOk = $false
try {
    $resp = Invoke-WebRequest -Uri "http://127.0.0.1:13000/health" -UseBasicParsing -TimeoutSec 5
    $healthOk = ($resp.StatusCode -eq 200)
} catch {
    $healthOk = $false
} finally {
    if ($pf -and -not $pf.HasExited) { Stop-Process -Id $pf.Id -Force }
}
$greenEnd = Get-UtcNowIso
Assert-Check "GREEN: Hardened distroless capstone-app /health -> 200" $healthOk "status=$healthOk"

Stop-TetraCapture $cap
python $VerifyScript --input $logFile --namespace capstone --pod-prefix capstone-app-phase8a --since $greenStart --until $greenEnd --expect-max 0
Assert-Check "GREEN: 0 runtime policy violations on capstone-app" ($LASTEXITCODE -eq 0) "exit=$LASTEXITCODE"

# 4. Deploy PSS-restricted non-distroless RED test pod (alpine:latest, UID 65532, sleep 300)
$hasAlpine = (docker exec runtime-security-lab-control-plane crictl images 2>$null | Select-String "alpine\s+latest")
if (-not $hasAlpine) {
    $ErrorActionPreference = "Continue"
    $null = kind load docker-image alpine:latest --name runtime-security-lab 2>&1
    $ErrorActionPreference = "Stop"
}
@"
apiVersion: v1
kind: Pod
metadata:
  name: capstone-runtime-red-test
  namespace: capstone
  labels:
    app.kubernetes.io/name: capstone-runtime-red-test
spec:
  automountServiceAccountToken: true
  securityContext:
    runAsNonRoot: true
    runAsUser: 65532
    runAsGroup: 65532
    seccompProfile:
      type: RuntimeDefault
  containers:
    - name: red-test
      image: alpine:latest
      imagePullPolicy: IfNotPresent
      command: ["sleep", "300"]
      securityContext:
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        capabilities:
          drop: ["ALL"]
"@ | kubectl apply -f - | Out-Null
kubectl wait -n capstone pod/capstone-runtime-red-test --for=condition=Ready --timeout=60s | Out-Null

# RED 1: Shell execution (/bin/sh) -> Sigkill + correlated event
$r1Start = Get-UtcNowIso
$cap = Start-TetraCapture $logFile
$ErrorActionPreference = "Continue"
$null = kubectl exec -n capstone capstone-runtime-red-test -- /bin/sh -c "echo pwn" 2>&1
$r1Exit = $LASTEXITCODE
$ErrorActionPreference = "Stop"
Stop-TetraCapture $cap
$r1End = Get-UtcNowIso
python $VerifyScript --input $logFile --namespace capstone --pod-prefix capstone-runtime-red-test --policy capstone-block-shell --action KPROBE_ACTION_SIGKILL --allow-unpopulated-early-kill --since $r1Start --until $r1End --expect-min 1 --json-out (Join-Path $ReportDir "red1-shell.json")
Assert-Check "RED 1: /bin/sh blocked (exit 137) & correlated" ($r1Exit -eq 137 -and $LASTEXITCODE -eq 0) "exit=$r1Exit"

# RED 2: Sensitive file access (K8s ServiceAccount token) -> Sigkill + correlated event
$r2Start = Get-UtcNowIso
$cap = Start-TetraCapture $logFile
$ErrorActionPreference = "Continue"
$null = kubectl exec -n capstone capstone-runtime-red-test -- head -c 10 /var/run/secrets/kubernetes.io/serviceaccount/token 2>&1
$r2Exit = $LASTEXITCODE
$ErrorActionPreference = "Stop"
Stop-TetraCapture $cap
$r2End = Get-UtcNowIso
python $VerifyScript --input $logFile --namespace capstone --pod-prefix capstone-runtime-red-test --policy capstone-protect-sensitive-files --action KPROBE_ACTION_SIGKILL --allow-unpopulated-early-kill --since $r2Start --until $r2End --expect-min 1 --json-out (Join-Path $ReportDir "red2-file.json")
Assert-Check "RED 2: SA token read blocked (exit 137) & correlated" ($r2Exit -eq 137 -and $LASTEXITCODE -eq 0) "exit=$r2Exit"

# RED 3: Network recon tool (nc) -> Sigkill + correlated event
$r3Start = Get-UtcNowIso
$cap = Start-TetraCapture $logFile
$ErrorActionPreference = "Continue"
$null = kubectl exec -n capstone capstone-runtime-red-test -- nc -h 2>&1
$r3Exit = $LASTEXITCODE
$ErrorActionPreference = "Stop"
Stop-TetraCapture $cap
$r3End = Get-UtcNowIso
python $VerifyScript --input $logFile --namespace capstone --pod-prefix capstone-runtime-red-test --policy capstone-block-network-tools --action KPROBE_ACTION_SIGKILL --allow-unpopulated-early-kill --since $r3Start --until $r3End --expect-min 1 --json-out (Join-Path $ReportDir "red3-nettool.json")
Assert-Check "RED 3: nc blocked (exit 137) & correlated" ($r3Exit -eq 137 -and $LASTEXITCODE -eq 0) "exit=$r3Exit"

# RED 4: External tcp_connect detection (wget -> 1.1.1.1:80) -> Post telemetry + DefectDojo JSON
$r4Start = Get-UtcNowIso
$cap = Start-TetraCapture $logFile
$ErrorActionPreference = "Continue"
$null = kubectl exec -n capstone capstone-runtime-red-test -- wget -T 2 -qO- http://1.1.1.1 2>&1
$ErrorActionPreference = "Stop"
Stop-TetraCapture $cap
$r4End = Get-UtcNowIso
python $VerifyScript --input $logFile --namespace capstone --pod-prefix capstone-runtime-red-test --policy capstone-detect-egress-connect --action KPROBE_ACTION_POST --allow-unpopulated-early-kill --since $r4Start --until $r4End --expect-min 1 --defectdojo-out (Join-Path $ReportDir "defectdojo-runtime-findings.json")
Assert-Check "RED 4: External tcp_connect detected (Post) & DefectDojo JSON emitted" ($LASTEXITCODE -eq 0) "verify_exit=$LASTEXITCODE"

# 5. Cleanup temporary Phase 8A test pods (preserve dev/staging/prod & capstone policies)
kubectl delete pod -n capstone capstone-app-phase8a capstone-runtime-red-test --ignore-not-found | Out-Null

Write-Host ""
Write-Host "Phase 8A Summary: $Passed PASSED, $Failed FAILED" -ForegroundColor Cyan
if ($Failed -gt 0) { exit 1 } else { exit 0 }
