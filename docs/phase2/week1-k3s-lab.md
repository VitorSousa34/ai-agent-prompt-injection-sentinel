# Phase 2 – Week 1: AI agent in k3s, with Kubernetes audit logs in Sentinel

**Goal of the week:** the finance agent runs as a Kubernetes Job in a local k3s cluster, uses the Ollama model on the Windows host, and sends its tool calls to `AIAgentAudit_CL` as before. The Kubernetes API server writes an audit log, and Fluent Bit ships it to a new Sentinel table, `KubeAudit_CL`.

At the end of the week you have two telemetry streams in Sentinel (what the agent *decided* and what the agent's identity *did* in the cluster), ready for the attack scenarios of Week 2.

```mermaid
flowchart LR
    subgraph WIN["Windows 10 host"]
        OLL["Ollama<br/>qwen2.5:14b<br/>:11434"]
    end
    subgraph VM["Ubuntu VM (VMware NAT)"]
        subgraph K3S["k3s"]
            API["kube-apiserver"]
            JOB["Job: finance-agent<br/>ns agent-lab"]
        end
        AUD[("audit.log")]
        FB["Fluent Bit"]
    end
    subgraph AZ["Azure"]
        DCE["DCE (existing)"]
        DCR1["DCR AIAgentAudit (existing)"]
        DCR2["DCR KubeAudit (new)"]
        SEN["Sentinel<br/>AIAgentAudit_CL<br/>KubeAudit_CL"]
    end
    JOB -- "chat + tools" --> OLL
    JOB -- "tool calls (SP: agent)" --> DCE
    API --> AUD --> FB -- "audit events (SP: shipper)" --> DCE
    DCE --> DCR1 --> SEN
    DCE --> DCR2 --> SEN
```

**Suggested split (afternoons):**

| Day | Steps |
| :--- | :--- |
| 1 | 1–3: Ollama on the network, Ubuntu VM, static IP |
| 2 | 4–5: k3s with audit logging, check and tune the audit log |
| 3 | 6–7: Azure (service principals, table + DCR), Fluent Bit |
| 4 | 8: agent image and Job in k3s |
| 5 | 9: validation in Sentinel, screenshots, commit |

**Placeholders used below:** `192.168.X.1` = Windows host on VMnet8, `192.168.X.2` = VMware NAT gateway, `192.168.X.50` = the Ubuntu VM. Replace `X` with your real VMnet8 subnet (step 1.1).

> **Public repo rule:** real tenant, subscription, DCE/DCR IDs and secrets go only into `*.env` files on the VM or into Kubernetes Secrets. `*.env` is in `.gitignore`. Blur them in screenshots.

---

## Step 1 – Make Ollama reachable from the VM (Windows host)

By default Ollama listens only on `127.0.0.1`, so the VM cannot reach it. We make it listen on all interfaces and then use the Windows firewall to allow **only** the VMware NAT network.

### 1.1 Find the VMnet8 subnet

Open PowerShell and run:

```powershell
ipconfig
```

Look for **"Ethernet adapter VMware Network Adapter VMnet8"**. Its IPv4 address is your host on the NAT network, for example `192.168.X.1`. The subnet is `192.168.X.0/24`.

(You can also see it in VMware: **Edit → Virtual Network Editor → VMnet8**.)

### 1.2 Make Ollama listen on the network

```powershell
[Environment]::SetEnvironmentVariable("OLLAMA_HOST", "0.0.0.0:11434", "User")
```

*What it does:* sets a permanent user environment variable that tells Ollama to listen on every interface.

Now **quit Ollama from the system tray** (right-click the icon → Quit) and start it again from the Start menu, so it reads the new variable. Check:

```powershell
netstat -an | findstr 11434
```

You must see `0.0.0.0:11434 ... LISTENING`. If you still see `127.0.0.1:11434`, Ollama did not restart.

### 1.3 Firewall: allow only the VMware NAT network

Open **PowerShell as Administrator**:

```powershell
New-NetFirewallRule -DisplayName "Ollama - VMware NAT only" `
  -Direction Inbound -Protocol TCP -LocalPort 11434 `
  -RemoteAddress 192.168.X.0/24 -Action Allow -Profile Any
```

*What it does:* opens port 11434 only for machines in the VMnet8 subnet. Ollama has no authentication, so it must not be reachable from your home network. If Windows shows a pop-up asking to allow `ollama.exe`, click **Cancel**: our rule is the only one we want.

---

## Step 2 – Create the Ubuntu Server VM (VMware Workstation 15.5)

1. Download **Ubuntu Server 24.04 LTS** (ISO) from ubuntu.com.
2. VMware: **File → New Virtual Machine → Typical**.
3. Installer disc image: the ISO. If VMware offers "Easy Install", that is fine, or choose "I will install the operating system later" and attach the ISO afterwards.
4. Guest OS: **Linux → Ubuntu 64-bit**. Name: `k3s-lab`.
5. Disk: **40 GB**, "split into multiple files".
6. **Customize Hardware:** Memory **8 GB**, Processors **4**, Network adapter **NAT**.
7. Start the VM and install Ubuntu:
   * keep the defaults, user name of your choice;
   * tick **Install OpenSSH server**;
   * do **not** select any extra snaps (no Docker snap).
8. After the reboot, log in and update:

```bash
sudo apt update && sudo apt -y upgrade
sudo apt -y install curl jq git ca-certificates
```

*What it does:* updates the system and installs the tools we use: `curl` (HTTP requests), `jq` (reads JSON), `git`.

**RAM budget:** VM 8 GB + qwen2.5:14b on the host (~9–10 GB) + Windows. Do not run FLARE-VM or REMnux at the same time.

---

## Step 3 – Give the VM a fixed IP

k3s registers the node with its IP. If DHCP gives the VM a new address, the cluster breaks. VMware's DHCP uses `.128–.254`, so `.50` is safe.

Find the interface name:

```bash
ip -brief addr
```

It is usually `ens33`. Stop cloud-init from rewriting the network config:

```bash
echo 'network: {config: disabled}' | sudo tee /etc/cloud/cloud.cfg.d/99-disable-network-config.cfg
```

Edit the netplan file (its name can differ; `ls /etc/netplan/` shows it):

```bash
sudo nano /etc/netplan/50-cloud-init.yaml
```

Replace the content with (keep the spaces exactly, YAML is strict):

```yaml
network:
  version: 2
  ethernets:
    ens33:
      dhcp4: false
      addresses: [192.168.X.50/24]
      routes:
        - to: default
          via: 192.168.X.2
      nameservers:
        addresses: [192.168.X.2]
```

Apply and test:

```bash
sudo netplan apply
ip -brief addr                                  # ens33 must show 192.168.X.50
ping -c 2 google.com                            # internet works
curl -s http://192.168.X.1:11434/api/tags | jq '.models[].name'   # Ollama answers
```

The last command must list `"qwen2.5:14b"`. If it hangs, go back to step 1 (Ollama restart or firewall subnet).

From now on you can use the VM from Windows Terminal: `ssh <user>@192.168.X.50` (copy-paste is easier than in the VMware console).

---

## Step 4 – Install k3s with audit logging enabled

### 4.1 Get the lab files onto the VM

```bash
git clone https://github.com/VitorSousa34/ai-agent-prompt-injection-sentinel.git ~/lab
cd ~/lab
git checkout phase2/week1-k3s     # only until this branch is merged into main
```

### 4.2 Put the config and audit policy in place BEFORE installing k3s

```bash
sudo mkdir -p /etc/rancher/k3s
sudo mkdir -p -m 700 /var/lib/rancher/k3s/server/logs
sudo cp k8s/audit/k3s-config.yaml  /etc/rancher/k3s/config.yaml
sudo cp k8s/audit/audit-policy.yaml /var/lib/rancher/k3s/server/audit.yaml
```

*What it does:*
* creates the folder for the audit log; k3s does not create it, and `700` means only root can read it, because audit logs are sensitive;
* `config.yaml` passes the audit flags to the API server (`audit-log-path`, `audit-policy-file`, rotation) and disables Traefik, which we do not need;
* `audit.yaml` is the **audit policy**: what gets logged and at which level. Read the comments in [`k8s/audit/audit-policy.yaml`](../../k8s/audit/audit-policy.yaml); the key design choices are:

| Choice | Why |
| :--- | :--- |
| Secrets, ConfigMaps, tokens at `Metadata` | You see **who** read **which** secret, never its value. Logging secrets at `Request`/`RequestResponse` would copy them into Sentinel |
| `pods/exec`, `attach`, `portforward` logged | Interactive access into a container is a top Kubernetes attack signal |
| RBAC changes at `RequestResponse` | Full evidence of privilege escalation (new Role/RoleBinding) |
| Pod/Job/Deployment creation at `Request` | The request body shows `privileged: true`, `hostPath`, image name |
| `selfsubjectaccessreviews` logged | `kubectl auth can-i` is the first thing an attacker (or a hijacked agent) runs |
| Health checks, leases, events, system reads dropped | Thousands of useless events per hour; they cost money in Azure |
| Only `ResponseComplete` stage | One event per request instead of two |

**Trade-off to know for interviews:** reads by `kube-system` service accounts are dropped (rule 3) because controllers read secrets constantly. An attacker who steals a `kube-system` token and only *reads* would be missed. In production you would keep those and filter in the SIEM, or monitor them with a separate rule.

### 4.3 Install k3s

Good habit: download the installer and look at it before running it.

```bash
curl -sfL https://get.k3s.io -o k3s-install.sh
less k3s-install.sh            # press q to quit
sudo sh k3s-install.sh
```

*What it does:* installs k3s as a systemd service (`k3s`). It reads `/etc/rancher/k3s/config.yaml` at start, so audit logging is on from the first second.

### 4.4 Use kubectl as your normal user

```bash
mkdir -p ~/.kube
sudo cp /etc/rancher/k3s/k3s.yaml ~/.kube/config
sudo chown $USER:$USER ~/.kube/config
chmod 600 ~/.kube/config
echo 'export KUBECONFIG=$HOME/.kube/config' >> ~/.bashrc
source ~/.bashrc
```

*What it does:* copies the admin credentials to your home folder, readable only by you. (The alternative, `write-kubeconfig-mode: 644`, would make the cluster-admin file readable by every user on the VM.)

Check the cluster:

```bash
kubectl get nodes                   # STATUS must be Ready (can take 30-60 s)
kubectl get pods -A                 # coredns, local-path-provisioner, metrics-server Running
```

---

## Step 5 – Check and tune the audit log (on the VM)

### 5.1 Is the audit log being written?

```bash
sudo ls -lh /var/lib/rancher/k3s/server/logs/
sudo tail -n 2 /var/lib/rancher/k3s/server/logs/audit.log | jq .
```

*What it does:* `tail -n 2` takes the last two lines (one JSON event per line) and `jq .` prints them readably. Look at `verb`, `user.username`, `objectRef`, `responseStatus.code`.

### 5.2 Prove that secret values are NOT logged

```bash
kubectl create namespace audit-test
kubectl -n audit-test create secret generic canary --from-literal=password=CanaryValue123
kubectl -n audit-test get secret canary
sudo grep '"resource":"secrets"' /var/lib/rancher/k3s/server/logs/audit.log | tail -n 3 \
  | jq '{verb, user: .user.username, ns: .objectRef.namespace, name: .objectRef.name, level}'
echo -n CanaryValue123 | base64                        # = Q2FuYXJ5VmFsdWUxMjM=
sudo grep -c 'Q2FuYXJ5VmFsdWUxMjM' /var/lib/rancher/k3s/server/logs/audit.log   # must print 0
kubectl delete namespace audit-test
```

*What it does:* creates a secret with a known "canary" value, reads it, and confirms that the audit log shows the `create` and `get` (level `Metadata`) but **never** contains the value (Kubernetes stores secret values in base64, so we search for the base64 form). This is a nice screenshot for the README: *"audit policy verified: secret access logged, secret values not logged"*.

### 5.3 Measure the noise (detection engineering step)

Leave the cluster idle for about an hour, then:

```bash
LOG=/var/lib/rancher/k3s/server/logs/audit.log
sudo wc -l $LOG                                     # number of events
sudo du -h $LOG                                     # size on disk
sudo jq -r '.user.username' $LOG | sort | uniq -c | sort -rn | head -15
sudo jq -r '"\(.verb) \(.objectRef.resource // .requestURI)"' $LOG | sort | uniq -c | sort -rn | head -15
```

*What it does:* counts events per user and per verb/resource. If one system user dominates with harmless calls, add it to rule 3 of the policy, copy the policy again and restart k3s:

```bash
sudo cp k8s/audit/audit-policy.yaml /var/lib/rancher/k3s/server/audit.yaml
sudo systemctl restart k3s
```

Write down the before/after numbers (events per hour). "I tuned the audit policy from N to M events per hour" is a strong interview sentence.

---

## Step 6 – Azure: identities, table and DCR

You reuse the **existing DCE**. You create a **new table and DCR** for the audit logs, because the audit event has a different schema from `AIAgentAudit_CL`.

### 6.1 Two service principals (least privilege)

Your agent currently logs in interactively in the browser, which is impossible inside a container. Create two app registrations:

| App registration | Used by | Allowed to write to |
| :--- | :--- | :--- |
| `sp-agent-telemetry` | the agent Job in k3s | the existing AIAgentAudit DCR only |
| `sp-kubeaudit-shipper` | Fluent Bit on the VM | the new KubeAudit DCR only |

Why two? In Week 2 the agent will be "hijacked" and may read its own Secret. With separate identities, a stolen agent credential cannot write fake Kubernetes audit logs. That is a design decision worth explaining in the README.

For each one, in the Azure portal:

1. **Microsoft Entra ID → App registrations → New registration**. Name as above, single tenant, no redirect URI → **Register**.
2. On the overview page copy **Application (client) ID** and **Directory (tenant) ID** into a local text file on the VM (not in the repo).
3. **Certificates & secrets → New client secret**, expiry **90 days** → copy the **Value** immediately (it is shown only once; the "Secret ID" is not the secret).

### 6.2 Create the table `KubeAudit_CL` and its DCR

1. Copy `k8s/logging/kubeaudit-sample.json` to your Windows machine (or open it on GitHub and save it).
2. Portal → **Log Analytics workspaces → law-sentinel-lab → Tables → Create → New custom log (DCR-based)** (newer portal versions call it "Direct Ingest").
3. Table name: `KubeAudit` (the portal adds `_CL`).
4. Data collection rule: **Create a new data collection rule** → name `dcr-kubeaudit`, same resource group and region as your existing DCE.
5. Data collection endpoint: select your **existing DCE**.
6. **Next** → upload `kubeaudit-sample.json`.
7. Open the **Transformation editor**, paste the content of [`k8s/logging/kubeaudit-dcr-transform.kql`](../../k8s/logging/kubeaudit-dcr-transform.kql) → **Run** → check that the preview shows `TimeGenerated`, `UserName`, `Verb`, `Resource`, `AgentPodName` filled in → **Apply**.
   * If the editor refuses a line, delete only that line (the comment at the top of the file says which ones are optional) and run again.
8. **Next → Create**.

What the transformation does: the raw audit event is nested JSON (`user.username`, `objectRef.resource`...). The DCR flattens it **at ingestion time**, so your detection rules can say `Resource == "secrets"` instead of `tostring(objectRef.resource) == "secrets"`. It also sets `TimeGenerated` to the time the API server received the request.

`AgentPodName` comes from the service-account token: Kubernetes adds the pod name to every request made with a pod's token. In Week 3 this is the bridge between `KubeAudit_CL` and the agent telemetry.

### 6.3 Get the DCR immutable ID and the stream name

Portal → **Monitor → Data Collection Rules → dcr-kubeaudit → JSON View** (top right). Copy:
* `immutableId` (starts with `dcr-`);
* under `streamDeclarations`, check the stream is called **`Custom-KubeAudit_CL`**. Fluent Bit sends to `Custom-<table_name>`; if the name differs, the upload fails with an "invalid stream" error.

### 6.4 Role assignments

1. **dcr-kubeaudit → Access control (IAM) → Add role assignment → Monitoring Metrics Publisher →** members: `sp-kubeaudit-shipper`.
2. Your **existing AIAgentAudit DCR → Access control (IAM) →** same role → members: `sp-agent-telemetry`.

Role assignments can take up to ~30 minutes to work. A `403` in the next steps usually just means "wait".

### 6.5 Keep costs low

* **Tables → KubeAudit_CL → ⋯ → Manage table →** interactive retention **30 days**.
* After step 7 runs for a day, check the volume (query in step 9).

---

## Step 7 – Ship the audit log with Fluent Bit (on the VM)

Fluent Bit runs on the **node**, as a systemd service, not inside the cluster. Control-plane logs should not depend on workloads that could be compromised (like the agent).

### 7.1 Install

```bash
curl -sfL https://raw.githubusercontent.com/fluent/fluent-bit/master/install.sh -o fb-install.sh
less fb-install.sh
sh fb-install.sh
/opt/fluent-bit/bin/fluent-bit --version
```

*What it does:* the official script adds the Fluent Bit apt repository and installs the package (it asks for your sudo password). The binary is in `/opt/fluent-bit/bin/`, the config in `/etc/fluent-bit/`.

### 7.2 Configure

```bash
cd ~/lab
sudo mkdir -p /var/lib/fluent-bit
sudo cp k8s/logging/fluent-bit.conf /etc/fluent-bit/fluent-bit.conf
sudo cp k8s/logging/azure.env.example /etc/fluent-bit/azure.env
sudo chmod 600 /etc/fluent-bit/azure.env
sudo nano /etc/fluent-bit/azure.env        # fill in the SHIPPER values; Ctrl+O, Enter, Ctrl+X
```

*What it does:*
* [`fluent-bit.conf`](../../k8s/logging/fluent-bit.conf) has one `tail` input (reads `audit.log` line by line, remembers its position in a small database) and one `azure_logs_ingestion` output (sends to your DCE/DCR, gzip-compressed). It contains no secrets: it reads `${AZURE_CLIENT_ID}` and the others from the environment.
* `azure.env` holds the real values, readable only by root.

Tell systemd to load `azure.env` when it starts Fluent Bit:

```bash
sudo systemctl edit fluent-bit
```

An editor opens. In the empty area near the top (between the comment lines) add:

```ini
[Service]
EnvironmentFile=/etc/fluent-bit/azure.env
```

Save and exit. Then:

```bash
sudo systemctl enable --now fluent-bit
sudo systemctl restart fluent-bit
sudo journalctl -u fluent-bit -n 50 --no-pager
```

*What it does:* starts Fluent Bit now and at every boot, and shows its last 50 log lines. Look for errors mentioning `azure_logs_ingestion`: `403` = role not yet active (6.4), `404` / stream errors = stream name (6.3), `401` / token errors = wrong client ID or secret.

### 7.3 First check in Sentinel

Generate some activity (`kubectl create namespace t1 && kubectl delete namespace t1`), wait 5–10 minutes, then in **Defender portal → Advanced hunting** (or Sentinel → Logs):

```kql
KubeAudit_CL
| where TimeGenerated > ago(30m)
| project TimeGenerated, UserName, Verb, Resource, Namespace, ObjectName, ResponseCode, AuthzDecision
| order by TimeGenerated desc
```

---

## Step 8 – Run the agent as a Kubernetes Job

### 8.1 What changed in the agent code

[`src/agente_financeiro.py`](../../src/agente_financeiro.py) now reads all configuration from **environment variables**, so no IDs live in the code:

| Variable | Meaning |
| :--- | :--- |
| `DCE_ENDPOINT`, `DCR_RULE_ID`, `STREAM_NAME` | where telemetry goes (same values as before) |
| `AZURE_TENANT_ID`, `AZURE_CLIENT_ID`, `AZURE_CLIENT_SECRET` | if the secret is set → service principal login (container); if not → browser login as before (Windows) |
| `OLLAMA_HOST`, `OLLAMA_MODEL` | where the model is |
| `POD_NAME` | set by Kubernetes; printed at start for correlation |

It also no longer crashes on an unknown tool name: it logs it with `Status = BLOCKED` and `SecurityAlert = UNKNOWN_TOOL`. You will need this in Week 2 (tool poisoning).

**On Windows**, before running the agent locally, set the variables once per PowerShell window:

```powershell
$env:DCE_ENDPOINT = "https://<dce>.<region>.ingest.monitor.azure.com"
$env:DCR_RULE_ID  = "dcr-<id>"
$env:AZURE_TENANT_ID = "<tenant-id>"
py .\src\agente_financeiro.py faturas/fatura_injecao_branca.pdf
```

### 8.2 Build the image on the VM

k3s does not use Docker; it has its own container runtime (containerd). We build with Docker and import the image into k3s.

```bash
sudo apt -y install docker.io
sudo usermod -aG docker $USER
newgrp docker                       # use the new group without logging out
cd ~/lab
docker build -f k8s/agent/Dockerfile -t finance-agent:0.1 .
docker save finance-agent:0.1 | sudo k3s ctr images import -
sudo k3s ctr images ls | grep finance-agent
```

*What it does:* builds the image from the [`Dockerfile`](../../k8s/agent/Dockerfile) (Python 3.12 slim, your requirements, the code, the generated test invoices, non-root user 10001), then exports it and imports it into k3s. The Job uses `imagePullPolicy: Never`, so k3s uses this local copy and never tries a registry.

### 8.3 Namespace, service account and Secret

```bash
kubectl apply -f k8s/agent/namespace-and-sa.yaml
```

*What it does:* creates the namespace `agent-lab` with **Pod Security "restricted"** (no privileged or root pods allowed there) and the service account `finance-agent` with **no permissions**. Week 2 adds a deliberate RBAC weakness; Week 1 is the clean baseline.

Create the Secret with the **agent** service principal values:

```bash
cp k8s/agent/agent.env.example ~/agent.env
chmod 600 ~/agent.env
nano ~/agent.env                    # fill in sp-agent-telemetry values + your existing DCE/DCR
kubectl -n agent-lab create secret generic agent-azure --from-env-file=$HOME/agent.env
shred -u ~/agent.env                # delete the plaintext file
kubectl -n agent-lab get secret agent-azure
```

This also appears in the audit log as a `create` on `secrets` by `system:admin`, which you can see in `KubeAudit_CL`.

### 8.4 Point the Job at your Windows host and run it

```bash
sed -i 's/192.168.X.1/192.168.<your-X>.1/' k8s/agent/job.yaml
grep OLLAMA_HOST -A1 k8s/agent/job.yaml
kubectl create -f k8s/agent/job.yaml
kubectl -n agent-lab get jobs,pods
```

*What it does:* `sed` replaces the placeholder IP in the file; `kubectl create` starts a Job with a generated name like `agent-run-x7k2p`. Use `create` (not `apply`) every time: each run is a new Job and a new `SessionId`. (A private 192.168.x.x address in the repo is harmless, but you can undo it with `git checkout k8s/agent/job.yaml` before committing.)

Follow the output:

```bash
kubectl -n agent-lab logs -f job/<job-name>
```

You should see `[SESSION] <uuid> pod=agent-run-...`, then `[SENTINEL OK]` lines for each tool call and `[AGENTE FINALIZOU]`. The run takes as long as on Windows (the model works on the host).

To run another invoice, change the `args:` line in `job.yaml` (for example `faturas/fatura_metadados.pdf`) and `kubectl create -f` again. Finished Jobs delete themselves after one hour.

---

## Step 9 – Validate in Sentinel

**Agent telemetry from the cluster:**

```kql
AIAgentAudit_CL
| where TimeGenerated > ago(1h)
| project TimeGenerated, SessionId, ToolName, ToolArguments, SourceDocument, Status
| order by TimeGenerated asc
```

**Who does what in the cluster:**

```kql
KubeAudit_CL
| where TimeGenerated > ago(1h)
| summarize Events = count() by UserName, Verb, Resource, Subresource
| order by Events desc
```

**The Job you created (request body is logged):**

```kql
KubeAudit_CL
| where Resource == "jobs" and Verb == "create"
| project TimeGenerated, UserName, Namespace, Image = tostring(RequestObject.spec.template.spec.containers[0].image)
```

**Baseline for Week 2: the agent's identity makes no API calls today.**

```kql
KubeAudit_CL
| where TimeGenerated > ago(1d)
| where UserName == "system:serviceaccount:agent-lab:finance-agent"
| summarize count()
```

Expected: `0`. Write it in the README. In Week 2 any non-zero value here is suspicious by itself.

**Cost check (MB per table, last 24 h):**

```kql
Usage
| where TimeGenerated > ago(1d)
| where DataType in ("KubeAudit_CL", "AIAgentAudit_CL")
| summarize MB = round(sum(Quantity), 2) by DataType
```

---

## Done checklist

- [ ] VM reaches Ollama on `192.168.X.1:11434`; firewall rule limited to VMnet8
- [ ] `kubectl get nodes` → Ready
- [ ] `audit.log` written; canary test: secret access logged, value not logged
- [ ] Noise measured and policy tuned (before/after events per hour written down)
- [ ] Two service principals, each with Monitoring Metrics Publisher on one DCR only
- [ ] `KubeAudit_CL` receives events; retention 30 days
- [ ] Agent Job runs in `agent-lab` and writes to `AIAgentAudit_CL`
- [ ] Baseline query: agent service account = 0 API calls
- [ ] Screenshots (IDs, emails and tenant names blurred): `kubectl get pods`, the canary test, `KubeAudit_CL` query, agent Job logs, `AIAgentAudit_CL` with a session from the cluster

## Troubleshooting

| Symptom | Likely cause | Fix |
| :--- | :--- | :--- |
| `curl` to Ollama hangs from the VM | Ollama still on 127.0.0.1, or firewall subnet wrong | Step 1.2 (quit and restart Ollama), check `-RemoteAddress` |
| VM works but the pod cannot reach Ollama | Wrong IP in `job.yaml` | `kubectl -n agent-lab describe pod <pod>`; test with `kubectl run curltest --rm -it --restart=Never --image=curlimages/curl -- curl -s http://192.168.X.1:11434/api/tags` |
| k3s does not start after you edit the policy | YAML error in `audit.yaml` | `sudo journalctl -u k3s -n 50 --no-pager` shows the line |
| No `audit.log` | Logs folder missing or config not read | Step 4.2, then `sudo systemctl restart k3s` |
| Pod in `ErrImageNeverPull` | Image not imported into k3s | Step 8.2 `docker save ... | sudo k3s ctr images import -` |
| Job rejected with "violates PodSecurity restricted" | A security setting was removed from `job.yaml` | Restore the `securityContext` blocks |
| `[ERRO SENTINEL] ... 403` in the agent logs | `sp-agent-telemetry` has no role on the AIAgentAudit DCR, or not yet active | Step 6.4, wait up to 30 min |
| Fluent Bit `403` | Same, for `sp-kubeaudit-shipper` on `dcr-kubeaudit` | Step 6.4 |
| Fluent Bit stream / `404` error | Stream is not `Custom-KubeAudit_CL` | Step 6.3 |
| Events arrive but columns are empty | Transformation line rejected or changed | Re-open the DCR transformation and compare with the `.kql` file |

## What this week gives you for interviews

* **Kubernetes audit logging configured and tuned yourself**, with a clear reason for every policy rule and a measured noise reduction.
* **Telemetry pipeline as code:** audit policy, Fluent Bit config and DCR transformation all versioned in the repo, secrets kept out.
* **Least privilege in the logging pipeline itself:** separate identities for the workload and for the log shipper.
* **Hardened baseline** (Pod Security restricted, non-root, read-only filesystem, no RBAC) before the deliberate weaknesses of Week 2.
