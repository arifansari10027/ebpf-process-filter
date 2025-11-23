# eBPF Per-Process TCP Port Restriction (cgroup/connect4)

This project demonstrates how to use eBPF and cgroup socket hooks to enforce **per-process network access control**.  
It allows a specified process to connect **only to TCP port 4040**, and blocks attempts to connect to any other port.  
All other system processes remain unaffected.

---

## Objectives
| Requirement | Status |
|------------|--------|
| Allow traffic only for a specified process on port 4040 | ✔ |
| Block that process from connecting to any other port | ✔ |
| Do not modify behavior for other system processes | ✔ |
| Fully tested using netcat (`nc`) | ✔ |

---

## 🧠 Why this cannot be done with XDP
XDP programs operate at the **packet level**, before packets enter the network stack.  
At that stage, packet context does **not include process information** such as:
- process name
- PID
- user ID

Therefore, a different hook is required:  
### **`cgroup/connect4`**
Runs when a process executes the `connect()` syscall → here we **do** know the process name & destination port.

---

## 🔧 Architecture


| Component | Purpose |
|----------|---------|
| `proc_port_filter.c` | eBPF program evaluating process & port |
| cgroup v2 | Limits effect only to selected processes |
| `bpf_get_current_comm()` | Fetch running process name |
| `ctx->user_port` | Access connection destination port |

---


---

## 🛠 Build Instructions

### 1. Compile eBPF Program
```bash
clang -O2 -target bpf -I/usr/include/x86_64-linux-gnu \
  -c proc_port_filter.c -o proc_port_filter.o
```

### 2. Load in Kernal
```bash
sudo mount -t bpf bpf /sys/fs/bpf 2>/dev/null || true
sudo bpftool prog load proc_port_filter.o /sys/fs/bpf/proc_port_filter
```
### 3. Create Cgroup and attach program
```bash
sudo mkdir -p /sys/fs/cgroup/procfilter
sudo bpftool cgroup attach /sys/fs/cgroup/procfilter connect4 pinned /sys/fs/bpf/proc_port_filter
````

### 4. Add current shell to Cgroup
```bash
sudo -s
echo $$ > /sys/fs/cgroup/procfilter/cgroup.procs
```

## Testing Demo

### Start listener (outside cgroup)
```bash
nc -lnvp 8080
```

### Inside cgroup shell
```bash
nc -v 127.0.0.1 4040
```

### Blocked
```bash
nc -v 127.0.0.1 8080   # Operation not permitted
```

### Outside cgroup
```bash
nc -v 127.0.0.1 8080   # connects normally
```

## Test Result Summary

| Context               | Port 4040 | Port 8080 |
|-----------------------|-----------|------------|
| nc inside cgroup      | Allowed   | Blocked    |
| Process outside group | Allowed   | Allowed    |
