// proc_port_filter.c
// eBPF program: For a given process name, only allow TCP connects to port 4040.
// Hook: cgroup/connect4

#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#include <linux/in.h>
#include <stdbool.h>


char LICENSE[] SEC("license") = "GPL";

#define TASK_COMM_LEN 16
#define ALLOWED_PORT 4040   // default allowed port

// Change this to your process name later if you want, for now we'll use "nc"
// because it's easy to test.
static const char TARGET_COMM[] = "nc";

// This program runs when a process in the cgroup calls connect(AF_INET, ...)
SEC("cgroup/connect4")
int allow_only_4040_for_proc(struct bpf_sock_addr *ctx)
{
    char comm[TASK_COMM_LEN];
    __u16 dport = bpf_ntohs(ctx->user_port); // destination port in host order

    // Get current process name (comm)
    if (bpf_get_current_comm(&comm, sizeof(comm)) < 0) {
        // If we can't get name, be safe and allow
        return 1;
    }

    // Check if process name == TARGET_COMM (e.g. "nc")
    bool match = true;

#pragma unroll
    for (int i = 0; i < TASK_COMM_LEN; i++) {
        char c1 = comm[i];
        char c2 = (i < sizeof(TARGET_COMM)) ? TARGET_COMM[i] : '\0';

        if (c1 != c2) {
            match = false;
            break;
        }
        if (c2 == '\0')
            break;
    }

    // If it's not the target process, allow all traffic
    if (!match) {
        return 1; // allow
    }

    // For the target process: only allow ALLOWED_PORT (4040)
    if (dport == ALLOWED_PORT) {
        return 1; // allow connect to 4040
    }

    // Any other port for this process: deny connect()
    return 0; // kernel will fail connect() with -EPERM
}
