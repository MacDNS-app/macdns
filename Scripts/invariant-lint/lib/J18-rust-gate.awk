# Rust gate scanner for J18: every call to `start_blocklist_scheduler(` in
# `macdns-agent/src/` must run inside a `network_ready_gate.run(` / `gate.run(`
# closure (or a positive `if ...network_ready_gate.is_ready() { ... }` guard
# when no async runtime is attached), and `lifecycle.rs` must retain at least
# one `start_blocklist_scheduler(` call gated by `network_ready_gate.run(`.
#
# Inputs:
#   lifecycle      path to rust-resolver/crates/macdns-agent/src/lifecycle.rs
#   inventory_out  optional path for J18_INVENTORY=1 output
#
# Output: "<file>\t<line>\t<message>" per violation.

BEGIN {
    lifecycle_run_calls = 0
    n_inv = 0
}

FNR == 1 {
    depth = 0
    cfg_test_arm = 0
    cfg_test_level = 0
    alias_cnt = 0
    gate_dot_pending = 0
    run_open = 0
    run_parens = 0
    run_start = 0
    run_has_sched = 0
    ready_open = 0
    ready_level = 0
}

function active_gate_re(   i, re) {
    re = "network_ready_gate"
    for (i = 1; i <= alias_cnt; i++) {
        re = re "|" alias_name[i]
    }
    return re
}

function pop_aliases(cur_depth) {
    while (alias_cnt > 0 && alias_depth[alias_cnt] > cur_depth) {
        alias_cnt--
    }
}

{
    il_guard_raw($0, FILENAME, FNR)
    code = il_decomment($0)
    blank = il_blank_strings(code)
    start_depth = depth

    if (cfg_test_level == 0 && blank ~ /#[ \t]*\[[ \t]*cfg[ \t]*[(][ \t]*test[ \t]*[)][ \t]*\]/) {
        cfg_test_arm = 1
    }
    if (cfg_test_arm && index(blank, "{") > 0) {
        o = index(blank, "{")
        cfg_test_level = start_depth + il_delta(substr(blank, 1, o), "{", "}")
        cfg_test_arm = 0
    }
    if (cfg_test_level > 0) {
        depth += il_delta(blank, "{", "}")
        if (depth < cfg_test_level) cfg_test_level = 0
        next
    }

    # Track local aliases bound from `network_ready_gate` (e.g. `let gate = self.network_ready_gate.clone();`).
    if (blank ~ /(^|[^A-Za-z0-9_])let[ \t]+(mut[ \t]+)?(_[A-Za-z0-9_]+|[A-Za-z][A-Za-z0-9_]*)[ \t]*(:[^=]+)?=.*(^|[^A-Za-z0-9_])network_ready_gate([^A-Za-z0-9_]|$)/) {
        if (match(blank, /(^|[^A-Za-z0-9_])let[ \t]+(mut[ \t]+)?(_[A-Za-z0-9_]+|[A-Za-z][A-Za-z0-9_]*)[ \t]*(:[^=]+)?=/)) {
            seg = substr(blank, RSTART, RLENGTH)
            sub(/^.*let[ \t]+(mut[ \t]+)?/, "", seg)
            sub(/[ \t]*(:.*)?=$/, "", seg)
            if (seg != "" && seg != "network_ready_gate") {
                alias_cnt++
                alias_name[alias_cnt] = seg
                alias_depth[alias_cnt] = start_depth
            }
        }
    }

    gate_re = active_gate_re()

    # Locate the start of a `<gate>.run(` call on this line (if not already in one).
    run_open_pos = 0
    if (!run_open) {
        if (match(blank, "(^|[^A-Za-z0-9_])(" gate_re ")[ \t]*[.][ \t]*run[ \t]*[(]")) {
            run_open_pos = RSTART + RLENGTH - 1
        } else if (gate_dot_pending && match(blank, /^[ \t]*[.][ \t]*run[ \t]*[(]/)) {
            run_open_pos = RSTART + RLENGTH - 1
        }
    }

    # Locate a positive `if ...<gate>.is_ready() {` guard on this line.
    ready_open_pos = 0
    if (!ready_open && blank ~ ("(^|[^A-Za-z0-9_])if[ \t]+[^{]*(" gate_re ")[ \t]*[.][ \t]*is_ready[ \t]*[(][ \t]*[)]") &&
        blank !~ ("![ \t]*([A-Za-z0-9_.]*[.])?(" gate_re ")[ \t]*[.][ \t]*is_ready")) {
        ready_open_pos = index(blank, "{")
    }

    # Collect call positions of `start_blocklist_scheduler(` on this line (excluding `fn ` declarations).
    split("", calls)
    ncall = 0
    off = 0
    rest = blank
    while (match(rest, /(^|[^A-Za-z0-9_])start_blocklist_scheduler[ \t]*[(]/)) {
        pos = off + RSTART
        pre = substr(blank, 1, pos - 1)
        if (pre !~ /(^|[^A-Za-z0-9_])fn[ \t]*$/) {
            calls[++ncall] = pos
        }
        off += RSTART + RLENGTH - 1
        rest = substr(rest, RSTART + RLENGTH)
    }

    # Walk characters in exact lexical order so same-line open/close boundaries
    # (such as `} else {` or `gate.run(...); call()`) are never misclassified.
    k = 1
    n = length(blank)
    for (i = 1; i <= n; i++) {
        if (i == run_open_pos && !run_open) {
            run_open = 1
            run_parens = 0
            run_start = FNR
            run_has_sched = 0
        }
        while (k <= ncall && calls[k] == i) {
            if (run_open) {
                run_has_sched = 1
                if (FILENAME == lifecycle) lifecycle_run_calls++
                inv_lines[++n_inv] = sprintf("J18 Rust inventory: start_blocklist_scheduler (%s:%d, gated by network_ready_gate.run)", FILENAME, FNR)
            } else if (ready_open) {
                inv_lines[++n_inv] = sprintf("J18 Rust inventory: start_blocklist_scheduler (%s:%d, guarded by network_ready_gate.is_ready)", FILENAME, FNR)
            } else {
                printf("%s\t%d\tungated call to start_blocklist_scheduler(); Rust blocklist scheduler start must run inside network_ready_gate.run(...)\n", FILENAME, FNR)
            }
            k++
        }
        c = substr(blank, i, 1)
        if (run_open) {
            if (c == "(") {
                run_parens++
            } else if (c == ")") {
                run_parens--
                if (run_parens <= 0) {
                    if (run_has_sched) {
                        inv_lines[++n_inv] = sprintf("J18 Rust gate region: %s:%d-%d", FILENAME, run_start, FNR)
                    }
                    run_open = 0
                }
            }
        }
        if (c == "{") {
            depth++
            if (i == ready_open_pos && !ready_open) {
                ready_open = 1
                ready_level = depth
            }
        } else if (c == "}") {
            depth--
            if (ready_open && depth < ready_level) {
                ready_open = 0
            }
            pop_aliases(depth)
        }
    }

    if (il_trim(blank) != "") {
        gate_dot_pending = (blank ~ ("(^|[^A-Za-z0-9_])(" gate_re ")[ \t]*$")) ? 1 : 0
    }
}

END {
    if (lifecycle_run_calls == 0) {
        printf("%s\t1\tno start_blocklist_scheduler() call gated by network_ready_gate.run(...) in lifecycle.rs; the Rust blocklist scheduler gate vanished\n", lifecycle)
    }
    if (inventory_out != "" && n_inv > 0) {
        for (i = 1; i <= n_inv; i++) {
            print inv_lines[i] > inventory_out
        }
        close(inventory_out)
    }
}
