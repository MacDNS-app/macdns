# Rust gate scanner for J18:
#   1. Every `start_blocklist_scheduler(` in `macdns-agent/src/` must run inside
#      a `network_ready_gate.run(` / `gate.run(` closure (or a positive
#      `if ...network_ready_gate.is_ready() {` guard), and `lifecycle.rs` must
#      retain at least one `network_ready_gate.run(` gated call.
#   2. Every `force_blocklist_update(` call in `macdns-agent/src/` (excluding
#      `fn ` declarations and trait adapter pass-through `self.0.force_blocklist_update`)
#      must run inside `network_ready_gate.run(` / `gate.run(`, and
#      `blocklist_ops.rs` must retain at least one such gated call.
#   3. `engine.rs` must retain both `UpdateChecker::run_scheduled_checks(` and
#      `arm_timeout_fallback(`, `update_checker.rs` must await `gate.wait()`,
#      and `captive_orch.rs` must retain `network_ready_gate` `.mark_ready(`.
#
# Output: "<file>\t<line>\t<message>" per violation.

BEGIN {
    lifecycle_run_calls = 0
    blocklist_force_calls = 0
    engine_update_checks = 0
    engine_timeout_fallback = 0
    update_gate_wait = 0
    captive_mark_ready = 0
    n_inv = 0
}

FNR == 1 {
    depth = 0
    cfg_test_arm = 0
    cfg_test_level = 0
    alias_cnt = 0
    gate_dot_pending = 0
    adapter_dot_pending = 0
    run_open = 0
    run_parens = 0
    run_start = 0
    run_has_work = 0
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

    if (FILENAME == engine && blank ~ /UpdateChecker::run_scheduled_checks[ \t]*[(]/) {
        engine_update_checks++
        inv_lines[++n_inv] = sprintf("J18 Rust inventory: UpdateChecker::run_scheduled_checks (%s:%d)", FILENAME, FNR)
    }
    if (FILENAME == engine && blank ~ /arm_timeout_fallback[ \t]*[(]/) {
        engine_timeout_fallback++
        inv_lines[++n_inv] = sprintf("J18 Rust release path: arm_timeout_fallback (%s:%d)", FILENAME, FNR)
    }
    if (FILENAME == update_checker && blank ~ /gate[ \t]*[.][ \t]*wait[ \t]*[(][ \t]*[)]/) {
        update_gate_wait++
        inv_lines[++n_inv] = sprintf("J18 Rust update gate wait: %s:%d", FILENAME, FNR)
    }
    if (FILENAME == captive_orch && blank ~ /mark_ready[ \t]*[(]/) {
        captive_mark_ready++
        inv_lines[++n_inv] = sprintf("J18 Rust release path: captive mark_ready (%s:%d)", FILENAME, FNR)
    }

    # Track local aliases bound from `network_ready_gate`.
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

    run_open_pos = 0
    if (!run_open) {
        if (match(blank, "(^|[^A-Za-z0-9_])(" gate_re ")[ \t]*[.][ \t]*run[ \t]*[(]")) {
            run_open_pos = RSTART + RLENGTH - 1
        } else if (gate_dot_pending && match(blank, /^[ \t]*[.][ \t]*run[ \t]*[(]/)) {
            run_open_pos = RSTART + RLENGTH - 1
        }
    }

    ready_open_pos = 0
    if (!ready_open && blank ~ ("(^|[^A-Za-z0-9_])if[ \t]+[^{]*(" gate_re ")[ \t]*[.][ \t]*is_ready[ \t]*[(][ \t]*[)]") &&
        blank !~ ("![ \t]*([A-Za-z0-9_.]*[.])?(" gate_re ")[ \t]*[.][ \t]*is_ready")) {
        ready_open_pos = index(blank, "{")
    }

    # Collect positions of `start_blocklist_scheduler(` and `force_blocklist_update(`.
    split("", calls)
    split("", call_kind)
    ncall = 0
    off = 0
    rest = blank
    while (match(rest, /(^|[^A-Za-z0-9_])(start_blocklist_scheduler|force_blocklist_update)[ \t]*[(]/)) {
        seg = substr(rest, RSTART, RLENGTH)
        pos = off + RSTART
        pre = substr(blank, 1, pos - 1)
        is_fn = (pre ~ /(^|[^A-Za-z0-9_])fn[ \t]*$/)
        is_adapter_delegate = (pre ~ /self[ \t]*[.][ \t]*0[ \t]*$/) || (adapter_dot_pending && pre ~ /^[ \t]*$/)
        if (!is_fn && !is_adapter_delegate) {
            calls[++ncall] = pos
            call_kind[ncall] = (seg ~ /start_blocklist_scheduler/) ? "start_blocklist_scheduler" : "force_blocklist_update"
        }
        off += RSTART + RLENGTH - 1
        rest = substr(rest, RSTART + RLENGTH)
    }

    k = 1
    n = length(blank)
    for (i = 1; i <= n; i++) {
        if (i == run_open_pos && !run_open) {
            run_open = 1
            run_parens = 0
            run_start = FNR
            run_has_work = 0
        }
        while (k <= ncall && calls[k] == i) {
            kind = call_kind[k]
            if (run_open) {
                run_has_work = 1
                if (kind == "start_blocklist_scheduler" && FILENAME == lifecycle) lifecycle_run_calls++
                if (kind == "force_blocklist_update" && FILENAME == blocklist_ops) blocklist_force_calls++
                inv_lines[++n_inv] = sprintf("J18 Rust inventory: %s (%s:%d, gated by network_ready_gate.run)", kind, FILENAME, FNR)
            } else if (ready_open && kind == "start_blocklist_scheduler") {
                inv_lines[++n_inv] = sprintf("J18 Rust inventory: %s (%s:%d, guarded by network_ready_gate.is_ready)", kind, FILENAME, FNR)
            } else {
                printf("%s\t%d\tungated call to %s(); Rust external network work must run inside network_ready_gate.run(...)\n", FILENAME, FNR, kind)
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
                    if (run_has_work) {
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
        adapter_dot_pending = (blank ~ /(^|[^A-Za-z0-9_])self[ \t]*[.][ \t]*0[ \t]*$/) ? 1 : 0
    }
}

END {
    if (lifecycle_run_calls == 0) {
        printf("%s\t1\tno start_blocklist_scheduler() call gated by network_ready_gate.run(...) in lifecycle.rs; the Rust blocklist scheduler gate vanished\n", lifecycle)
    }
    if (blocklist_force_calls == 0) {
        printf("%s\t1\tno force_blocklist_update() call gated by network_ready_gate.run(...) in blocklist_ops.rs; the Rust blocklist refresh gate vanished\n", blocklist_ops)
    }
    if (engine_update_checks == 0) {
        printf("%s\t1\tUpdateChecker::run_scheduled_checks() missing from engine.rs; scheduled update checks are no longer gated in Rust\n", engine)
    }
    if (engine_timeout_fallback == 0) {
        printf("%s\t1\tarm_timeout_fallback() missing from engine.rs; the 30s network-ready fallback release path vanished\n", engine)
    }
    if (update_gate_wait == 0) {
        printf("%s\t1\tgate.wait() missing from update_checker.rs; scheduled update checks no longer wait on NetworkReadyGate\n", update_checker)
    }
    if (captive_mark_ready == 0) {
        printf("%s\t1\tmark_ready() missing from captive_orch.rs; captive-portal normal release path vanished\n", captive_orch)
    }
    if (inventory_out != "" && n_inv > 0) {
        for (i = 1; i <= n_inv; i++) {
            print inv_lines[i] > inventory_out
        }
        close(inventory_out)
    }
}
