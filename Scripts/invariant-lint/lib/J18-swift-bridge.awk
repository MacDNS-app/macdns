# Swift-to-Rust bridge scanner for J18: verifies that `MacDNSAgent.swift`
# bridges `networkReadyGate.run` into `"engine_network_ready_mark"`, that no
# Swift source in the agent target fires `"engine_network_ready_mark"` outside
# a `networkReadyGate.run { ... }` / `NetworkReadyWorkGate.*.run { ... }`
# closure, and that no Swift source in the agent target sets
# `"network_ready_initially_open"` to anything other than literal `false`.
#
# Inputs:
#   subject        path to Sources/MacDNSAgent/MacDNSAgent.swift
#   inventory_out  optional path for J18_INVENTORY=1 output
#
# Output: "<file>\t<line>\t<message>" per violation.

BEGIN {
    subject_bridge_count = 0
    n_inv = 0
    pending_open_mode = 0
    pending_open_file = ""
    pending_open_line = 0
}

function flush_pending_open() {
    if (pending_open_mode > 0) {
        printf("%s\t%d\tnetwork_ready_initially_open must be literal false in Swift agent code\n",
            pending_open_file, pending_open_line)
    }
    pending_open_mode = 0
    pending_open_file = ""
    pending_open_line = 0
}

function check_open_dict_val(val, file, lineno) {
    val = il_trim(val)
    if (val ~ /^false[ \t]*[,\]]/) {
        pending_open_mode = 0
    } else if (val == "false") {
        pending_open_mode = 3
        pending_open_file = file
        pending_open_line = lineno
    } else {
        pending_open_mode = 0
        printf("%s\t%d\tnetwork_ready_initially_open must be literal false in Swift agent code (found: %s)\n",
            file, lineno, val)
    }
}

FNR == 1 {
    flush_pending_open()
    depth = 0
    alias_cnt = 0
    gate_run_arm = 0
    gate_open = 0
    gate_level = 0
    gate_start = 0
    gate_has_mark = 0
}

function active_gate_re(   i, re) {
    re = "NetworkReadyWorkGate|networkReadyGate"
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

    tcode = il_trim(code)
    if (pending_open_mode > 0 && tcode != "") {
        if (pending_open_mode == 1) {
            check_open_dict_val(tcode, pending_open_file, pending_open_line)
        } else if (pending_open_mode == 3) {
            if (tcode !~ /^[,\]]/) {
                printf("%s\t%d\tnetwork_ready_initially_open must be literal false in Swift agent code (continued with: %s)\n",
                    pending_open_file, pending_open_line, tcode)
            }
            pending_open_mode = 0
        }
    }

    rest_open = code
    while (match(rest_open, /"network_ready_initially_open"/)) {
        flush_pending_open()
        after_key = substr(rest_open, RSTART + RLENGTH)
        rest_open = after_key
        if (after_key ~ /^[ \t]*:/) {
            sub(/^[ \t]*:[ \t]*/, "", after_key)
            after_key = il_trim(after_key)
            if (after_key == "") {
                pending_open_mode = 1
                pending_open_file = FILENAME
                pending_open_line = FNR
            } else {
                check_open_dict_val(after_key, FILENAME, FNR)
            }
        } else {
            printf("%s\t%d\tnetwork_ready_initially_open must be literal false in Swift agent code (only dictionary entry \"network_ready_initially_open\": false is allowed)\n",
                FILENAME, FNR)
        }
    }

    # Track local handles initialized from `networkReadyGate` or typed `NetworkReadyWorkGate`.
    if (blank ~ /(^|[^A-Za-z0-9_])(let|var)[ \t]+[A-Za-z_][A-Za-z0-9_]*[ \t]*(:[^=]+)?=.*(^|[^A-Za-z0-9_])(networkReadyGate|NetworkReadyWorkGate)([^A-Za-z0-9_]|$)/) {
        if (match(blank, /(^|[^A-Za-z0-9_])(let|var)[ \t]+[A-Za-z_][A-Za-z0-9_]*[ \t]*(:[^=]+)?=/)) {
            seg = substr(blank, RSTART, RLENGTH)
            sub(/^.*(let|var)[ \t]+/, "", seg)
            sub(/[ \t]*(:.*)?=$/, "", seg)
            if (seg != "" && seg != "networkReadyGate" && seg != "NetworkReadyWorkGate") {
                alias_cnt++
                alias_name[alias_cnt] = seg
                alias_depth[alias_cnt] = start_depth
            }
        }
    } else if (match(blank, /[A-Za-z_][A-Za-z0-9_]*[ \t]*:[ \t]*NetworkReadyWorkGate([^A-Za-z0-9_]|$)/)) {
        seg = substr(blank, RSTART, RLENGTH)
        sub(/[ \t]*:.*$/, "", seg)
        if (seg != "" && seg != "networkReadyGate" && seg != "NetworkReadyWorkGate") {
            alias_cnt++
            alias_name[alias_cnt] = seg
            alias_depth[alias_cnt] = start_depth
        }
    }

    gate_re = active_gate_re()

    gate_arm_pos = 0
    if (!gate_open && !gate_run_arm) {
        if (match(blank, "(^|[^A-Za-z0-9_])(" gate_re ")([ \t]*[.][ \t]*[A-Za-z_][A-Za-z0-9_]*)*[ \t]*[.][ \t]*run[ \t]*[({]")) {
            gate_arm_pos = RSTART
        }
    }

    # Collect positions of `"engine_network_ready_mark"` in comment-stripped code.
    split("", marks)
    nmark = 0
    off = 0
    rest = code
    while (match(rest, /"engine_network_ready_mark"/)) {
        marks[++nmark] = off + RSTART
        off += RSTART + RLENGTH - 1
        rest = substr(rest, RSTART + RLENGTH)
    }

    k = 1
    n = length(blank)
    for (i = 1; i <= n; i++) {
        if (i == gate_arm_pos) {
            gate_run_arm = 1
            gate_start = FNR
        }
        while (k <= nmark && marks[k] == i) {
            if (gate_open) {
                gate_has_mark = 1
                if (FILENAME == subject) subject_bridge_count++
            } else {
                printf("%s\t%d\tungated engine_network_ready_mark; MacDNSAgent must only open the Rust network-ready gate from inside networkReadyGate.run { ... }\n", FILENAME, FNR)
            }
            k++
        }
        c = substr(blank, i, 1)
        if (c == "{") {
            depth++
            if (gate_run_arm) {
                gate_run_arm = 0
                gate_open = 1
                gate_level = depth
                gate_has_mark = 0
            }
        } else if (c == "}") {
            depth--
            if (gate_open && depth < gate_level) {
                if (gate_has_mark) {
                    inv_lines[++n_inv] = sprintf("J18 bridge region: %s:%d-%d (engine_network_ready_mark)", FILENAME, gate_start, FNR)
                }
                gate_open = 0
            }
            pop_aliases(depth)
        }
    }
}

END {
    flush_pending_open()
    if (subject_bridge_count == 0) {
        printf("%s\t1\tMacDNSAgent.swift no longer bridges networkReadyGate.run into engine_network_ready_mark\n", subject)
    }
    if (inventory_out != "" && n_inv > 0) {
        for (i = 1; i <= n_inv; i++) {
            print inv_lines[i] > inventory_out
        }
        close(inventory_out)
    }
}
