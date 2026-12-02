# Verifies `agent_ffi.rs` for J18:
#   1. `struct AgentHandleConfig` declares `network_ready_initially_open: bool`
#      without a custom serde `default = "..."` attribute (so omitting it
#      defaults to `false` / closed).
#   2. Every non-test function constructing `AgentEngine::new(` defaults its
#      `NetworkReadyGate` to closed (`NetworkReadyGate::new()`), permitting
#      `NetworkReadyGate::already_ready()` only inside the explicit opt-in
#      `if <cfg>.network_ready_initially_open { NetworkReadyGate::already_ready() }
#       else { NetworkReadyGate::new() }`.
#
# Output: "<file>\t<line>\t<message>" per violation.

BEGIN {
    depth = 0
    test_arm = 0
    test_level = 0

    struct_found = 0
    struct_arm = 0
    struct_level = 0
    struct_line = 0
    struct_body = ""
    field_found = 0
    pre_struct_attrs = ""

    top = 0
    fn_pending = 0
    fn_pending_age = 0
    fn_pending_line = 0
    engine_ctor_found = 0

    FN_RE = "(^|[^A-Za-z0-9_])fn[ \t]+[A-Za-z_][A-Za-z0-9_]*"
    TYPE_RE = "(^|[^A-Za-z0-9_])(struct|enum|trait|impl|type)[ \t]+"
    OPT_IN_RE = "(^|[^A-Za-z0-9_])if[ \t]+[A-Za-z_][A-Za-z0-9_]*[.]network_ready_initially_open[ \t]*[{][ \t]*NetworkReadyGate::already_ready[ \t]*[(][ \t]*[)][ \t]*[}][ \t]*else[ \t]*[{][ \t]*NetworkReadyGate::new[ \t]*[(][ \t]*[)][ \t]*[}]"
}

function count_matches(s, re,   n, rest) {
    n = 0
    rest = s
    while (match(rest, re)) {
        n++
        rest = substr(rest, RSTART + RLENGTH)
    }
    return n
}

function check_struct_body(body, lineno,   i, n, c, pd, bd, chunk, blank_chunk, prefix) {
    # Strip the enclosing `{ ... }` of the struct body.
    sub(/^[^{]*[{]/, "", body)
    sub(/[}][^}]*$/, "", body)
    pd = 0
    bd = 0
    chunk = ""
    n = length(body)
    for (i = 1; i <= n; i++) {
        c = substr(body, i, 1)
        if (c == "(") {
            pd++
            chunk = chunk c
        } else if (c == ")") {
            pd--
            chunk = chunk c
        } else if (c == "[") {
            bd++
            chunk = chunk c
        } else if (c == "]") {
            bd--
            chunk = chunk c
        } else if (c == "," && pd == 0 && bd == 0) {
            inspect_struct_field(chunk, lineno)
            chunk = ""
        } else {
            chunk = chunk c
        }
    }
    if (il_trim(chunk) != "") {
        inspect_struct_field(chunk, lineno)
    }
}

function inspect_struct_field(chunk, lineno,   blank_chunk, prefix) {
    blank_chunk = il_blank_strings(chunk)
    if (blank_chunk ~ /(^|[^A-Za-z0-9_])network_ready_initially_open[ \t]*:[ \t]*bool([^A-Za-z0-9_]|$)/) {
        field_found = 1
        match(chunk, /(^|[^A-Za-z0-9_])network_ready_initially_open[ \t]*:/)
        prefix = substr(chunk, 1, RSTART - 1)
        if (prefix ~ /(^|[^A-Za-z0-9_])default[ \t]*=/) {
            printf("%s\t%d\tAgentHandleConfig.network_ready_initially_open specifies a custom serde default; it must default to false (closed)\n",
                subject, lineno)
        }
    }
}

function check_engine_fn(body, lineno,   n_open, n_closed) {
    if (body !~ /AgentEngine::new[ \t]*[(]/) return
    engine_ctor_found = 1
    n_open = count_matches(body, "NetworkReadyGate::already_ready[ \t]*[(][ \t]*[)]")
    n_closed = count_matches(body, "NetworkReadyGate::new[ \t]*[(][ \t]*[)]")
    if (n_closed == 0) {
        printf("%s\t%d\tAgentEngine gate creation no longer defaults to closed NetworkReadyGate::new()\n",
            subject, lineno)
    } else if (n_open > 0) {
        if (n_open != 1 || body !~ OPT_IN_RE) {
            printf("%s\t%d\tAgentEngine gate creation uses NetworkReadyGate::already_ready() outside an explicit network_ready_initially_open opt-in defaulting to NetworkReadyGate::new()\n",
                subject, lineno)
        }
    }
}

{
    il_guard_raw($0, FILENAME, FNR)
    code = il_decomment($0)
    counted = il_blank_strings(code)
    start_depth = depth

    if (test_level == 0 && !test_arm && counted ~ /#[ \t]*\[[ \t]*cfg[ \t]*[(][ \t]*test[ \t]*[)][ \t]*\]/) {
        test_arm = 1
    }
    if (test_arm && index(counted, "{") > 0) {
        o = index(counted, "{")
        test_level = start_depth + il_delta(substr(counted, 1, o), "{", "}")
        test_arm = 0
    }
    if (test_level > 0) {
        depth += il_delta(counted, "{", "}")
        if (depth < test_level) test_level = 0
        next
    }

    if (depth == 0 && struct_level == 0 && !struct_arm) {
        if (code ~ /^[ \t]*#\[/) {
            pre_struct_attrs = pre_struct_attrs " " code
        } else if (counted ~ /(^|[^A-Za-z0-9_])struct[ \t]+AgentHandleConfig([^A-Za-z0-9_]|$)/) {
            struct_found = 1
            struct_arm = 1
            struct_line = FNR
            struct_body = ""
            if (pre_struct_attrs ~ /(^|[^A-Za-z0-9_])default[ \t]*=/) {
                printf("%s\t%d\tAgentHandleConfig uses a container-level custom serde default; network_ready_initially_open must default to false (closed)\n",
                    subject, FNR)
            }
            pre_struct_attrs = ""
        } else if (il_trim(counted) != "") {
            pre_struct_attrs = ""
        }
    }

    if (struct_arm && index(counted, "{") > 0) {
        o = index(counted, "{")
        struct_level = start_depth + il_delta(substr(counted, 1, o), "{", "}")
        struct_arm = 0
        struct_body = substr(code, o)
    } else if (struct_level > 0) {
        struct_body = struct_body " " code
    }

    if (struct_level == 0) {
        if (match(counted, FN_RE)) {
            fn_pending = 1
            fn_pending_age = 0
            fn_pending_line = FNR
        } else if (fn_pending) {
            fn_pending_age++
            if (fn_pending_age > 25 || counted ~ TYPE_RE) fn_pending = 0
        }

        if (fn_pending && index(counted, ";") > 0 && index(counted, "{") == 0) {
            fn_pending = 0
        } else if (fn_pending && index(counted, "{") > 0) {
            o = index(counted, "{")
            top++
            frame_base[top] = start_depth + il_delta(substr(counted, 1, o), "{", "}")
            frame_line[top] = fn_pending_line
            frame_body[top] = substr(counted, o)
            fn_pending = 0
        } else if (top > 0) {
            frame_body[top] = frame_body[top] " " counted
        }
    }

    depth += il_delta(counted, "{", "}")
    if (struct_level > 0 && depth < struct_level) {
        check_struct_body(struct_body, struct_line)
        struct_level = 0
        struct_body = ""
    }
    while (top > 0 && depth < frame_base[top]) {
        check_engine_fn(frame_body[top], frame_line[top])
        top--
    }
}

END {
    if (struct_level > 0) {
        check_struct_body(struct_body, struct_line)
    }
    while (top > 0) {
        check_engine_fn(frame_body[top], frame_line[top])
        top--
    }
    if (!struct_found) {
        printf("%s\t1\tstruct AgentHandleConfig not found; the FFI network-ready config moved\n", subject)
    } else if (!field_found) {
        printf("%s\t%d\tAgentHandleConfig no longer declares network_ready_initially_open: bool\n",
            subject, struct_line)
    }
    if (!engine_ctor_found) {
        printf("%s\t1\tAgentEngine::new not found in agent_ffi.rs; the FFI engine gate construction moved\n", subject)
    }
}
