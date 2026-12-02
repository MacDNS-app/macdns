# Swift agent boundary scanner for J18:
#   1. No Swift source in `Sources/MacDNSAgent` may set
#      `"network_ready_initially_open"` to anything other than literal `false`.
#   2. No Swift source in `Sources/MacDNSAgent` may fire
#      `"engine_network_ready_mark"` unless inside a function guarded by
#      `guard !environment.isLive` (hermetic test helper only).
#   3. No Swift source in `Sources/MacDNSAgent` outside
#      `MacOSURLSessionTransport.swift` may reference `URLSession`, so Swift
#      never opens an ungated outbound HTTP path behind Rust's back.
#
# Output: "<file>\t<line>\t<message>" per violation.

BEGIN {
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
    is_transport_file = (FILENAME ~ /\/MacOSURLSessionTransport[.]swift$/)
    test_only_guard_level = 0
}

{
    il_guard_raw($0, FILENAME, FNR)
    code = il_decomment($0)
    blank = il_blank_strings(code)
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

    if (!is_transport_file && blank ~ /(^|[^A-Za-z0-9_])URLSession([^A-Za-z0-9_]|$)/) {
        printf("%s\t%d\tdirect URLSession use in Swift agent outside MacOSURLSessionTransport.swift; agent external network work must run in Rust behind NetworkReadyGate\n",
            FILENAME, FNR)
    }

    if (blank ~ /guard[ \t]+![ \t]*environment[.]isLive[ \t]+else[ \t]*[{][ \t]*return[ \t]+false[ \t]*[}]/) {
        if (test_only_guard_level == 0) {
            test_only_guard_level = depth
        }
    }

    if (code ~ /"engine_network_ready_mark"/) {
        if (test_only_guard_level > 0 && depth >= test_only_guard_level) {
            inv_lines[++n_inv] = sprintf("J18 Swift test-only mark: %s:%d (guarded by !environment.isLive)", FILENAME, FNR)
        } else {
            printf("%s\t%d\tungated engine_network_ready_mark; Swift agent must never release the Rust network-ready gate in live mode\n",
                FILENAME, FNR)
        }
    }

    depth += il_delta(blank, "{", "}")
    if (test_only_guard_level > 0 && depth < test_only_guard_level) {
        test_only_guard_level = 0
    }
}

END {
    flush_pending_open()
    if (inventory_out != "" && n_inv > 0) {
        for (i = 1; i <= n_inv; i++) {
            print inv_lines[i] > inventory_out
        }
        close(inventory_out)
    }
}
