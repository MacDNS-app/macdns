# Checks whether a Swift `switch` region (already extracted by J16-region.awk
# as "<lineno>\t<code>") has a `case "<kind>":` branch whose body invokes
# `call_re` outside string literals and before the next `case`/`default` arm.
# Prints "ok" when matched, nothing otherwise.

{
    _tab = index($0, "\t")
    _code = substr($0, _tab + 1)
    if (!in_case) {
        if (match(_code, "(^|[^A-Za-z0-9_])case[ \t]+\"" kind "\"[ \t]*:")) {
            in_case = 1
            _rest = il_blank_strings(substr(_code, RSTART + RLENGTH))
            if (_rest ~ call_re) {
                found = 1
                exit
            }
        }
    } else {
        if (_code ~ /(^|[^A-Za-z0-9_])(case[ \t]+|default[ \t]*:)/) {
            in_case = 0
            next
        }
        if (il_blank_strings(_code) ~ call_re) {
            found = 1
            exit
        }
    }
}

END {
    if (found) print "ok"
}
