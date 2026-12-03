#!/bin/sh
# Verify that documented suite counts still match freshly captured test logs.
# Usage: sh scripts/check-counts.sh <with-pe-log> <without-pe-log> [docs-dir]
#        sh scripts/check-counts.sh --self-test
set -u

usage() {
    printf 'Usage: %s <with-pe-log> <without-pe-log> [docs-dir]\n' "$0" >&2
    printf '       %s <log> [docs-dir]\n' "$0" >&2
    printf '       %s --self-test\n' "$0" >&2
}

# Print: <Results-lines> <passed> <failed> <skipped> <test_pelib-passed>
summarize_log() {
    awk '
        /^Results: / {
            results++
            for (i = 1; i <= NF; i++) {
                if ($i ~ /^passed,?$/)       passed += $(i - 1)
                else if ($i ~ /^failed,?$/)  failed += $(i - 1)
                else if ($i ~ /^skipped,?$/) skipped += $(i - 1)
            }
        }
        /^test_pelib: / {
            for (i = 1; i <= NF; i++) {
                if ($i ~ /^passed,?$/) pelib += $(i - 1)
            }
        }
        END { printf "%d %d %d %d %d\n", results, passed, failed, skipped, pelib }
    ' "$1"
}

# Split a summary line into s_count/s_pass/s_fail/s_skip/s_pelib.
split_summary() {
    s_rest=${1#* }
    s_count=${1%% *}
    s_pass=${s_rest%% *}
    s_rest=${s_rest#* }
    s_fail=${s_rest%% *}
    s_rest=${s_rest#* }
    s_skip=${s_rest%% *}
    s_pelib=${s_rest##* }
}

# One required literal in one doc.
check_one() {
    co_file=$1
    co_string=$2
    if grep -Fq "$co_string" "$co_file"; then
        printf 'OK      %s: %s\n' "$co_file" "$co_string"
        return 0
    fi
    printf 'MISSING %s: %s\n' "$co_file" "$co_string"
    return 1
}

# A count that the docs spell in more than one literal form: accept any one.
check_any() {
    ca_file=$1
    shift
    for ca_string in "$@"; do
        if grep -Fq "$ca_string" "$ca_file"; then
            printf 'OK      %s: %s\n' "$ca_file" "$ca_string"
            return 0
        fi
    done
    printf 'MISSING %s: ' "$ca_file"
    ca_sep=''
    for ca_string in "$@"; do
        printf '%s%s' "$ca_sep" "$ca_string"
        ca_sep=' | '
    done
    printf '\n'
    return 1
}

# Compare docs with numbers parsed from fresh logs. When have_with=0, only
# no-PE counts are verified (CI can run without a vendor PE).
check_docs() {
    cd_dir=$1
    cd_status=0
    for cd_name in README.md GAPS.md ARCHITECTURE.md; do
        cd_path=$cd_dir/$cd_name
        if [ ! -f "$cd_path" ]; then
            printf 'MISSING %s: <file absent>\n' "$cd_path"
            cd_status=1
            continue
        fi
        if [ "${have_with:-0}" -eq 1 ]; then
            check_one "$cd_path" "$with_pass passed" || cd_status=1
            check_one "$cd_path" "$with_fail failed" || cd_status=1
            check_one "$cd_path" "$with_skip skipped" || cd_status=1
        fi
        check_one "$cd_path" "$without_pass passed" || cd_status=1
        check_one "$cd_path" "$without_fail failed" || cd_status=1
        check_one "$cd_path" "$without_skip skipped" || cd_status=1
        if [ "${have_with:-0}" -eq 1 ]; then
            check_any "$cd_path" "test_pelib: $with_pelib passed" "$with_pelib passes with PE" || cd_status=1
        fi
        check_any "$cd_path" "test_pelib: $without_pelib passed" "$without_pelib without" || cd_status=1
    done
    return "$cd_status"
}

# Prove the checker detects drift using synthetic docs/logs (no live-doc
# format dependency). Tests single-log no-PE mode, which is what CI uses.
run_self_test() {
    st_script=$1
    st_tmp=$(mktemp -d /tmp/opencode/check-counts-selftest.XXXXXX) || {
        printf 'SELFTEST FAIL: cannot create temp dir under /tmp/opencode\n' >&2
        return 1
    }
    trap 'rm -rf "$st_tmp"' EXIT HUP INT TERM

    mkdir -p "$st_tmp/docs" "$st_tmp/corrupt-docs" || return 1
    st_pass=100
    st_fail=0
    st_skip=2
    st_pelib=10
    for st_name in README.md GAPS.md ARCHITECTURE.md; do
        cat > "$st_tmp/docs/$st_name" <<EOF
Measured counts (test fixture)
20 Results lines summing to ${st_pass} passed, ${st_fail} failed, ${st_skip} skipped
test_pelib: ${st_pelib} passed, 0 failed (${st_pelib} without PE)
EOF
        cp "$st_tmp/docs/$st_name" "$st_tmp/corrupt-docs/$st_name" || return 1
    done

    st_log=$st_tmp/no-pe.log
    st_i=1
    while [ "$st_i" -le 19 ]; do
        printf 'Results: 0 passed, 0 failed\n' >> "$st_log"
        st_i=$((st_i + 1))
    done
    printf 'Results: %s passed, %s failed, %s skipped\n' "$st_pass" "$st_fail" "$st_skip" >> "$st_log"
    printf 'test_pelib: %s passed, 0 failed\n' "$st_pelib" >> "$st_log"

    if st_clean_out=$(sh "$st_script" "$st_log" "$st_tmp/docs" 2>&1); then
        st_clean_rc=0
    else
        st_clean_rc=$?
    fi

    if sed "s/${st_pass} passed/CORRUPTED passed/" "$st_tmp/corrupt-docs/README.md" > "$st_tmp/corrupt-readme"; then
        mv "$st_tmp/corrupt-readme" "$st_tmp/corrupt-docs/README.md" || {
            printf 'SELFTEST FAIL: could not corrupt temp doc\n' >&2
            return 1
        }
    else
        printf 'SELFTEST FAIL: could not corrupt temp doc\n' >&2
        return 1
    fi

    if st_corrupt_out=$(sh "$st_script" "$st_log" "$st_tmp/corrupt-docs" 2>&1); then
        st_corrupt_rc=0
    else
        st_corrupt_rc=$?
    fi

    printf 'SELFTEST clean-rc=%s corrupt-rc=%s\n' "$st_clean_rc" "$st_corrupt_rc"
    printf '%s\n' "$st_clean_out"
    printf '%s\n' "$st_corrupt_out"
    if [ "$st_clean_rc" -eq 0 ] && [ "$st_corrupt_rc" -eq 1 ]; then
        printf 'SELFTEST OK: clean docs pass (0), corrupted count detected (1)\n'
        return 0
    fi
    printf 'SELFTEST FAIL: expected clean-rc=0 and corrupt-rc=1\n' >&2
    return 1
}

script_dir=$(unset CDPATH; cd "$(dirname "$0")" && pwd -P) || exit 1
repo_dir=$(dirname "$script_dir")
default_docs=$repo_dir

case $0 in
    */*) self_script=$0 ;;
    *)   self_script=./$0 ;;
esac

if [ "${1:-}" = "--self-test" ]; then
    run_self_test "$self_script"
    exit $?
fi

if [ "$#" -lt 1 ]; then
    usage
    exit 2
fi

with_log=""
without_log=""
docs_dir="$default_docs"

if [ "$#" -eq 1 ]; then
    without_log=$1
elif [ "$#" -eq 2 ]; then
    if [ -d "$2" ]; then
        without_log=$1
        docs_dir=$2
    elif [ -f "$2" ]; then
        with_log=$1
        without_log=$2
    else
        # ambiguous: treat as two logs and let readability check report
        with_log=$1
        without_log=$2
    fi
else
    with_log=$1
    without_log=$2
    if [ -n "${3:-}" ]; then
        docs_dir=$3
    fi
fi

for log_file in $with_log $without_log; do
    if [ -n "$log_file" ] && [ ! -r "$log_file" ]; then
        printf 'ERROR: unreadable log: %s\n' "$log_file" >&2
        exit 1
    fi
done

have_with=0
if [ -n "$with_log" ]; then
    have_with=1
    if with_summary=$(summarize_log "$with_log"); then
        :
    else
        printf 'ERROR: cannot parse log: %s\n' "$with_log" >&2
        exit 1
    fi
    split_summary "$with_summary"
    with_count=$s_count
    with_pass=$s_pass
    with_fail=$s_fail
    with_skip=$s_skip
    with_pelib=$s_pelib
    printf 'with-pe results=%s passed=%s failed=%s skipped=%s pelib=%s\n' \
        "$with_count" "$with_pass" "$with_fail" "$with_skip" "$with_pelib"
fi

if without_summary=$(summarize_log "$without_log"); then
    :
else
    printf 'ERROR: cannot parse log: %s\n' "$without_log" >&2
    exit 1
fi
split_summary "$without_summary"
without_count=$s_count
without_pass=$s_pass
without_fail=$s_fail
without_skip=$s_skip
without_pelib=$s_pelib
printf 'without-pe results=%s passed=%s failed=%s skipped=%s pelib=%s\n' \
    "$without_count" "$without_pass" "$without_fail" "$without_skip" "$without_pelib"

check_docs "$docs_dir"
exit $?
