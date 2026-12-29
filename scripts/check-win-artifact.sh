#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C

check_pe_and_imports() {
    local executable=$1 description output list dll
    [[ -f $executable && -s $executable ]] || return 1
    description=$(file -b -- "$executable")
    printf '%s\n' "$description"
    [[ $description == PE32+\ executable* && $description == *x86-64* && $description != *\(DLL\)* ]] || return 1
    output=$(x86_64-w64-mingw32-objdump -p -- "$executable")
    list=$(awk '/DLL Name:/ { print tolower($3) }' <<< "$output" | sort -u)
    [[ -n $list ]] || return 1
    while IFS= read -r dll; do
        printf 'import %s\n' "$dll"
        case $dll in
            advapi32.dll|bcrypt.dll|bcryptprimitives.dll|crypt32.dll|dbghelp.dll|iphlpapi.dll|kernel32.dll|kernelbase.dll|msvcrt.dll|ntdll.dll|ole32.dll|psapi.dll|secur32.dll|shell32.dll|ucrtbase.dll|user32.dll|userenv.dll|ws2_32.dll|api-ms-win-*.dll|ext-ms-win-*.dll) ;;
            *) printf 'unexpected DLL: %s\n' "$dll" >&2; return 1 ;;
        esac
    done <<< "$list"
}

classify_platform_evidence() {
    local executable=$1
    if check_pe_and_imports "$executable"; then
        printf '%s\n' 'PASS windows cross-build (not executed)'
    else
        printf '%s\n' 'FAIL windows cross-build artifact' >&2
        return 1
    fi
}

check_win7_pe_and_imports() {
    local executable=$1 description tool output list symbols dll symbol failed=0
    [[ -f $executable && -s $executable ]] || return 1
    description=$(file -b -- "$executable")
    printf '%s\n' "$description"
    [[ $description != *\(DLL\)* ]] || return 1
    case $description in
        PE32+\ executable*x86-64*) tool=x86_64-w64-mingw32-objdump ;;
        PE32\ executable*Intel\ 80386*|PE32\ executable*i386*)
            tool=$(command -v i686-w64-mingw32-objdump || command -v objdump) || return 1 ;;
        *) return 1 ;;
    esac
    output=$("$tool" -p -- "$executable") || return 1
    list=$(awk '/DLL Name:/ { print tolower($3) }' <<< "$output" | sort -u)
    [[ -n $list ]] || return 1
    while IFS= read -r dll; do
        printf 'import %s\n' "$dll"
        case $dll in
            advapi32.dll|bcrypt.dll|crypt32.dll|dbghelp.dll|iphlpapi.dll|kernel32.dll|kernelbase.dll|msvcrt.dll|ntdll.dll|ole32.dll|psapi.dll|secur32.dll|shell32.dll|user32.dll|userenv.dll|ws2_32.dll) ;;
            *) printf 'unexpected Win7 DLL: %s\n' "$dll" >&2; failed=1 ;;
        esac
    done <<< "$list"
    # GNU objdump uses either "vma hint name" or "vma <none> hint name".
    # Only read member rows in DLL import blocks, not arbitrary PE text.
    symbols=$(awk '
        /DLL Name:/ { imports=1; next }
        NF == 0 { imports=0 }
        imports && $1 ~ /^[[:xdigit:]]+$/ {
            if ($2 == "<none>" && $3 ~ /^[[:xdigit:]]+$/ && NF >= 4) print $4
            else if ($2 ~ /^[[:xdigit:]]+$/ && NF >= 3) print $3
        }
    ' <<< "$output")
    if [[ -z $symbols ]]; then
        printf 'no named PE imports parsed\n' >&2
        failed=1
    fi
    while IFS= read -r symbol; do
        case $symbol in
            ProcessPrng|WaitOnAddress|WakeByAddressSingle|WakeByAddressAll|GetSystemTimePreciseAsFileTime|GetHostNameW|SystemTimeToTzSpecificLocalTimeEx)
                printf 'post-Win7 import: %s\n' "$symbol" >&2; failed=1 ;;
        esac
    done <<< "$symbols"
    (( failed == 0 ))
}

classify_win7_evidence() {
    if check_win7_pe_and_imports "$1"; then
        printf '%s\n' 'PASS windows7 cross-build (not executed)'
    else
        printf '%s\n' 'FAIL windows7 cross-build artifact' >&2
        return 1
    fi
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
    if [[ $# == 2 && $1 == --win7 ]]; then
        classify_win7_evidence "$2"
        exit $?
    fi
    if [[ $# != 1 ]]; then
        printf 'usage: %s [--win7] AIRGRAPH.EXE\n' "$0" >&2
        exit 2
    fi
    classify_platform_evidence "$1"
fi
