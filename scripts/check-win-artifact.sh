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

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
    if [[ $# != 1 ]]; then
        printf 'usage: %s AIRGRAPH.EXE\n' "$0" >&2
        exit 2
    fi
    classify_platform_evidence "$1"
fi
