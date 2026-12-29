import os
from pathlib import Path
import subprocess
import tempfile
import unittest


class WindowsArtifact(unittest.TestCase):
    def inspect_win7(self, imports, description="PE32+ executable (console) x86-64, for MS Windows"):
        root = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as temp:
            work = Path(temp)
            executable = work / "airgraph chat.exe"
            executable.write_bytes(b"fixture inspected, never executed")
            for tool, variable in (
                ("file", "PE_DESCRIPTION"),
                ("x86_64-w64-mingw32-objdump", "PE_IMPORTS"),
                ("i686-w64-mingw32-objdump", "PE_IMPORTS"),
            ):
                script = work / tool
                script.write_text(f'#!/bin/sh\nprintf "%s\\n" "${variable}"\n')
                script.chmod(0o700)
            env = {
                **os.environ, "PATH": str(work) + os.pathsep + os.environ["PATH"],
                "PE_DESCRIPTION": description, "PE_IMPORTS": imports,
            }
            return subprocess.run(
                ["bash", root / "check-win-artifact.sh", "--win7", executable],
                env=env, capture_output=True, text=True,
            )

    def test_win7_accepts_clean_imports_for_both_architectures(self):
        imports = "\n\n".join(
            f"DLL Name: {dll}\n vma: Ordinal Hint Member-Name Bound-To\n 1000 <none> 0001 {symbol}"
            for dll, symbol in (
                ("KERNEL32.dll", "CreateFileW"), ("ADVAPI32.dll", "OpenProcessToken"),
                ("WS2_32.dll", "WSAStartup"), ("IPHLPAPI.dll", "GetAdaptersAddresses"),
                ("bcrypt.dll", "BCryptGenRandom"), ("msvcrt.dll", "malloc"),
                ("ntdll.dll", "NtCreateFile"), ("USERENV.dll", "GetUserProfileDirectoryW"),
            )
        )
        for description in (
            "PE32+ executable (console) x86-64, for MS Windows",
            "PE32 executable (console) Intel 80386, for MS Windows",
        ):
            with self.subTest(description=description):
                result = self.inspect_win7(imports, description)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("PASS windows7 cross-build (not executed)", result.stdout)

    def test_win7_rejects_each_post_win7_symbol_in_both_objdump_formats(self):
        for symbol in (
            "ProcessPrng", "WaitOnAddress", "WakeByAddressSingle", "WakeByAddressAll",
            "GetSystemTimePreciseAsFileTime", "GetHostNameW", "SystemTimeToTzSpecificLocalTimeEx",
        ):
            for row in (f" 1000 <none> 0001 {symbol}", f" 1000 1234 {symbol}"):
                with self.subTest(symbol=symbol, row=row):
                    result = self.inspect_win7(f"DLL Name: KERNEL32.dll\n{row}")
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn(f"post-Win7 import: {symbol}", result.stderr)

    def test_win7_rejects_runtime_and_nonbaseline_dlls(self):
        for dll in (
            "bcryptprimitives.dll", "api-ms-win-core-synch-l1-2-0.dll",
            "api-ms-win-crt-runtime-l1-1-0.dll", "API-MS-WIN-CRT-HEAP-L1-1-0.DLL",
            "ucrtbase.dll", "libwinpthread-1.dll", "libgcc_s_seh-1.dll", "custom.dll",
        ):
            with self.subTest(dll=dll):
                result = self.inspect_win7(f"DLL Name: {dll}\n 1000 0001 Example")
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(f"unexpected Win7 DLL: {dll.lower()}", result.stderr)

    def test_win7_reports_all_blockers_not_just_the_first(self):
        result = self.inspect_win7(
            "DLL Name: bcryptprimitives.dll\n 1000 0001 ProcessPrng\n\n"
            "DLL Name: api-ms-win-crt-runtime-l1-1-0.dll\n 2000 0001 malloc\n\n"
            "DLL Name: kernel32.dll\n 3000 0001 SystemTimeToTzSpecificLocalTimeEx"
        )
        self.assertNotEqual(result.returncode, 0)
        for blocker in ("bcryptprimitives.dll", "api-ms-win-crt-runtime-l1-1-0.dll",
                        "ProcessPrng", "SystemTimeToTzSpecificLocalTimeEx"):
            self.assertIn(blocker, result.stderr)

    def test_win7_rejects_nonexecutables_and_unparsed_import_tables(self):
        for description, imports in (
            ("PE32+ executable (DLL) x86-64, for MS Windows", "DLL Name: KERNEL32.dll\n 1000 0001 CreateFileW"),
            ("ELF 64-bit executable", "DLL Name: KERNEL32.dll\n 1000 0001 CreateFileW"),
            ("PE32+ executable (console) x86-64, for MS Windows", ""),
            ("PE32+ executable (console) x86-64, for MS Windows", "DLL Name: KERNEL32.dll"),
        ):
            with self.subTest(description=description, imports=imports):
                self.assertNotEqual(self.inspect_win7(imports, description).returncode, 0)

    def test_inspection_never_claims_execution(self):
        root = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as temp:
            work = Path(temp)
            executable = work / "airgraph cli.exe"
            executable.write_bytes(b"fixture inspected, never executed")
            for tool, source in {
                "file": '#!/bin/sh\nprintf "%s\\n" "$PE_DESCRIPTION"\n',
                "x86_64-w64-mingw32-objdump": '#!/bin/sh\nprintf "%s\\n" "$PE_IMPORTS"\n',
            }.items():
                script = work / tool
                script.write_text(source)
                script.chmod(0o700)
            env = {**os.environ, "PATH": str(work) + os.pathsep + os.environ["PATH"]}
            for description, imports, accepted in (
                ("PE32+ executable (console) x86-64, for MS Windows", "DLL Name: KERNEL32.dll\nDLL Name: WS2_32.dll", True),
                ("PE32 executable (console) Intel 80386, for MS Windows", "DLL Name: KERNEL32.dll", False),
                ("PE32+ executable (DLL) x86-64, for MS Windows", "DLL Name: KERNEL32.dll", False),
                ("PE32+ executable (console) x86-64, for MS Windows", "DLL Name: libwinpthread-1.dll", False),
                ("PE32+ executable (console) x86-64, for MS Windows", "", False),
            ):
                with self.subTest(description=description, imports=imports):
                    result = subprocess.run(["bash", root / "check-win-artifact.sh", executable],
                                            env={**env, "PE_DESCRIPTION": description, "PE_IMPORTS": imports},
                                            capture_output=True, text=True)
                    self.assertEqual(result.returncode == 0, accepted)
                    self.assertEqual("PASS windows cross-build (not executed)" in result.stdout, accepted)
