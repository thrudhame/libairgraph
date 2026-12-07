import os
from pathlib import Path
import subprocess
import tempfile
import unittest


class WindowsArtifact(unittest.TestCase):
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
