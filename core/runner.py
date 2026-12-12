import shlex
import subprocess

def run_plugin(vol_command, dump, plugin, timeout):
    command = shlex.split(vol_command) + ["-f", str(dump), "-r", "json", plugin]
    try:
        p = subprocess.run(command, capture_output=True, text=True, timeout=timeout, check=False)
        return {"command": command, "stdout": p.stdout, "stderr": p.stderr,
                "returncode": p.returncode, "error": None}
    except FileNotFoundError as e:
        return {"command": command, "stdout": "", "stderr": "", "returncode": 127, "error": str(e)}
    except subprocess.TimeoutExpired:
        return {"command": command, "stdout": "", "stderr": "", "returncode": 124,
                "error": f"Timed out after {timeout} seconds"}
