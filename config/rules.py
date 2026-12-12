# Configurable triage rules; these can produce false positives.
SUSPICIOUS_NAMES = {
    "mimikatz.exe", "lazagne.exe", "procdump.exe", "psexec.exe",
    "paexec.exe", "nc.exe", "ncat.exe", "keylogger.exe",
    "meterpreter.exe",
}
COMMAND_TOKENS = [
    "-encodedcommand", " -enc ", "frombase64string",
    "downloadstring", "invoke-expression", "sekurlsa", "lsass",
]
UNUSUAL_PATHS = [
    r"\appdata\local\temp\", r"\windows\temp\",
    r"\users\public\", r"\downloads\", r"\recycle.bin\",
]
ODD_REMOTE_PORTS = {4444, 5555, 6667, 1337, 31337}
