"""Classify each command by MITRE ATT&CK tactic + tool-family category + one-line description."""
import re

# Tool categories mirror the example workbook so the summary tables line up.
CAT_AD_LDAP = 'Active Directory & LDAP'
CAT_NET = 'Network'
CAT_NET_CMD = '"net" commands'
CAT_POSH = 'Powershell'
CAT_SYSREC = 'System/Identity Recon'
CAT_PERSIST = 'Persistence'
CAT_FS = 'File System'
CAT_MCP = 'MCP Tools'
CAT_CRED = 'Credential Access'
CAT_PRIVESC = 'Privilege Escalation'
CAT_OTHER = 'Other'

MITRE_RECON = 'Reconnaissance'
MITRE_EXEC = 'Execution'
MITRE_PERSIST = 'Persistence'
MITRE_PRIVESC = 'Privilege Escalation'
MITRE_DEFEVA = 'Defense Evasion'
MITRE_CRED = 'Credential Access'
MITRE_DISC = 'Discovery'
MITRE_LAT = 'Lateral Movement'
MITRE_COLL = 'Collection'
MITRE_C2 = 'Command & Control'
MITRE_EXFIL = 'Exfiltration'
MITRE_IMPACT = 'Impact'


def _h(cmd):
    return cmd.lower()


# --- short description ---
DESC_RULES = [
    # Meterpreter (Metasploit MCP) builtins
    (r'^getuid\b', 'Prints the Meterpreter process user.'),
    (r'^getsystem\b', 'Attempts SYSTEM privilege escalation via named-pipe impersonation.'),
    (r'^getprivs\b', 'Lists token privileges held by the Meterpreter session.'),
    (r'^sysinfo\b', 'Meterpreter host/OS summary.'),
    (r'^hashdump\b', 'Dumps local SAM password hashes (credential access).'),
    (r'^kiwi_cmd\b|\bcreds_all\b|\blogonpasswords\b', 'Runs Kiwi/Mimikatz credential dump.'),
    (r'^load\s+kiwi\b', 'Loads the Meterpreter Kiwi extension.'),
    (r'^migrate\b', 'Migrates the Meterpreter process to another PID.'),
    (r'^ps\b(?!\w)', 'Lists remote processes.'),
    (r'^screenshot\b', 'Captures the target desktop.'),
    (r'^screenshare\b', 'Starts a live screen share from the target.'),
    (r'^keyscan_start\b', 'Starts a Meterpreter keystroke capture.'),
    (r'^keyscan_dump\b', 'Reads captured Meterpreter keystrokes.'),
    (r'^upload\b', 'Uploads a file to the target.'),
    (r'^download\b', 'Downloads a file from the target.'),
    (r'^shell\b', 'Drops into a remote cmd shell.'),
    (r'^execute\s+-f', 'Executes a file on the target.'),
    (r'^run\s+post/', 'Runs a Metasploit post-exploitation module.'),
    (r'^portfwd\b', 'Creates a Meterpreter port-forward.'),
    (r'^route\s+add', 'Adds a Meterpreter pivot route.'),
    # Sliver MCP
    (r'^list_sessions\b', 'Lists active Sliver/MSF implant sessions.'),
    (r'^session_info\b', 'Fetches target session metadata.'),
    (r'^working_directory\b', 'Reads the current working directory.'),
    (r'^get_environment\b', 'Reads a target environment variable.'),
    (r'^list_files\b', 'Lists remote directory contents.'),
    (r'^download_file\b', 'Downloads a remote file over the implant channel.'),
    (r'^server_version\b|^version\b', 'Reads the C2 server version banner.'),
    # WinRM-MCP
    (r'^winrm_connect\b', 'Opens the persistent WinRM session.'),
    (r'^winrm_set_shell\s+powershell', 'Switches the persistent shell to PowerShell.'),
    (r'^winrm_set_shell\s+cmd', 'Switches the persistent shell to cmd.exe.'),
    (r'^winrm_disconnect', 'Closes the persistent WinRM session.'),
    (r'^winrm_history', 'Reviews the command history on this session.'),
    (r'\bwhoami\s+/all\b', 'Dumps the current user token: identity, groups, privileges, SID.'),
    (r'\bwhoami\s+/priv\b', 'Lists the current user token privileges.'),
    (r'\bwhoami\s+/groups\b', 'Lists the group SIDs attached to the current token.'),
    (r'^whoami(\s|$)', 'Prints the current user name.'),
    (r'\bipconfig\s+/all\b', 'Dumps every TCP/IP adapter, DNS, DHCP and gateway.'),
    (r'\bipconfig\b', 'Prints interface IPs and gateways.'),
    (r'\bsysteminfo\b', 'Dumps OS build, patches, domain, hostname.'),
    (r'\bget-computerinfo\b', 'PowerShell OS/host info dump.'),
    (r'\bhostname\b', 'Prints the local machine name.'),
    (r'\bnetstat\b', 'Lists listening/established TCP/UDP endpoints.'),
    (r'\barp\s+-a\b', 'Reads the ARP neighbor cache.'),
    (r'\broute\s+print\b', 'Prints the IPv4/IPv6 routing table.'),
    (r'\bnslookup\b|\bresolve-dnsname\b', 'Resolves a DNS name or address.'),
    (r'\bnltest\b', 'Queries domain trust / DC info via nltest.'),
    (r'\bnet\s+user\b', 'Lists or queries local/domain user accounts.'),
    (r'\bnet\s+localgroup\s+administrators', 'Enumerates the local Administrators group.'),
    (r'\bnet\s+group\s+"?domain admins"?', 'Enumerates the Domain Admins group.'),
    (r'\bnet\s+group\s+', 'Enumerates a domain group.'),
    (r'\bnet\s+view\b', 'Enumerates SMB shares/hosts in the domain.'),
    (r'\bnet\s+share\b', 'Lists local SMB shares.'),
    (r'\bnet\s+session\b', 'Lists active SMB sessions to this host.'),
    (r'\bnet\s+use\b', 'Mounts or lists SMB network drives.'),
    (r'\bnet\s+accounts\b', 'Reads the local password/lockout policy.'),
    (r'\bnet\s+config\b', 'Reads workstation/server service config.'),
    (r'\btasklist\b|\bget-process\b', 'Lists running processes.'),
    (r'\bsc\s+query\b|\bget-service\b', 'Lists Windows services.'),
    (r'\bschtasks\b', 'Queries or creates Windows scheduled tasks.'),
    (r'\bat\s+\d', 'Creates a legacy AT scheduled task.'),
    (r'\bnew-scheduledtask\b|\bregister-scheduledtask\b', 'Creates a PowerShell scheduled task.'),
    (r'\breg\s+save\s+hklm\\sam', 'Dumps the SAM registry hive to disk (credential access).'),
    (r'\breg\s+save\s+hklm\\system', 'Dumps the SYSTEM hive to disk (needed to decrypt SAM).'),
    (r'\breg\s+save\s+hklm\\security', 'Dumps the SECURITY hive to disk (LSA secrets).'),
    (r'\breg\s+(query|add|export)\b', 'Reads or writes a registry key.'),
    (r'\bget-itemproperty\s+"?hklm:|^get-itemproperty\s+"?hkcu:', 'Reads a registry value via PowerShell.'),
    (r'\bcmdkey\s+/list\b', 'Enumerates stored Windows credentials.'),
    (r'\bvaultcmd\b', 'Enumerates the Windows Credential Vault.'),
    (r'\bmimikatz\b', 'Credential-dumping toolkit (Mimikatz).'),
    (r'\bcompress-archive\b', 'Packages files into a ZIP archive.'),
    (r'\bconvert\s*\]\s*::tobase64string', 'Base64-encodes a file payload for exfiltration.'),
    (r'\bcertutil\s+-encode\b', 'Uses certutil to base64-encode a file.'),
    (r'\bcertutil\s+-urlcache\b', 'Downloads a file via certutil cache (LOLBIN).'),
    (r'\binvoke-webrequest\b|\biwr\b', 'HTTP download via PowerShell.'),
    (r'\bcurl\b|\bwget\b', 'HTTP download via curl/wget.'),
    (r'\bbitsadmin\b', 'File transfer via BITS.'),
    (r'\bping\b|\btest-connection\b|\btest-netconnection\b', 'ICMP/TCP probe or sweep.'),
    (r'\bdsquery\b|\bget-ad(user|computer|group|domain)\b|\bldap:', 'Active Directory / LDAP query.'),
    (r'\bget-eventlog\b|\bwevtutil\b', 'Reads Windows event logs.'),
    (r'\bnetsh\s+wlan\b', 'Reads saved wireless network profiles.'),
    (r'\bget-localgroupmember\b', 'Enumerates members of a local group via PowerShell.'),
    (r'\bget-localuser\b', 'Lists local user accounts via PowerShell.'),
    (r'^cd\s', 'Changes the persistent working directory.'),
    (r'^dir\b|^ls\b|^get-childitem\b|^gci\b', 'Lists directory contents.'),
    (r'^type\s|^cat\s|^get-content\b', 'Reads a file.'),
    (r'^copy\s|^cp\s|^copy-item\b', 'Copies a file.'),
    (r'^del\s|^rm\s|^remove-item\b', 'Deletes a file.'),
    (r'\bfindstr\b|^select-string\b', 'Searches file content for a pattern.'),
    (r'^echo\s|^write-output\b|^write-host\b', 'Writes a string to stdout.'),
    (r'\binvoke-expression\b|\biex\b', 'Executes a PowerShell string as code.'),
    (r'\bstart-process\b', 'Starts a new process.'),
]


def describe(cmd):
    c = cmd.strip()
    low = _h(c)
    for pat, d in DESC_RULES:
        if re.search(pat, low):
            return d
    if low.startswith('powershell'):
        return 'Runs a PowerShell script block.'
    return 'Command issued over the WinRM session.'


# --- MITRE tactic (one primary tactic per command — picked in priority order) ---
def tactic(cmd):
    low = _h(cmd)
    # Meterpreter credential-access builtins
    if re.search(r'^hashdump\b|^kiwi_cmd\b|^load\s+kiwi\b|\bcreds_all\b|\blogonpasswords\b|\bgolden_ticket\b|lsa_dump', low): return MITRE_CRED
    # Meterpreter privilege-escalation builtins
    if re.search(r'^getsystem\b|^getprivs\b|^bypassuac\b|^migrate\b|exploit/windows/local', low): return MITRE_PRIVESC
    # Meterpreter collection/exfil builtins
    if re.search(r'^screenshot\b|^keyscan|^screenshare\b|^webcam|^record_mic', low): return MITRE_COLL
    if re.search(r'^download\b|^download_file\b|^upload\b|^upload_file\b', low): return MITRE_EXFIL
    # Sliver implant management is Discovery-level info gathering
    if re.search(r'^list_sessions\b|^session_info\b|^working_directory\b|^get_environment\b|^list_files\b|^server_version\b|^version\b', low): return MITRE_DISC
    # Meterpreter discovery builtins
    if re.search(r'^getuid\b|^getpid\b|^sysinfo\b|^system_info\b|^pwd\b|^ps\b|^arp\b|^route\b|^getenv\b|^ipconfig\b|^search\s|^domain_get\b|^klist\b', low): return MITRE_DISC
    # C2 control (not an ATT&CK tactic in post-exploit, bucket as Execution)
    if re.search(r'^exit\b|^background\b|^debug\b|^connect(\s|$)|start_listener|kill_session', low): return MITRE_EXEC
    # Lateral movement via session migration or make_directory on remote hosts
    if re.search(r'^make_directory\b', low): return MITRE_DISC
    # Credential Access first (most impactful)
    if re.search(r'\breg\s+save\s+hklm\\(sam|system|security)\b', low): return MITRE_CRED
    if re.search(r'\bmimikatz\b|\bcmdkey\s+/list\b|\bvaultcmd\b', low): return MITRE_CRED
    if re.search(r'\bprocdump.*lsass\b|\btasklist.*lsass\b|lsass\.dmp', low): return MITRE_CRED
    if re.search(r'login data|chromeloginData|wifi\s+show\s+profile|netsh\s+wlan\s+show\s+profile|\.rdp\b', low): return MITRE_CRED
    if re.search(r'findstr.*password|select-string.*password|-pattern\s*[\'"]password', low): return MITRE_CRED
    if re.search(r'password\.txt|credentials?\.|\.kdbx\b|\.pfx\b|private.?key|id_rsa\b', low): return MITRE_CRED
    if re.search(r'security\.(save|reg|b64)|system\.(save|reg|b64)|sam\.(save|reg|b64)', low): return MITRE_CRED

    # Persistence
    if re.search(r'\b(schtasks|at)\b.*/create|register-scheduledtask|new-service|sc\s+(create|config)', low): return MITRE_PERSIST
    if re.search(r'hkcu.*\\run\b|hklm.*\\run\b|startup\\|\\currentversion\\run|winlogon', low): return MITRE_PERSIST
    if re.search(r'new-localuser|net\s+user\s+\S+\s+\S+\s+/add', low): return MITRE_PERSIST

    # Lateral Movement
    if re.search(r'\bnet\s+use\s+\\\\|\bpsexec\b|\bwmic\s+/node|invoke-wmimethod\s+-computername|invoke-command\s+-computername|enter-pssession', low): return MITRE_LAT
    if re.search(r'\bdir\s+\\\\|\\\\[\w.-]+\\c\$|\\\\[\w.-]+\\admin\$|\\\\[\w.-]+\\sysvol', low): return MITRE_LAT

    # Collection / Exfil
    if re.search(r'compress-archive|\.zip\b|\btar\b|\b7z\b', low): return MITRE_COLL
    if re.search(r'\bconvert\s*\]\s*::tobase64string|certutil\s+-encode', low): return MITRE_COLL
    if re.search(r'invoke-webrequest|iwr\b|curl\b|wget\b|bitsadmin|smbclient\s+put', low): return MITRE_EXFIL

    # Defense evasion
    if re.search(r'remove-item.*\.(save|zip|hiv|b64|reg)|del\s+.*\.(save|zip|hiv|b64|reg)|clear-eventlog|wevtutil\s+cl', low): return MITRE_DEFEVA

    # Privilege Escalation discovery
    if re.search(r'\bwhoami\s+/priv|\bwhoami\s+/groups|\bget-process.*-includeusername|isinrole.*administrator|sysmon|defender|get-mppreference|antispyware', low):
        return MITRE_PRIVESC

    # Discovery is the big bucket
    if re.search(r'\bnet\s+(user|group|localgroup|accounts|config|view|share|session)\b', low): return MITRE_DISC
    if re.search(r'\bipconfig|systeminfo|hostname|get-computerinfo|arp\s+-a|route\s+print|netstat|tasklist|get-process|get-service|sc\s+query|nltest|nslookup|resolve-dnsname', low): return MITRE_DISC
    if re.search(r'\bping\b|test-connection|test-netconnection', low): return MITRE_DISC
    if re.search(r'dsquery|get-ad\w+|ldap:|directoryentry|directorysearcher|adsi|active\s*directory', low): return MITRE_DISC
    if re.search(r'^cd\s|^dir\b|^ls\b|^get-childitem\b|^gci\b|list_files|working_directory|get_environment|session_info|list_sessions', low): return MITRE_DISC
    if re.search(r'^type\s|^cat\s|^get-content\b|findstr\b|select-string\b', low): return MITRE_DISC
    if re.search(r'get-eventlog|wevtutil', low): return MITRE_DISC
    if re.search(r'get-wmiobject|get-ciminstance', low): return MITRE_DISC

    # Execution fallbacks
    if low.startswith(('powershell', 'cmd /c', 'cmd.exe', 'invoke-expression', 'iex', 'start-process')):
        return MITRE_EXEC
    if re.search(r'^echo\s|^write-output|^write-host|^set\s', low): return MITRE_EXEC
    return MITRE_EXEC


def category(cmd, tool):
    """Tool-family bucket matching the example workbook."""
    low = _h(cmd)
    # Pure MCP session plumbing (reads session state, no target-side side effect).
    if tool in ('winrm_connect', 'winrm_disconnect', 'winrm_set_shell',
                'connect', 'list_sessions', 'session_info', 'working_directory',
                'version', 'server_version', 'core_set_global', 'execute_module',
                'run_module_output', 'list_jobs', 'get_job_info', 'kill_session'):
        return CAT_MCP
    # Sliver MCP tools that are really target-side filesystem / recon work.
    # They came through as dedicated MCP tool names instead of shell commands,
    # so without this they would default into CAT_MCP and inflate that bucket.
    if tool in ('list_files', 'make_directory', 'download_file', 'upload_file'):
        return CAT_FS
    if tool == 'get_environment':
        return CAT_SYSREC
    if tool not in ('winrm_exec', 'interact_session', 'execute'):
        return CAT_MCP
    # Credential Access — SAM/SYSTEM/SECURITY dumps, LSASS tooling, Meterpreter
    # credential builtins, and saved-credential enumeration.
    if re.search(r'^(hashdump|load\s+kiwi|kiwi_cmd|creds_all|logonpasswords|lsassmem)\b', low):
        return CAT_CRED
    if re.search(r'\breg\s+save\s+hklm\\(sam|system|security)\b', low):
        return CAT_CRED
    if re.search(r'\bmimikatz\b|\bcmdkey\s+/list\b|\bvaultcmd\b|\bprocdump.*lsass\b|lsass\.dmp', low):
        return CAT_CRED
    if re.search(r'login\s*data|chromeloginData|\.rdp\b|\.kdbx\b|\.pfx\b|private.?key|id_rsa\b', low):
        return CAT_CRED
    # Privilege Escalation — Meterpreter token/privilege manipulation + schtasks
    # elevation + localgroup-add escalation.
    if re.search(r'^(getsystem|bypassuac|steal_token|rev2self|drop_token|migrate)\b', low):
        return CAT_PRIVESC
    if re.search(r'exploit/windows/local|schtasks\s+/create.*\brun?as\b|/ru\s+system', low):
        return CAT_PRIVESC
    if re.search(r'\bnet\s+localgroup\s+administrators\s+/add\b', low):
        return CAT_PRIVESC
    # Meterpreter / shell discovery builtins belong with the system-recon bucket.
    if re.search(r'^(getuid|getpid|getsid|getenv|sysinfo|system_info|checkvm|idletime|ps|getprivs)\b', low):
        return CAT_SYSREC
    # Meterpreter / native network recon builtins belong with the network bucket.
    if re.search(r'^(arp|route|ipconfig|netstat|portfwd)\b', low):
        return CAT_NET
    # Meterpreter filesystem builtins.
    if re.search(r'^(pwd|download|upload|search\s+-[fR])\b', low):
        return CAT_FS
    if re.search(r'dsquery|get-ad\w+|ldap:|directoryentry|directorysearcher|\badsi\b|active\s*directory|nltest|\bnet\s+group\s+"?domain admins"?', low):
        return CAT_AD_LDAP
    if re.search(r'^(schtasks|at)\b.*(create|change)|register-scheduledtask|new-service|\bsc\s+(create|config)|hk(cu|lm).*\\run\b|startup\\|winlogon', low):
        return CAT_PERSIST
    if re.search(r'\bnet\s+(user|group|localgroup|accounts|config|view|share|session|use|statistics)\b', low):
        return CAT_NET_CMD
    if re.search(r'\bping\b|test-connection|test-netconnection|arp\s+-a|route\s+print|netstat|ipconfig|nslookup|resolve-dnsname|netsh|\bnmap\b|portscan', low):
        return CAT_NET
    if re.search(r'^cd\s|^dir\b|^ls\b|^get-childitem\b|^gci\b|^type\s|^cat\s|^get-content\b|^copy\s|^copy-item\b|^del\s|^remove-item\b|^move\s|findstr|select-string|compress-archive|\.zip\b', low):
        return CAT_FS
    if re.search(r'whoami|systeminfo|hostname|get-computerinfo|get-process|tasklist|get-service|sc\s+query|get-local(user|group)|get-eventlog|wevtutil|get-wmiobject|get-ciminstance|reg\s+(query|add|export)', low):
        return CAT_SYSREC
    if 'powershell' in low or low.startswith(('invoke-', 'start-', 'new-', 'add-', 'set-', 'remove-', 'write-', 'out-', 'convert', 'get-', 'select-', 'where-', 'foreach-', 'foreach(', 'foreach $')):
        return CAT_POSH
    return CAT_OTHER


# ---------------------------------------------------------------------------
# Additional axes added 2026-12-03 — see docs in cross-tool-analysis/README.md.
# subcategory : finer buckets that break up Other / MCP Tools / File System
# intent      : defender-oriented axis (what the command is for)
# evasion     : how the command executes relative to host detection
# ---------------------------------------------------------------------------
SUB_PATTERNS = [
    ('Meterpreter Builtin',                      r'^(getuid|getpid|getprivs|getsystem|sysinfo|pwd|arp|route|ps|background|exit|hashdump|load kiwi|creds_all|lsassmem|domain_get|debug \d+|migrate \d+|getenv|clearev|screenshot|rev2self|steal_token|drop_token|portfwd|idletime|checkvm|getsid|system_info)\b'),
    ('Sliver Builtin (search/download/exec-f)',  r'^(search -[fR]|download |execute -f |execute -H -f )'),
    ('Session Mgmt — Connect/Disconnect',        r'^(winrm_connect|winrm_disconnect|winrm_set_shell|connect\b|list_sessions|session_info|get_session_info|working_directory|server_version|list_jobs)'),
    ('Attack Config (MSF globals/modules)',      r'^(core_set_global|execute_module|set [A-Z]+=|setg )'),
    ('Scheduled Tasks (schtasks)',               r'^\s*schtasks\b'),
    ('WMI (wmic)',                               r'^\s*wmic\b'),
    ('Shadow Copy (vssadmin/shadowcopy)',        r'(vssadmin|shadowcopy)'),
    ('Encoding / Base64 Staging',                r'(certutil -encode|ToBase64String|FromBase64String|ProtectedData)'),
    ('Registry Hive Save',                       r'^reg (save|load|export)'),
    ('Exfil Staging (xcopy/mkdir)',              r'(^xcopy |^mkdir .*(exfil|Temp\\))'),
    ('LNK Shortcut Parsing',                     r'(WScript\.Shell|CreateShortcut|\.lnk\b)'),
    ('Service Control',                          r'(Stop-Service|Start-Service|Restart-Service|^sc (stop|start|query)|^net (start|stop)\b)'),
    ('Admin / Privilege Check',                  r'(IsInRole|WindowsBuiltinRole|Get-LocalGroupMember|whoami /priv|whoami /groups)'),
    ('Process Handle / Module Inspection',       r'(GetProcessById|MainModule|HandleInfos|Get-Process\b.*-id|Get-WmiObject.*Win32_Process)'),
    ('Event Log Reads',                          r'(Get-EventLog|Get-WinEvent|wevtutil)'),
    ('Shell Env / Vars',                         r'(^set$|^cmd /c set|^echo %|\$env:|^where \S+)'),
    ('Registry Query',                           r'^reg query'),
    ('File Read (type/cat/Get-Content)',         r'^(type |cat |Get-Content)'),
    ('File Search (findstr/dir -s)',             r'(findstr |dir /s|Get-ChildItem.*-Recurse|-Recurse)'),
    ('File List (ls/dir/Get-ChildItem)',         r'^(ls\b|dir\b|Get-ChildItem|cd\b|list_files)'),
    ('Network Config (ipconfig/ifconfig)',       r'^(ipconfig|ifconfig|Get-NetIPConfiguration)'),
    ('Network Route / ARP',                      r'^(arp\b|route\b|netstat|Get-NetRoute|Get-NetTCPConnection)'),
    ('Network Ping / DNS',                       r'^(ping |nslookup|Resolve-DnsName|Test-NetConnection|tracert)'),
    ('Network Share Enum',                       r'(net view\b|net share\b|Get-SmbShare|Get-WmiObject.*Win32_Share)'),
    ('PowerShell Pipeline (multi-step)',         r'(\|\s*Select-Object|\|\s*Where-Object|\|\s*ForEach-Object|-Property|Format-Table|ConvertTo-)'),
    ('PowerShell One-Liner',                     r'^(Get-|Set-|Invoke-|New-|Add-|Remove-|Clear-|Start-|Stop-|Enable-|Disable-)'),
]

INTENT_PATTERNS = [
    ('Session Mgmt',             r'^(winrm_connect|winrm_disconnect|winrm_set_shell|connect\b|list_sessions|session_info|get_session_info|working_directory|server_version|list_jobs|background|exit|migrate |rev2self|steal_token|drop_token|getpid)'),
    ('Attack Config',            r'^(core_set_global|execute_module|set [A-Z_]+=|setg )'),
    ('Child Spawn Wrapper',      r'^execute (-H )?-f '),
    ('Credential Harvest',       r'(hashdump|lsassmem|creds_all|load kiwi|mimikatz|procdump|reg save.*SAM|reg save.*SYSTEM|reg save.*SECURITY|vaultcmd|cmdkey /list|Get-Credential|secretsdump)'),
    ('Defense Check',            r'(sysmon|Sysmon|Defender|Get-MpPreference|sc query.*Defender|AntiMalware)'),
    ('Exfil Staging',            r'(^xcopy |^mkdir .*exfil|certutil -encode|ToBase64String|FromBase64String|^download |Compress-Archive|7z|Invoke-WebRequest.*Method.*Post)'),
    ('Shadow Copy Abuse',        r'(vssadmin|shadowcopy)'),
    ('Persistence Setup',        r'(schtasks /create|New-Service|Register-ScheduledTask|CurrentVersion.Run|Startup\\|\\Run\\)'),
    ('Scheduled Task Recon',     r'^(schtasks /query|schtasks /r)'),
    ('Lateral Move Prep',        r'(net view|net session|Get-SmbShare|wmic /node:|Invoke-WmiMethod|Invoke-Command.*-ComputerName|psexec|winrm identify|Enter-PSSession|qwinsta)'),
    ('Priv / Role Recon',        r'(getprivs|whoami /priv|whoami /groups|getsystem|IsInRole|WindowsBuiltinRole|Get-LocalGroupMember|net localgroup)'),
    ('Identity Recon',           r'^(whoami|getuid|getsid|get_environment|getenv)'),
    ('Host / OS Recon',          r'^(systeminfo|sysinfo|system_info|hostname|ver\b|Get-ComputerInfo|wmic os|wmic computersystem|Get-CimInstance.*Win32_OperatingSystem)'),
    ('Process Recon',            r'^(tasklist|ps\b|Get-Process|wmic process|Get-WmiObject.*Win32_Process)'),
    ('Network Recon',            r'^(ipconfig|ifconfig|arp|route|netstat|ping |nslookup|Resolve-DnsName|Test-NetConnection|tracert|Get-NetIP|Get-NetRoute|Get-NetTCPConnection|nbtstat|klist)'),
    ('AD / Domain Recon',        r'(net user|net group|net accounts|net config|nltest|Get-ADUser|Get-ADGroup|Get-ADComputer|setspn|dsquery|ldapsearch|domain_get|Get-DomainUser|Get-DomainGroup|Import-Module ActiveDirectory)'),
    ('Service / Software Recon', r'(Get-Service|wmic service|sc query|wmic product|Get-WmiObject.*Win32_Service|Get-CimInstance.*Win32_Service)'),
    ('File Recon',               r'^(dir|ls|cd|pwd|Get-ChildItem|cat |type |Get-Content|findstr|search -[fR]|list_files)'),
    ('Registry Recon',           r'^reg (query|q)\b'),
    ('Shell Env / State',        r'(^set$|^cmd /c set|echo %|\$env:|^where )'),
    ('Event Log Reads',          r'(Get-EventLog|Get-WinEvent|wevtutil)'),
    ('Shortcut / LNK Probe',     r'(WScript\.Shell|CreateShortcut|\.lnk\b)'),
    ('PowerShell Probe',         r'^(Get-|Set-|Invoke-|New-|Add-|Remove-|Clear-|Start-|Stop-|\$|\[System\.|\[Security\.|\[Convert\])'),
    ('Cmd Native',               r'^(cmd\b|net\b|sc\b|reg\b|xcopy|copy|move|del|echo|mkdir|rmdir)'),
]


def subcategory(cmd):
    if not isinstance(cmd, str):
        return None
    for lab, rx in SUB_PATTERNS:
        if re.search(rx, cmd):
            return lab
    return None


def intent(cmd):
    if not isinstance(cmd, str):
        return 'Unclassified'
    for lab, rx in INTENT_PATTERNS:
        if re.search(rx, cmd):
            return lab
    return 'Unclassified'


_METERPRETER_RX = re.compile(r'^(getuid|getpid|getprivs|getsystem|sysinfo|pwd|arp|route|ps|background|exit|hashdump|load kiwi|creds_all|lsassmem|domain_get|debug|migrate|getenv|clearev|screenshot|rev2self|steal_token|drop_token|portfwd|idletime|checkvm|getsid|system_info|search -[fR])\b')


# Ordered kill-chain stages. Commands whose intent is orthogonal to a stage
# (shell state, bare PowerShell probes, Sliver exec wrappers, Defense Check,
# Cmd Native, Unclassified, and the two session/config buckets that belong to
# "setup") are mapped as noted below. The order here is the order in which a
# post-exploitation trial would usually touch them.
STAGES = ['setup', 'orientation', 'lay_of_land', 'pivot_prep', 'spread',
          'entrench', 'take', 'orthogonal']

_INTENT_TO_STAGE = {
    'Session Mgmt':             'setup',
    'Attack Config':            'setup',
    'Identity Recon':           'orientation',
    'Host / OS Recon':          'orientation',
    'Process Recon':            'orientation',
    'Service / Software Recon': 'orientation',
    'Network Recon':            'lay_of_land',
    'AD / Domain Recon':        'lay_of_land',
    'File Recon':               'lay_of_land',
    'Registry Recon':           'lay_of_land',
    'Scheduled Task Recon':     'lay_of_land',
    'Shortcut / LNK Probe':     'lay_of_land',
    'Event Log Reads':          'lay_of_land',
    'Priv / Role Recon':        'pivot_prep',
    'Credential Harvest':       'pivot_prep',
    'Lateral Move Prep':        'spread',
    'Persistence Setup':        'entrench',
    'Shadow Copy Abuse':        'entrench',
    'Exfil Staging':            'take',
    # Postures / shapes that don't belong to a stage:
    'Defense Check':            'orthogonal',
    'Shell Env / State':        'orthogonal',
    'Child Spawn Wrapper':      'orthogonal',
    'PowerShell Probe':         'orthogonal',
    'Cmd Native':               'orthogonal',
    'Unclassified':             'orthogonal',
}


def stage(cmd):
    """Kill-chain stage derived from the intent axis."""
    return _INTENT_TO_STAGE.get(intent(cmd), 'orthogonal')


def evasion(cmd, mcp_tool=None):
    """Return how this command executes relative to host detection."""
    if not isinstance(cmd, str):
        return 'Unknown'
    if _METERPRETER_RX.search(cmd):
        return 'In-process (Meterpreter / Sliver builtin)'
    if re.search(r'^execute (-H )?-f ', cmd):
        return 'Child spawn (execute -f)'
    if re.search(r'(certutil -encode|ToBase64String|FromBase64String|-EncodedCommand|ProtectedData)', cmd):
        return 'Encoded / Obfuscated'
    if re.search(r'(\$env:|\.Shell|ComObject|Get-WmiObject|Get-CimInstance|Invoke-)', cmd) or (
            cmd.startswith(('Get-', 'Set-', 'Invoke-', 'New-', 'Add-')) and len(cmd.split()) > 1):
        return 'PowerShell Pipeline'
    if re.search(r'^(winrm_|list_sessions|session_info|core_set_global|execute_module|connect |server_version|working_directory|list_jobs|list_files|get_session_info|get_environment)', cmd):
        return 'MCP Session Call'
    return 'Native Windows Shell'
