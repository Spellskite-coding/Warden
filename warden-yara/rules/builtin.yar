rule Eicar_Test_File
{
    meta:
        description = "The EICAR antivirus test file - a standard, harmless string every AV/EDR vendor uses to verify on-access detection actually works"
        severity = "high"
    strings:
        $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*" ascii
    condition:
        $eicar
}

rule Bash_Dev_Tcp_Reverse_Shell
{
    meta:
        description = "Bash /dev/tcp or /dev/udp reverse shell pattern combined with exec"
        severity = "high"
        // A plain, unmodified `/bin/bash` binary itself contains the bare
        // literal string "/dev/tcp/" (used internally to implement its own
        // /dev/tcp redirection feature) alongside "exec " somewhere in its
        // compiled strings table - confirmed live: copying stock
        // /usr/bin/bash into a watched directory matched this rule and got
        // quarantined as a "reverse shell", a real false positive against
        // one of the most common legitimate binaries on any Linux system.
        // Two changes close that without weakening real detection: the
        // redirection-operator regex only matches actual shell REDIRECTION
        // SYNTAX (">/dev/tcp/host/port", "3<>/dev/tcp/..."), which the bare
        // path string inside bash's own binary doesn't happen to be
        // adjacent to; and both trigger strings must appear within the
        // first 64KB of the file, which any real reverse-shell payload
        // (always a small text script, from a one-liner up to a few KB)
        // does trivially.
        //
        // This used to be a plain `filesize < 65536` condition gating the
        // *entire* file instead - found, in a later review, to be a real
        // bypass: an attacker can keep the actual payload unchanged (still
        // a working reverse shell) and just pad the file past 64KB with
        // trailing junk (a comment block, here-doc, or anything bash never
        // reaches), pushing `filesize` over the cutoff and making YARA
        // skip scanning the file's content at all. Bounding *where* the
        // matched strings must occur - rather than exempting the whole
        // file once it crosses a size threshold - still lets a script grow
        // arbitrarily large after the payload without evading detection.
    strings:
        $tcp_redir = /[<>]&?\s{0,2}\/dev\/tcp\// ascii
        $udp_redir = /[<>]&?\s{0,2}\/dev\/udp\// ascii
        $exec = "exec " ascii
    condition:
        (($tcp_redir in (0..65536)) or ($udp_redir in (0..65536))) and ($exec in (0..65536))
}

rule Netcat_Reverse_Shell
{
    meta:
        description = "netcat invoked with -e/-c to bind a shell to a socket"
        severity = "high"
    strings:
        $a = "nc -e" ascii
        $b = "ncat -e" ascii
        $c = "nc.traditional -e" ascii
        $d = /nc(\.traditional)?\s+-[a-zA-Z]*e[a-zA-Z]*\s/ ascii
    condition:
        any of them
}

rule Python_Reverse_Shell
{
    meta:
        description = "Common Python reverse shell one-liner pattern (socket + dup2 + pty/exec)"
        severity = "high"
    strings:
        $socket = "socket.socket" ascii
        $dup2 = "dup2" ascii
        $spawn = "pty.spawn" ascii
        $exec_family = /os\.(system|execve)/ ascii
    condition:
        $socket and $dup2 and ($spawn or $exec_family)
}

rule Php_Webshell_Obfuscated
{
    meta:
        description = "PHP webshell pattern: eval/system/exec fed by base64/gzinflate-decoded request input"
        severity = "critical"
    strings:
        $eval = "eval(" ascii
        $sys = /\b(system|exec|shell_exec|passthru)\s*\(/ ascii
        $decode = /base64_decode|gzinflate|str_rot13/ ascii
        $input = /\$_(POST|GET|REQUEST|COOKIE)/ ascii
    condition:
        ($eval or $sys) and $decode and $input
}

rule Base64_Piped_To_Shell
{
    meta:
        description = "base64-decoded content piped directly into a shell interpreter"
        severity = "high"
    strings:
        $a = /base64\s+(-d|--decode)[^\n]{0,40}\|\s*(ba)?sh\b/ ascii
        $b = /echo\s+[A-Za-z0-9+\/=]{20,}\s*\|\s*base64\s+(-d|--decode)/ ascii
    condition:
        any of them
}

rule Linux_Infostealer_Credential_Harvester
{
    meta:
        description = "Script or binary referencing several credential stores (browser logins/cookies, wallets, SSH keys, cloud tokens, messenger sessions) together with a common exfiltration channel - the typical shape of a commodity Linux infostealer"
        author = "Warden"
    strings:
        $c1 = "logins.json"
        $c2 = "key4.db"
        $c3 = "Login Data"
        $c4 = "Local State"
        $c5 = "cookies.sqlite"
        $c6 = "wallet.dat"
        $c7 = ".electrum"
        $c8 = "nkbihfbeogaeaoehlefnkodbefgpgknn"
        $c9 = ".ssh/id_"
        $c10 = ".aws/credentials"
        $c11 = "Local Storage/leveldb"
        $c12 = "TelegramDesktop/tdata"
        $c13 = ".git-credentials"
        $c14 = "exodus.wallet"
        $c15 = ".kdbx"
        $c16 = "keepassxc.ini"
        $c17 = "Safe Storage"
        $c18 = "os_crypt"
        $c19 = "secretstorage"
        $c20 = "secret-tool lookup"
        $c21 = "filezilla/sitemanager.xml"
        $c22 = "Bitwarden/data.json"
        // Exfiltration endpoints are written as hex on purpose, so this rule
        // file itself (and anything quoting it) never matches its own rule.
        // The compiled-in copy is additionally XOR-encoded (build.rs).
        $x1 = { 61 70 69 2E 74 65 6C 65 67 72 61 6D 2E 6F 72 67 2F 62 6F 74 }
        $x2 = { 2F 61 70 69 2F 77 65 62 68 6F 6F 6B 73 2F }
        $x3 = { 73 65 6E 64 44 6F 63 75 6D 65 6E 74 }
        $x4 = { 67 6F 66 69 6C 65 2E 69 6F }
        $x5 = { 74 72 61 6E 73 66 65 72 2E 73 68 }
        $x6 = { 77 65 62 68 6F 6F 6B 2E 73 69 74 65 }
    condition:
        filesize < 20MB and 3 of ($c*) and any of ($x*)
}
