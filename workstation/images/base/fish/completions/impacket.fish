# Fish completions for Impacket suite (impacket-* and *.py tools)

set -l _impacket_all \
    impacket-secretsdump secretsdump.py \
    impacket-psexec psexec.py \
    impacket-wmiexec wmiexec.py \
    impacket-smbexec smbexec.py \
    impacket-atexec atexec.py \
    impacket-dcomexec dcomexec.py \
    impacket-GetUserSPNs GetUserSPNs.py \
    impacket-GetNPUsers GetNPUsers.py \
    impacket-getTGT getTGT.py \
    impacket-getST getST.py \
    impacket-ntlmrelayx ntlmrelayx.py \
    impacket-lookupsid lookupsid.py \
    impacket-dacledit dacledit.py \
    impacket-rbcd rbcd.py \
    impacket-ticketer ticketer.py \
    impacket-smbserver smbserver.py

for cmd in $_impacket_all
    complete -c $cmd -o hashes -r -d "NTLM hashes (LMHASH:NTHASH)"
    complete -c $cmd -o aesKey -r -d "AES key for Kerberos auth"
    complete -c $cmd -s k -d "Use Kerberos authentication (KRB5CCNAME)"
    complete -c $cmd -o no-pass -d "Don't ask for password"
    complete -c $cmd -o dc-ip -r -d "IP address of Domain Controller"
    complete -c $cmd -o target-ip -r -d "Target IP address"
    complete -c $cmd -o debug -d "Turn DEBUG output on"
    complete -c $cmd -o ts -d "Add timestamps to output"
end

for cmd in impacket-secretsdump secretsdump.py
    complete -c $cmd -o sam -r -F -d "SYSTEM/SAM hive"
    complete -c $cmd -o system -r -F -d "SYSTEM hive"
    complete -c $cmd -o ntds -r -F -d "NTDS.dit file"
    complete -c $cmd -o just-dc -d "Extract only NTDS.dit data (DRSUAPI)"
    complete -c $cmd -o just-dc-ntlm -d "Extract only NTLM creds from NTDS"
    complete -c $cmd -o just-dc-user -r -d "Extract specific user from NTDS"
    complete -c $cmd -o outputfile -r -F -d "Base output filename"
end

for cmd in impacket-GetUserSPNs GetUserSPNs.py impacket-GetNPUsers GetNPUsers.py
    complete -c $cmd -o request -d "Request TGS/AS-REP tickets"
    complete -c $cmd -o outputfile -r -F -d "Output hashcat file"
    complete -c $cmd -o format -r -a "hashcat john" -d "Output hash format"
    complete -c $cmd -o usersfile -r -F -d "File with usernames"
end

for cmd in impacket-getST getST.py
    complete -c $cmd -o spn -r -d "Target SPN (e.g. cifs/dc01.corp.local)"
    complete -c $cmd -o impersonate -r -d "Target username to impersonate (S4U2Self/Proxy)"
    complete -c $cmd -o altservice -r -d "Alternative service for S4U2Proxy"
end

for cmd in impacket-ntlmrelayx ntlmrelayx.py
    complete -c $cmd -s t -r -d "Target to relay against"
    complete -c $cmd -o tf -r -F -d "Targets file"
    complete -c $cmd -o smb2support -d "Support SMBv2"
    complete -c $cmd -l delegate-access -d "Configure RBCD on computer"
    complete -c $cmd -l adcs -d "Relay to ADCS HTTP enrollment"
    complete -c $cmd -l template -r -d "ADCS certificate template"
    complete -c $cmd -s i -d "Interactive SMB shell"
    complete -c $cmd -o socks -d "Launch SOCKS proxy"
end
