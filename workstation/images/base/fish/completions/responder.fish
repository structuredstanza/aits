# Fish completions for responder
function _aits_responder_ifaces
    for f in /sys/class/net/*
        basename "$f"
    end
end

complete -c responder -s I -l interface -r -a "(_aits_responder_ifaces)" -d "Network interface to listen on"
complete -c responder -s A -l analyze -d "Analyze mode (passive, no poisoning)"
complete -c responder -s w -l wpad -d "Start WPAD rogue proxy server"
complete -c responder -s r -l wredir -d "Enable answers for netbios wredir suffix queries"
complete -c responder -s d -l NBTNSdomain -d "Enable answers for netbios domain suffix queries"
complete -c responder -s D -l DHCP -d "Inject WPAD server via DHCP responses"
complete -c responder -s F -l ForceWpadAuth -d "Force NTLM/Basic auth on wpad.dat retrieval"
complete -c responder -s P -l ProxyAuth -d "Force NTLM/Basic auth for proxy"
complete -c responder -s v -l verbose -d "Increase verbosity"
complete -c responder -s e -l externalip -r -d "Poison all requests with another IP"
complete -c responder -s b -l basic -d "Return Basic HTTP authentication"
complete -c responder -l lm -d "Force LM hashing downgrade for Windows XP/2003"
complete -c responder -l disable-ess -d "Force ESS downgrade"
