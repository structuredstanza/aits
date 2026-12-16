# Fish completions for aits-net, aits-roe, and aits-trace-toggle

function _aits_net_ifaces
    for f in /sys/class/net/*
        basename "$f"
    end
end

set -l _net_subcmds status traffic listeners conns capture help
complete -c aits-net -f
complete -c aits-net -n "not __fish_seen_subcommand_from $_net_subcmds" -a status -d "Show active VPN/egress interface, routes, DNS, and byte counters"
complete -c aits-net -n "not __fish_seen_subcommand_from $_net_subcmds" -a traffic -d "Show live RX/TX throughput on egress/VPN interface"
complete -c aits-net -n "not __fish_seen_subcommand_from $_net_subcmds" -a listeners -d "Show listening sockets (ss -tunlp)"
complete -c aits-net -n "not __fish_seen_subcommand_from $_net_subcmds" -a conns -d "Show active connections (ss -tunap)"
complete -c aits-net -n "not __fish_seen_subcommand_from $_net_subcmds" -a capture -d "Run tcpdump on VPN/egress interface"
complete -c aits-net -n "not __fish_seen_subcommand_from $_net_subcmds" -a help -d "Show usage"
complete -c aits-net -n "__fish_seen_subcommand_from traffic capture" -a "(_aits_net_ifaces)" -d "Network interface"
complete -c aits-net -n "__fish_seen_subcommand_from status traffic" -l json -d "Output JSON"
complete -c aits-net -n "__fish_seen_subcommand_from traffic" -l once -d "Print single 1s sample and exit"

complete -c aits-roe -f
complete -c aits-roe -l json -d "Output JSON"
complete -c aits-roe -l file -r -F -d "Path to roe.yml"

complete -c aits-trace-toggle -f
