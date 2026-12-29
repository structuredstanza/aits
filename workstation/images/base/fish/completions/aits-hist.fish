# Fish completions for aits-hist and aih wrapper

function _aits_hist_cred_ids
    command aits-hist ls creds --json 2>/dev/null | command jq -r '.[]? | "\(.id)\t\(.username)@\(.domain // "-") [\(.service // "-")]"' 2>/dev/null
end

function _aits_hist_host_ids
    command aits-hist ls hosts --json 2>/dev/null | command jq -r '.[]? | "\(.id)\t\(.ip) \(.hostname // "") [\(.role // "-")]"' 2>/dev/null
end

function _aits_hist_pivot_ids
    command aits-hist ls pivots --json 2>/dev/null | command jq -r '.[]? | "\(.id)\t\(.name) [\(.kind // "-")] \(.listen_addr // .interface // "")"' 2>/dev/null
end

set -l _hist_cmds aits-hist aih
set -l _hist_subcmds add ls list rm del delete update edit set unset export import env help

for cmd in $_hist_cmds
    complete -c $cmd -f
    complete -c $cmd -s f -l file -r -F -d "Path to .aits-history.json"

    complete -c $cmd -n "not __fish_seen_subcommand_from $_hist_subcmds" -a add -d "Add credential, host, or pivot"
    complete -c $cmd -n "not __fish_seen_subcommand_from $_hist_subcmds" -a ls -d "List stored credentials, hosts, or pivots"
    complete -c $cmd -n "not __fish_seen_subcommand_from $_hist_subcmds" -a rm -d "Remove credential, host, or pivot by ID/name"
    complete -c $cmd -n "not __fish_seen_subcommand_from $_hist_subcmds" -a update -d "Update credential, host, or pivot by ID/name"
    complete -c $cmd -n "not __fish_seen_subcommand_from $_hist_subcmds" -a set -d "Export target cred/host/pivot into current shell"
    complete -c $cmd -n "not __fish_seen_subcommand_from $_hist_subcmds" -a unset -d "Clear exported cred/host/pivot vars"
    complete -c $cmd -n "not __fish_seen_subcommand_from $_hist_subcmds" -a export -d "Export creds/hosts/pivots (--etc-hosts, --csv, --json, --proxychains)"
    complete -c $cmd -n "not __fish_seen_subcommand_from $_hist_subcmds" -a import -d "Import hosts/creds from nmap, gnmap, or nxc"
    complete -c $cmd -n "not __fish_seen_subcommand_from $_hist_subcmds" -a env -d "Show active AITS target env vars"
    complete -c $cmd -n "not __fish_seen_subcommand_from $_hist_subcmds" -a help -d "Show usage"

    # Resource kind sub-arguments
    complete -c $cmd -n "__fish_seen_subcommand_from add ls list rm del delete update edit set unset export; and not __fish_seen_subcommand_from creds hosts pivots" -a "creds hosts pivots" -d "Resource type"

    # Dynamic IDs for set / rm / update
    complete -c $cmd -n "__fish_seen_subcommand_from set rm del delete update edit; and __fish_seen_subcommand_from creds" -a "(_aits_hist_cred_ids)"
    complete -c $cmd -n "__fish_seen_subcommand_from set rm del delete update edit; and __fish_seen_subcommand_from hosts" -a "(_aits_hist_host_ids)"
    complete -c $cmd -n "__fish_seen_subcommand_from set rm del delete update edit; and __fish_seen_subcommand_from pivots" -a "(_aits_hist_pivot_ids)"

    # add/update creds flags
    complete -c $cmd -n "__fish_seen_subcommand_from add update edit; and __fish_seen_subcommand_from creds" -s u -l user -r -d "Username"
    complete -c $cmd -n "__fish_seen_subcommand_from add update edit; and __fish_seen_subcommand_from creds" -s p -l password -r -d "Password"
    complete -c $cmd -n "__fish_seen_subcommand_from add update edit; and __fish_seen_subcommand_from creds" -s H -l nt-hash -r -d "NT hash"
    complete -c $cmd -n "__fish_seen_subcommand_from add update edit; and __fish_seen_subcommand_from creds" -s d -l domain -r -d "Domain"
    complete -c $cmd -n "__fish_seen_subcommand_from add update edit; and __fish_seen_subcommand_from creds" -s s -l service -r -d "Service/protocol"
    complete -c $cmd -n "__fish_seen_subcommand_from add update edit; and __fish_seen_subcommand_from creds" -s n -l notes -r -d "Notes"

    # add/update hosts flags
    complete -c $cmd -n "__fish_seen_subcommand_from add update edit; and __fish_seen_subcommand_from hosts" -s i -l ip -r -d "IP address"
    complete -c $cmd -n "__fish_seen_subcommand_from add update edit; and __fish_seen_subcommand_from hosts" -s n -l hostname -r -d "Hostname"
    complete -c $cmd -n "__fish_seen_subcommand_from add update edit; and __fish_seen_subcommand_from hosts" -s r -l role -r -a "dc web pivot workstation db" -d "Host role"
    complete -c $cmd -n "__fish_seen_subcommand_from add update edit; and __fish_seen_subcommand_from hosts" -l os -r -d "Operating system"
    complete -c $cmd -n "__fish_seen_subcommand_from add update edit; and __fish_seen_subcommand_from hosts" -l notes -r -d "Notes"

    # add/update pivots flags
    complete -c $cmd -n "__fish_seen_subcommand_from add update edit; and __fish_seen_subcommand_from pivots" -l name -r -d "Pivot name"
    complete -c $cmd -n "__fish_seen_subcommand_from add update edit; and __fish_seen_subcommand_from pivots" -l kind -r -a "socks5 socks4 http ligolo ssh" -d "Pivot kind"
    complete -c $cmd -n "__fish_seen_subcommand_from update edit; and __fish_seen_subcommand_from pivots" -l type -r -a "socks5 socks4 http ligolo ssh" -d "Pivot kind"
    complete -c $cmd -n "__fish_seen_subcommand_from add update edit; and __fish_seen_subcommand_from pivots" -l listen -r -d "Listen address (host:port)"
    complete -c $cmd -n "__fish_seen_subcommand_from add update edit; and __fish_seen_subcommand_from pivots" -l target -r -d "Target CIDR"
    complete -c $cmd -n "__fish_seen_subcommand_from add update edit; and __fish_seen_subcommand_from pivots" -l iface -r -d "Tunnel interface"
    complete -c $cmd -n "__fish_seen_subcommand_from add update edit; and __fish_seen_subcommand_from pivots" -l krb5 -r -F -d "Kerberos ccache path"
    complete -c $cmd -n "__fish_seen_subcommand_from add update edit; and __fish_seen_subcommand_from pivots" -l notes -r -d "Notes"

    # ls / env / export / import / set / unset flags
    complete -c $cmd -n "__fish_seen_subcommand_from ls list export" -l filter -r -d "Case-insensitive filter"
    complete -c $cmd -n "__fish_seen_subcommand_from ls list export import" -l json -d "Output JSON"
    complete -c $cmd -n "__fish_seen_subcommand_from ls list env" -l reveal -d "Reveal plaintext passwords"
    complete -c $cmd -n "__fish_seen_subcommand_from export" -l etc-hosts -d "Output /etc/hosts format"
    complete -c $cmd -n "__fish_seen_subcommand_from export" -l csv -d "Output CSV format"
    complete -c $cmd -n "__fish_seen_subcommand_from export" -l proxychains -d "Output proxychains4.conf format"
    complete -c $cmd -n "__fish_seen_subcommand_from export" -l out -r -F -d "Write output to file path"
    complete -c $cmd -n "__fish_seen_subcommand_from import" -l nmap -r -F -d "Nmap XML file path (or -)"
    complete -c $cmd -n "__fish_seen_subcommand_from import" -l gnmap -r -F -d "Nmap grepable file path (or -)"
    complete -c $cmd -n "__fish_seen_subcommand_from import" -l nxc -r -F -d "NetExec/CME output file path (or -)"
    complete -c $cmd -n "__fish_seen_subcommand_from set unset" -l fish -d "Emit Fish syntax"
end
