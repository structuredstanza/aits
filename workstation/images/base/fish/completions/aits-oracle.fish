# Fish completions for aits-oracle / aits-oracle / oracle

set -l _oracle_cmds aits-oracle aits-oracle
set -l _oracle_subcmds serve evaluate eval lint scrub rehydrate validate-roe init-roe kb status session tui version help

for cmd in $_oracle_cmds
    complete -c $cmd -f
    complete -c $cmd -n "not __fish_seen_subcommand_from $_oracle_subcmds" -a serve -d "Run local UDS daemon (~/.aits/opsec.sock)"
    complete -c $cmd -n "not __fish_seen_subcommand_from $_oracle_subcmds" -a evaluate -d "Evaluate command against RoE, VPN, and OPSEC KB"
    complete -c $cmd -n "not __fish_seen_subcommand_from $_oracle_subcmds" -a eval -d "Alias for evaluate"
    complete -c $cmd -n "not __fish_seen_subcommand_from $_oracle_subcmds" -a lint -d "Statically lint shell scripts and YAML workflows"
    complete -c $cmd -n "not __fish_seen_subcommand_from $_oracle_subcmds" -a scrub -d "Scrub & pseudonymize text before Cloud LLM"
    complete -c $cmd -n "not __fish_seen_subcommand_from $_oracle_subcmds" -a rehydrate -d "Restore pseudonymized aliases locally"
    complete -c $cmd -n "not __fish_seen_subcommand_from $_oracle_subcmds" -a validate-roe -d "Strictly validate a roe.yml policy file"
    complete -c $cmd -n "not __fish_seen_subcommand_from $_oracle_subcmds" -a init-roe -d "Generate a starter roe.yml policy file"
    complete -c $cmd -n "not __fish_seen_subcommand_from $_oracle_subcmds" -a kb -d "Search offline OPSEC Knowledge Base"
    complete -c $cmd -n "not __fish_seen_subcommand_from $_oracle_subcmds" -a status -d "Query running UDS daemon status"
    complete -c $cmd -n "not __fish_seen_subcommand_from $_oracle_subcmds" -a session -d "Manage Oracle session state (on|off|status|tier2)"
    complete -c $cmd -n "not __fish_seen_subcommand_from $_oracle_subcmds" -a tui -d "Launch live audit-log & status TUI"
    complete -c $cmd -n "not __fish_seen_subcommand_from $_oracle_subcmds" -a version -d "Print version information"
    complete -c $cmd -n "not __fish_seen_subcommand_from $_oracle_subcmds" -a help -d "Show usage help"

    # serve
    complete -c $cmd -n "__fish_seen_subcommand_from serve" -l socket -r -d "Unix domain socket path"
    complete -c $cmd -n "__fish_seen_subcommand_from serve" -l roe -r -F -d "Path to roe.yml"
    complete -c $cmd -n "__fish_seen_subcommand_from serve" -l map -r -F -d "Path to pseudonymization map"
    complete -c $cmd -n "__fish_seen_subcommand_from serve" -l history -r -F -d "Path to .aits-history.json"
    complete -c $cmd -n "__fish_seen_subcommand_from serve" -l kb-dir -r -d "Custom OPSEC KB directory"
    complete -c $cmd -n "__fish_seen_subcommand_from serve" -l audit-log -r -F -d "JSONL audit log path"
    complete -c $cmd -n "__fish_seen_subcommand_from serve" -l judge-socket -r -d "Tier-2 UDS judge socket"
    complete -c $cmd -n "__fish_seen_subcommand_from serve" -l judge-enabled -d "Enable Tier-2 HALO Judge"
    complete -c $cmd -n "__fish_seen_subcommand_from serve" -l judge-required -d "Fail-closed DENY if Tier-2 judge fails"

    # evaluate / eval
    complete -c $cmd -n "__fish_seen_subcommand_from evaluate eval" -l command -r -d "Command line to evaluate"
    complete -c $cmd -n "__fish_seen_subcommand_from evaluate eval" -l tool -r -d "Tool name"
    complete -c $cmd -n "__fish_seen_subcommand_from evaluate eval" -l caller -r -a "cli mcp studio workstation agent" -d "Caller identity"
    complete -c $cmd -n "__fish_seen_subcommand_from evaluate eval" -l container -r -d "Container name"
    complete -c $cmd -n "__fish_seen_subcommand_from evaluate eval" -l targets -r -d "Comma-separated target hosts/IPs/CIDRs"
    complete -c $cmd -n "__fish_seen_subcommand_from evaluate eval" -l mode -r -a "strict autonomous" -d "Evaluation mode"
    complete -c $cmd -n "__fish_seen_subcommand_from evaluate eval" -l roe -r -F -d "Path to roe.yml"
    complete -c $cmd -n "__fish_seen_subcommand_from evaluate eval" -l socket -r -d "UDS daemon socket path"
    complete -c $cmd -n "__fish_seen_subcommand_from evaluate eval" -l interactive -d "Prompt interactively on ASK"
    complete -c $cmd -n "__fish_seen_subcommand_from evaluate eval" -l non-interactive -d "Fail-closed on ASK"
    complete -c $cmd -n "__fish_seen_subcommand_from evaluate eval" -l json -d "Output JSON"

    # validate-roe / init-roe
    complete -c $cmd -n "__fish_seen_subcommand_from validate-roe" -l file -r -F -d "Path to roe.yml"
    complete -c $cmd -n "__fish_seen_subcommand_from validate-roe" -l json -d "Output JSON"
    complete -c $cmd -n "__fish_seen_subcommand_from init-roe" -l out -r -F -d "Destination path"
    complete -c $cmd -n "__fish_seen_subcommand_from init-roe" -l name -r -d "Engagement name"
    complete -c $cmd -n "__fish_seen_subcommand_from init-roe" -l force -d "Overwrite existing roe.yml"

    # kb
    complete -c $cmd -n "__fish_seen_subcommand_from kb; and not __fish_seen_subcommand_from search" -a search -d "Search OPSEC KB"
    complete -c $cmd -n "__fish_seen_subcommand_from kb" -l limit -r -d "Max matches"
    complete -c $cmd -n "__fish_seen_subcommand_from kb" -l json -d "Output JSON"

    # status / session / tui
    complete -c $cmd -n "__fish_seen_subcommand_from status session" -l socket -r -d "UDS daemon socket path"
    complete -c $cmd -n "__fish_seen_subcommand_from status session" -l json -d "Output JSON"
    complete -c $cmd -n "__fish_seen_subcommand_from session; and not __fish_seen_subcommand_from on off status tier2" -a on -d "Enable OPSEC Oracle"
    complete -c $cmd -n "__fish_seen_subcommand_from session; and not __fish_seen_subcommand_from on off status tier2" -a off -d "Disable OPSEC Oracle"
    complete -c $cmd -n "__fish_seen_subcommand_from session; and not __fish_seen_subcommand_from on off status tier2" -a status -d "Show current session state"
    complete -c $cmd -n "__fish_seen_subcommand_from session; and not __fish_seen_subcommand_from on off status tier2" -a tier2 -d "Toggle Tier-2 judge"
    complete -c $cmd -n "__fish_seen_subcommand_from session; and __fish_seen_subcommand_from tier2" -a "on off" -d "Enable/disable Tier-2 judge"
end

# Direct completions for `oracle` helper function
complete -c oracle -f
complete -c oracle -n "not __fish_seen_subcommand_from on off status tier2" -a on -d "Enable OPSEC Oracle"
complete -c oracle -n "not __fish_seen_subcommand_from on off status tier2" -a off -d "Disable OPSEC Oracle"
complete -c oracle -n "not __fish_seen_subcommand_from on off status tier2" -a status -d "Show current Oracle status"
complete -c oracle -n "not __fish_seen_subcommand_from on off status tier2" -a tier2 -d "Toggle Tier-2 judge (on|off)"
complete -c oracle -n "__fish_seen_subcommand_from tier2" -a "on off" -d "Enable/disable Tier-2 judge"
complete -c oracle -l socket -r -d "UDS daemon socket path"
complete -c oracle -l json -d "Output JSON"
