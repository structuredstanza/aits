# Fish completions for aits-trace / aits-sentinel

set -l _trace_cmds aits-trace aits-sentinel
set -l _trace_subcmds tui query verify record triggers init-dir version help

for cmd in $_trace_cmds
    complete -c $cmd -f
    complete -c $cmd -n "not __fish_seen_subcommand_from $_trace_subcmds" -a tui -d "Interactive inline live-tail & filter view"
    complete -c $cmd -n "not __fish_seen_subcommand_from $_trace_subcmds" -a query -d "Search and filter recorded audit events"
    complete -c $cmd -n "not __fish_seen_subcommand_from $_trace_subcmds" -a verify -d "Verify NDJSON schema and SHA-256 hash chain"
    complete -c $cmd -n "not __fish_seen_subcommand_from $_trace_subcmds" -a record -d "Record a single shell command event"
    complete -c $cmd -n "not __fish_seen_subcommand_from $_trace_subcmds" -a triggers -d "List or validate Trigger-Action YAML rules"
    complete -c $cmd -n "not __fish_seen_subcommand_from $_trace_subcmds" -a init-dir -d "Initialize host-mirrored Sentinel directory"
    complete -c $cmd -n "not __fish_seen_subcommand_from $_trace_subcmds" -a version -d "Print version"
    complete -c $cmd -n "not __fish_seen_subcommand_from $_trace_subcmds" -a help -d "Show usage help"

    complete -c $cmd -n "__fish_seen_subcommand_from tui query verify record" -l log-file -r -F -d "NDJSON audit log path"
    complete -c $cmd -n "__fish_seen_subcommand_from query" -l filter -r -d "Substring/regex filter"
    complete -c $cmd -n "__fish_seen_subcommand_from query" -l exit-code -r -d "Filter by exit code"
    complete -c $cmd -n "__fish_seen_subcommand_from query" -l container -r -d "Filter by container name"
    complete -c $cmd -n "__fish_seen_subcommand_from query" -l artifacts-only -d "Only show events with artifacts"
    complete -c $cmd -n "__fish_seen_subcommand_from query verify triggers" -l json -d "Output JSON"

    complete -c $cmd -n "__fish_seen_subcommand_from triggers; and not __fish_seen_subcommand_from ls validate" -a "ls validate" -d "Trigger profile action"
    complete -c $cmd -n "__fish_seen_subcommand_from triggers" -l file -r -F -d "Trigger-Action YAML profile"
    complete -c $cmd -n "__fish_seen_subcommand_from init-dir" -l path -r -F -d "Target directory path"
    complete -c $cmd -n "__fish_seen_subcommand_from init-dir" -l group-gid -r -d "Optional group GID"
end
