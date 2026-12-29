# AITS Core — Operator Fish Configuration
# Modeled on host MinervaCyb OLED / exploit.computer Fish aesthetic (#000000 + #a9b8c6)
# Core values: Efficiency, Isolation, Usability

# ---------------------------------------------------------------------------
# Greeting & Core Environment
# ---------------------------------------------------------------------------
set -g fish_greeting

set -gx EDITOR (set -q EDITOR; and echo $EDITOR; or echo nvim)
set -gx VISUAL (set -q VISUAL; and echo $VISUAL; or echo nvim)
set -gx PAGER (set -q PAGER; and echo $PAGER; or echo "less -R")
set -gx DO_NOT_TRACK 1
set -gx DOTNET_CLI_TELEMETRY_OPTOUT 1
set -gx NEXT_TELEMETRY_DISABLED 1
set -gx HOMEBREW_NO_ANALYTICS 1

# Deduplicated PATH (/opt/tools/bin takes priority)
fish_add_path -p /opt/tools/bin /usr/local/sbin /usr/local/bin /usr/sbin /usr/bin /sbin /bin

# Non-interactive shells stop here
status is-interactive; or exit 0

# ---------------------------------------------------------------------------
# Session Recording Hook (--log: AITS_LOG=1)
# ---------------------------------------------------------------------------
if test "$AITS_LOG" = "1" -a -z "$AITS_LOG_ACTIVE"
    set -l _aits_log_dir "/workspace/logs"
    if not mkdir -p "$_aits_log_dir" 2>/dev/null
        set _aits_log_dir "/tmp/aits-logs"
        mkdir -p "$_aits_log_dir"
    end

    set -l _aits_ts (date -u '+%Y%m%dT%H%M%SZ')
    set -l _aits_host (set -q AITS_CONTAINER_NAME; and echo $AITS_CONTAINER_NAME; or hostname -s)
    set -l _aits_method (set -q AITS_LOG_METHOD; and echo $AITS_LOG_METHOD; or echo script)
    set -gx AITS_LOG_ACTIVE 1

    set -l _aits_log_file ""
    set -l _aits_rc 0
    switch "$_aits_method"
        case asciinema
            if command -q asciinema
                set _aits_log_file "$_aits_log_dir/$_aits_ts"_"$_aits_host.cast"
                asciinema rec -q --title "aits:$_aits_host" "$_aits_log_file" -c "fish -i"
                set _aits_rc $status
            else
                echo "[aits] asciinema not found; falling back to script" >&2
                set _aits_log_file "$_aits_log_dir/$_aits_ts"_"$_aits_host.log"
                script -q -f -c "fish -i" "$_aits_log_file"
                set _aits_rc $status
            end
        case '*'
            set _aits_log_file "$_aits_log_dir/$_aits_ts"_"$_aits_host.log"
            script -q -f -c "fish -i" "$_aits_log_file"
            set _aits_rc $status
    end

    if test "$AITS_LOG_COMPRESS" = "1" -a -f "$_aits_log_file"
        gzip -f "$_aits_log_file"
    end
    exit $_aits_rc
end

# ---------------------------------------------------------------------------
# Workspace-Backed Persistent Fish History (pre-seeded for instant autosuggestions)
# ---------------------------------------------------------------------------
if test -d /workspace -a -w /workspace
    set -l _fish_data_dir "$HOME/.local/share/fish"
    mkdir -p "$_fish_data_dir" 2>/dev/null
    if test ! -s /workspace/.fish_history -a -r /etc/aits/fish_history.seed
        cp /etc/aits/fish_history.seed /workspace/.fish_history 2>/dev/null
    end
    if test ! -e "$_fish_data_dir/fish_history"
        touch /workspace/.fish_history 2>/dev/null
        ln -sf /workspace/.fish_history "$_fish_data_dir/fish_history" 2>/dev/null
    end
end

# ---------------------------------------------------------------------------
# MinervaCyb OLED / exploit.computer Palette
# ---------------------------------------------------------------------------
set -g fish_color_normal f2f2f2
set -g fish_color_command a9b8c6
set -g fish_color_keyword 7e91a3
set -g fish_color_quote c2c2c2
set -g fish_color_redirection a9b8c6
set -g fish_color_end 8a8a8a
set -g fish_color_error ff6b6b
set -g fish_color_param f2f2f2
set -g fish_color_comment 6b6b6b
set -g fish_color_selection --background=303030
set -g fish_color_search_match --background=303030
set -g fish_color_operator a9b8c6
set -g fish_color_escape 7e91a3
set -g fish_color_autosuggestion 6b6b6b

set -g fish_pager_color_progress 8a8a8a
set -g fish_pager_color_prefix a9b8c6 --bold
set -g fish_pager_color_completion f2f2f2
set -g fish_pager_color_description 8a8a8a
set -g fish_pager_color_selected_background --background=303030

set -gx FZF_DEFAULT_OPTS "\
--color=bg:#000000,bg+:#1a1a1a,fg:#f2f2f2,fg+:#ffffff \
--color=hl:#a9b8c6,hl+:#a9b8c6,info:#8a8a8a,marker:#a9b8c6 \
--color=prompt:#a9b8c6,spinner:#a9b8c6,pointer:#a9b8c6,header:#7e91a3 \
--color=border:#303030,gutter:#000000"

# ---------------------------------------------------------------------------
# Keybindings & FZF Integration
# ---------------------------------------------------------------------------
fish_default_key_bindings
bind \e\[A up-or-search
bind \e\[B down-or-search
bind \e\[1\;3C forward-word

if command -q fzf
    set -l _fzf_bin (command -s fzf)
    set -l _fzf_cache "$HOME/.cache/fish/fzf.fish"
    if test -r "$_fzf_cache" -a ! "$_fzf_bin" -nt "$_fzf_cache"
        source "$_fzf_cache"
    else
        mkdir -p "$HOME/.cache/fish"
        if fzf --fish >"$_fzf_cache" 2>/dev/null
            source "$_fzf_cache"
        else
            rm -f "$_fzf_cache"
            for _fzf_kb in /usr/share/doc/fzf/examples/key-bindings.fish /usr/share/fzf/key-bindings.fish
                if test -r "$_fzf_kb"
                    source "$_fzf_kb"
                    break
                end
            end
        end
    end
end

# ---------------------------------------------------------------------------
# aih (aits-hist) Live Shell Wrapper
# Uses --fish output so credentials/hosts with special chars eval safely.
# ---------------------------------------------------------------------------
function aih --wraps=aits-hist --description "AITS credential & host environment manager"
    switch "$argv[1]"
        case set unset
            set -l _out (command aits-hist $argv[1] --fish $argv[2..-1] | string collect)
            set -l _rc $status
            if test $_rc -eq 0 -a -n "$_out"
                eval "$_out"
                if test -n "$TMUX"; and command -q tmux
                    for _v in TARGET IP DOMAIN USER AITS_CRED_ID AITS_PIVOT AITS_SOCKS_ADDR PROXYCHAINS_CONF_FILE KRB5CCNAME
                        if set -q $_v; and test -n "$$_v"
                            command tmux setenv "$_v" "$$_v" >/dev/null 2>&1
                        else
                            command tmux setenv -u "$_v" >/dev/null 2>&1
                        end
                    end
                end
                if test "$argv[1]" = "set"
                    command aits-hist env
                else
                    echo "[aih] cleared target environment variables"
                end
            end
            return $_rc
        case '*'
            command aits-hist $argv
    end
end

# ---------------------------------------------------------------------------
# AITS Container Operator Helpers & Abbreviations
# ---------------------------------------------------------------------------
abbr -a -- /oracle 'aits-oracle session'
abbr -a -- s-ss 'ss -tunap'
abbr -a -- s-listen 'ss -tunlp'
abbr -a -- s-tcp 'tcpdump -nn -i any'

function oracle --wraps='aits-oracle session' --description "Manage OPSEC Oracle session state"
    if command -q aits-oracle
        command aits-oracle session $argv
    else
        echo "[aits] aits-oracle binary not found in container" >&2
        return 127
    end
end

function aits-roe --description "Inspect or validate /workspace/roe.yml"
    set -l roe_file (set -q AITS_ROE_FILE; and echo $AITS_ROE_FILE; or echo /workspace/roe.yml)
    if test ! -r "$roe_file"
        echo "[aits-roe] no RoE policy found at $roe_file" >&2
        return 1
    end
    if command -q aits-oracle
        command aits-oracle validate-roe --file "$roe_file" $argv
    else
        grep -E '^(engagement_name|posture|require_vpn|cloud_llm_policy|in_scope|out_of_scope|time_window):' "$roe_file"
    end
end

function aits-trace-toggle --description "Toggle AITS Trace command recording in this shell"
    if test "$AITS_SENTINEL" = "1"
        set -gx AITS_SENTINEL 0
        rm -f /tmp/aits-trace.active 2>/dev/null
        echo "[aits-trace] command recording disabled (AITS_SENTINEL=0)"
    else
        set -gx AITS_SENTINEL 1
        touch /tmp/aits-trace.active 2>/dev/null
        if not set -q AITS_SENTINEL_SESSION_ID
            if test -r /proc/sys/kernel/random/uuid
                read -l _uuid </proc/sys/kernel/random/uuid
                set -gx AITS_SENTINEL_SESSION_ID "$_uuid"
            else
                set -gx AITS_SENTINEL_SESSION_ID "fish-$fish_pid-"(date +%s)
            end
        end
        echo "[aits-trace] command recording enabled (AITS_SENTINEL=1)"
    end
end

# ---------------------------------------------------------------------------
# Quality-of-Life Aliases & Host-Mirrored eza Wrappers
# ---------------------------------------------------------------------------
if command -q eza
    function ls --wraps=eza
        command eza --group-directories-first --icons=auto $argv
    end
    function lsa --wraps=eza
        command eza -la --group-directories-first --icons=auto $argv
    end
    function ll --wraps=eza
        command eza -la --group-directories-first --icons=auto $argv
    end
    function lt --wraps=eza
        command eza --tree --level=2 --icons=auto $argv
    end
else
    alias ll='ls -lah --color=auto'
    alias la='ls -A --color=auto'
    alias l='ls -CF --color=auto'
end

alias grep='grep --color=auto'
alias ws='cd /workspace'
alias res='cd /opt/resources'
alias myres='cd /opt/my-resources'
alias vpnlog='tail -f /var/log/aits/vpn.log'

# ---------------------------------------------------------------------------
# Operator Prompt (modeled on host starship.toml + AITS target/VPN badges)
# ---------------------------------------------------------------------------
function _aits_vpn_ip
    set -l has_vpn 0
    for _d in /sys/class/net/tun* /sys/class/net/tap* /sys/class/net/wg*
        if test -d "$_d"
            set has_vpn 1
            break
        end
    end
    test $has_vpn -eq 1; or return 0
    ip -4 -o addr show 2>/dev/null | awk '$2 ~ /^(tun|tap|wg)[0-9]+/ {split($4, a, "/"); print a[1]; exit}'
end

function _aits_in_git_repo
    set -l dir "$PWD"
    while true
        if test -e "$dir/.git"
            return 0
        end
        if test "$dir" = "/" -o -z "$dir"
            return 1
        end
        set dir (string replace -r '/[^/]+$' '' -- "$dir")
        test -z "$dir"; and set dir "/"
    end
end

function fish_prompt
    set -l last_status $status
    set -l need_space 0

    if test -z "$TMUX"
        set -l ctr (set -q AITS_CONTAINER_NAME; and echo $AITS_CONTAINER_NAME; or hostname -s)

        # [aits:<container>]
        set_color a9b8c6
        printf '[aits:%s]' "$ctr"
        set_color normal
        set need_space 1

        # [vpn:<ip>]
        set -l vpn_ip (_aits_vpn_ip)
        if test -n "$vpn_ip"
            set_color 9ec5a8
            printf ' [vpn:%s]' "$vpn_ip"
            set_color normal
        end
    end

    # Active target context from aits-hist
    set -l target_parts ""
    if test -n "$IP"
        set target_parts "IP=$IP"
    end
    if test -n "$USER" -a "$USER" != "root"
        test -n "$target_parts"; and set target_parts "$target_parts "
        if test -n "$DOMAIN"
            set target_parts "$target_parts$DOMAIN\\$USER"
        else
            set target_parts "$target_parts""USER=$USER"
        end
    else if test -n "$AITS_CRED_ID" -a -n "$USER"
        test -n "$target_parts"; and set target_parts "$target_parts "
        set target_parts "$target_parts""USER=$USER"
    end
    if test -n "$target_parts"
        test $need_space -eq 1; and printf ' '
        set_color a8a8a8
        printf '['
        set_color f2f2f2
        printf '%s' "$target_parts"
        set_color a8a8a8
        printf ']'
        set_color normal
        set need_space 1
    end

    # Recording badge (omitted when tmux topbar already displays REC)
    if test -z "$TMUX"; and test "$AITS_LOG_ACTIVE" = "1" -o "$AITS_SENTINEL" = "1"
        test $need_space -eq 1; and printf ' '
        set_color d4b982
        printf '[REC]'
        set_color normal
        set need_space 1
    end

    # Truncated directory (mirrors starship truncation_length = 3)
    set -l fish_prompt_pwd_dir_length 1
    test $need_space -eq 1; and printf ' '
    set_color --bold a9b8c6
    printf '%s' (prompt_pwd -d 3)
    set_color normal

    # Git branch (mirrors starship [|] branch; skip git forks outside repos)
    if command -q git; and _aits_in_git_repo
        set -l branch (command git symbolic-ref --short HEAD 2>/dev/null; or command git rev-parse --short HEAD 2>/dev/null)
        if test -n "$branch"
            set_color 303030
            printf ' |'
            set_color a8a8a8
            printf ' %s' "$branch"
            set_color normal
        end
    end

    # Command duration >= 500ms (mirrors starship min_time = 500)
    if test -n "$CMD_DURATION" -a "$CMD_DURATION" -ge 500 2>/dev/null
        set_color 303030
        printf ' |'
        set_color a8a8a8
        if test "$CMD_DURATION" -ge 1000
            printf ' %.1fs' (math "$CMD_DURATION / 1000")
        else
            printf ' %dms' "$CMD_DURATION"
        end
        set_color normal
    end

    printf '\n'
    # Character (mirrors starship › / ‹)
    if test "$fish_key_bindings" = "fish_vi_key_bindings" -a "$fish_bind_mode" = "default"
        set_color --bold a8a8a8
        printf '‹ '
    else if test $last_status -eq 0
        set_color --bold a9b8c6
        printf '› '
    else
        set_color --bold d48a8a
        printf '› '
    end
    set_color normal
end

# ---------------------------------------------------------------------------
# AITS Trace (Sentinel) Interactive Audit Hook for Fish (AITS_SENTINEL=1)
# ---------------------------------------------------------------------------
if not set -q AITS_SENTINEL_SESSION_ID
    if test -r /proc/sys/kernel/random/uuid
        read -l _uuid </proc/sys/kernel/random/uuid
        set -gx AITS_SENTINEL_SESSION_ID "$_uuid"
    else
        set -gx AITS_SENTINEL_SESSION_ID "fish-$fish_pid-"(date +%s)
    end
end

set -g _AITS_SENTINEL_FISH_ACTIVE 0
set -g _AITS_SENTINEL_FISH_CMD ""
set -g _AITS_SENTINEL_FISH_START_NS 0

function _aits_sentinel_fish_preexec --on-event fish_preexec
    test "$AITS_SENTINEL" = "1"; or return 0
    set -l raw (string trim -- "$argv[1]")
    test -n "$raw"; or return 0

    set -g _AITS_SENTINEL_FISH_CMD "$argv[1]"
    set -g _AITS_SENTINEL_FISH_START_NS (date +%s%N 2>/dev/null; or echo 0)
    set -g _AITS_SENTINEL_FISH_ACTIVE 1
end

function _aits_sentinel_fish_postexec --on-event fish_postexec
    set -l rc $status
    test "$_AITS_SENTINEL_FISH_ACTIVE" = "1"; or return $rc
    set -g _AITS_SENTINEL_FISH_ACTIVE 0

    test "$AITS_SENTINEL" = "1"; or return $rc
    set -l raw "$_AITS_SENTINEL_FISH_CMD"
    set -l start_ns "$_AITS_SENTINEL_FISH_START_NS"
    set -g _AITS_SENTINEL_FISH_CMD ""
    set -g _AITS_SENTINEL_FISH_START_NS 0

    set -l bin ""
    if set -q AITS_SENTINEL_BIN; and command -q "$AITS_SENTINEL_BIN"
        set bin "$AITS_SENTINEL_BIN"
    else if command -q aits-trace
        set bin aits-trace
    end
    test -n "$bin"; or return $rc

    set -l end_ns (date +%s%N 2>/dev/null; or echo 0)
    set -l log_file (set -q AITS_SENTINEL_LOG; and echo $AITS_SENTINEL_LOG; or echo /var/log/aits/sentinel/logs.json)
    set -l art_dir (set -q AITS_SENTINEL_ARTIFACTS; and echo $AITS_SENTINEL_ARTIFACTS; or echo /var/log/aits/sentinel/artifacts)
    set -l hash_flag "--hash-chain=true"
    switch "$AITS_SENTINEL_HASH_CHAIN"
        case 0 false FALSE no NO
            set hash_flag "--hash-chain=false"
    end
    set -l redact_flag "--redact=true"
    switch "$AITS_SENTINEL_REDACT"
        case 0 false FALSE no NO
            set redact_flag "--redact=false"
    end

    set -l ctr unknown
    if set -q AITS_CONTAINER_NAME; and test -n "$AITS_CONTAINER_NAME"
        set ctr "$AITS_CONTAINER_NAME"
    else
        set -l _hn (hostname -s 2>/dev/null)
        if test -n "$_hn"
            set ctr "$_hn"
        end
    end

    set -l img unknown
    if set -q AITS_IMAGE_TAG; and test -n "$AITS_IMAGE_TAG"
        set img "$AITS_IMAGE_TAG"
    else if set -q AITS_IMAGE; and test -n "$AITS_IMAGE"
        set img "$AITS_IMAGE"
    end

    set -l op unknown
    if set -q AITS_OPERATOR_USER; and test -n "$AITS_OPERATOR_USER"
        set op "$AITS_OPERATOR_USER"
    else if set -q AITS_OPERATOR; and test -n "$AITS_OPERATOR"
        set op "$AITS_OPERATOR"
    else if set -q USER; and test -n "$USER"
        set op "$USER"
    end

    set -l extra_args
    if set -q AITS_SENTINEL_TRIGGERS; and test -n "$AITS_SENTINEL_TRIGGERS"
        set extra_args --triggers "$AITS_SENTINEL_TRIGGERS"
    else if test -r /etc/aits/default-triggers.yml
        set extra_args --triggers /etc/aits/default-triggers.yml
    end

    command "$bin" record \
        --raw "$raw" \
        --resolved "$raw" \
        --exit-code "$rc" \
        --start-ns "$start_ns" \
        --end-ns "$end_ns" \
        --shell fish \
        --session-id "$AITS_SENTINEL_SESSION_ID" \
        --pid "$fish_pid" \
        --cwd "$PWD" \
        --container "$ctr" \
        --image "$img" \
        --operator "$op" \
        --log-file "$log_file" \
        --artifacts-dir "$art_dir" \
        "$hash_flag" \
        "$redact_flag" \
        $extra_args >/dev/null 2>&1; or true

    return $rc
end

# ---------------------------------------------------------------------------
# User Customizations (/opt/my-resources/config.fish)
# ---------------------------------------------------------------------------
if test -r /opt/my-resources/config.fish
    source /opt/my-resources/config.fish
else if test -r /opt/my-resources/fish/config.fish
    source /opt/my-resources/fish/config.fish
end
