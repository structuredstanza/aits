# Fish completions for ligolo-ng (ligolo-proxy and ligolo-agent)

complete -c ligolo-proxy -o selfcert -d "Use dynamically generated self-signed TLS cert"
complete -c ligolo-proxy -o autocert -d "Automatically request Let's Encrypt cert"
complete -c ligolo-proxy -o laddr -r -d "Listening address (default 0.0.0.0:11601)"
complete -c ligolo-proxy -o daemon -d "Run in daemon mode (no interactive CLI)"
complete -c ligolo-proxy -o config -r -F -d "YAML configuration file"
complete -c ligolo-proxy -o certfile -r -F -d "TLS certificate file"
complete -c ligolo-proxy -o keyfile -r -F -d "TLS key file"
complete -c ligolo-proxy -o nobanner -d "Disable startup ASCII banner"

complete -c ligolo-agent -o connect -r -d "Connect to ligolo-proxy host:port"
complete -c ligolo-agent -o ignore-cert -d "Ignore TLS certificate verification"
complete -c ligolo-agent -o retry -d "Automatically retry connection on failure"
complete -c ligolo-agent -o bind -r -d "Bind address for reverse agent mode"
complete -c ligolo-agent -o socks -r -d "SOCKS5 proxy URL"
complete -c ligolo-agent -o ua -r -d "Custom User-Agent for WebSocket transport"
complete -c ligolo-agent -o daemon -d "Run in background"
