package telemetry

// ContainerTarget identifies a running managed container and its host-namespace init PID.
type ContainerTarget struct {
	Name string
	PID  int
}

// ContainerMetrics is the rolling 60-second behavioral network snapshot for one container.
type ContainerMetrics struct {
	Container            string   `json:"container"`
	PID                  int      `json:"pid"`
	UpdatedAt            string   `json:"updated_at"`
	UniqueDestIPs60s     int      `json:"unique_dest_ips_60s"`
	UniqueDestPorts60s   int      `json:"unique_dest_ports_60s"`
	ActiveSYNSent        int      `json:"active_syn_sent"`
	NewConns60s          int      `json:"new_conns_60s"`
	SensitivePortHits60s int      `json:"sensitive_port_hits_60s"`
	TxBytesPerSec        uint64   `json:"tx_bytes_per_sec"`
	RxBytesPerSec        uint64   `json:"rx_bytes_per_sec"`
	UDPBurstDatagrams60s uint64   `json:"udp_burst_datagrams_60s,omitempty"`
	TCPActiveOpens60s    uint64   `json:"tcp_active_opens_60s,omitempty"`
	OutOfScopeIPs        []string `json:"out_of_scope_ips,omitempty"`
	RuntimeNoiseScore    int      `json:"runtime_noise_score"`
	Alerts               []string `json:"alerts,omitempty"`
}

// Summary aggregates the highest runtime noise score and active alerts across all watched containers.
type Summary struct {
	Containers    int      `json:"containers"`
	MaxNoiseScore int      `json:"max_noise_score"`
	Alerts        []string `json:"alerts,omitempty"`
}
