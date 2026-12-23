package kb

import "strings"

// taxonomyClass defines a protocol/behavior class of active host-interacting
// offensive security tools so Kali Rolling and non-Kali tooling are covered
// systematically without per-tool copy-paste drift.
type taxonomyClass struct {
	ID                string
	Name              string
	NoiseScore        int
	MitreIDs          []string
	Detection         string
	SaferAlternative  string
	Tags              []string
	Telemetry         []string
	Tools             []string
	Prefixes          []string
}

var hostInteractingTaxonomy = []taxonomyClass{
	{
		ID:               "port-discovery-high",
		Name:             "High-Rate Network & Port Scanner",
		NoiseScore:       85,
		MitreIDs:         []string{"T1046"},
		Detection:        "Network IDS [HIGH]: High-rate SYN/UDP port sweep or packet flood telemetry",
		SaferAlternative: "Use targeted port lists (-p) with conservative timing (e.g., nmap -sT -T2)",
		Tags:             []string{"taxonomy", "recon", "network", "scanner"},
		Telemetry:        []string{TelemetryNetwork},
		Tools: []string{
			"zmap", "naabu", "unicornscan", "t50", "ftester",
		},
	},
	{
		ID:               "port-discovery-active",
		Name:             "Active Host, Service, SNMP & IKE Discovery",
		NoiseScore:       65,
		MitreIDs:         []string{"T1046", "T1018"},
		Detection:        "Network IDS [MEDIUM]: Active ARP/ICMP/SNMP/IKE/NetBIOS host or service probing",
		SaferAlternative: "Restrict targets to scoped hosts and throttle probe frequency",
		Tags:             []string{"taxonomy", "recon", "network", "discovery"},
		Telemetry:        []string{TelemetryNetwork},
		Tools: []string{
			"arp-scan", "arping", "fping", "hping3", "hping", "nping",
			"netdiscover", "nbtscan", "ike-scan", "sctpscan", "firewalk",
			"0trace", "intrace", "amap", "lbd", "braa", "onesixtyone",
			"snmpcheck", "snmpwalk", "snmpbulkwalk", "legion", "autorecon",
			"sniper", "advanced_ip_scanner", "advanced_port_scanner",
			"nimscan", "netscan",
		},
	},
	{
		ID:               "dns-active-probe",
		Name:             "Active DNS Enumeration & Subdomain Probing",
		NoiseScore:       55,
		MitreIDs:         []string{"T1590.002", "T1046"},
		Detection:        "DNS Telemetry [MEDIUM]: High-volume DNS brute-forcing, zone transfer, or active subdomain resolution",
		SaferAlternative: "Query passive certificate transparency / DNS datasets before active brute-forcing",
		Tags:             []string{"taxonomy", "recon", "dns", "network"},
		Telemetry:        []string{TelemetryNetwork},
		Tools: []string{
			"dnsrecon", "dnsenum", "dnsmap", "dnstracer", "dnswalk", "dnsx",
			"fierce", "subfinder", "amass", "subjack", "adidnsdump",
		},
	},
	{
		ID:               "web-fuzzer-bruteforce",
		Name:             "Web Path, VHost, Parameter & API Fuzzer",
		NoiseScore:       78,
		MitreIDs:         []string{"T1595.003"},
		Detection:        "WAF / Web Proxy [HIGH]: Automated directory, vhost, parameter, or API fuzzing burst",
		SaferAlternative: "Reduce worker threads, add request delay/rate limiting, and use a small targeted wordlist",
		Tags:             []string{"taxonomy", "web", "fuzzing", "recon"},
		Telemetry:        []string{TelemetryNetwork},
		Tools: []string{
			"feroxbuster", "gobuster", "dirsearch", "dirb", "dirbuster",
			"wfuzz", "arjun", "paramspider", "kiterunner", "kr",
			"apache-users", "dotdotpwn", "padbuster", "davtest",
			"crlfuzz", "meg",
		},
	},
	{
		ID:               "web-vuln-scanner",
		Name:             "Active Web Application & Injection Scanner",
		NoiseScore:       82,
		MitreIDs:         []string{"T1595.002", "T1190"},
		Detection:        "WAF / IDS [HIGH]: Automated web vulnerability, XSS, command-injection, or CMS probe payloads",
		SaferAlternative: "Validate findings manually with single targeted requests before launching automated scanners",
		Tags:             []string{"taxonomy", "web", "scanner", "exploitation"},
		Telemetry:        []string{TelemetryNetwork},
		Tools: []string{
			"nikto", "dalfox", "commix", "xsser", "xsstrike", "wpscan",
			"joomscan", "wapiti", "skipfish", "uniscan", "jboss-autopwn",
			"jaeles", "ghauri", "nosqlmap", "tplmap", "sstimap", "ssrfmap",
			"smuggler", "http-request-smuggler", "graphql-cop", "clairvoyance",
			"inql", "jwt_tool", "gopherus", "droopescan", "cmseek",
			"interactsh-client",
		},
	},
	{
		ID:               "web-crawl-probe",
		Name:             "Active Web Probing, Crawling, TLS & Proxy Inspection",
		NoiseScore:       58,
		MitreIDs:         []string{"T1595.002"},
		Detection:        "WAF / Web Logs [MEDIUM]: Automated HTTP fingerprinting, crawling, TLS probing, or intercepting proxy traffic",
		SaferAlternative: "Scope target URLs tightly and throttle concurrent HTTP probes",
		Tags:             []string{"taxonomy", "web", "recon", "tls"},
		Telemetry:        []string{TelemetryNetwork},
		Tools: []string{
			"httpx", "httpx-toolkit", "katana", "whatweb", "wafw00f",
			"gospider", "hakrawler", "cariddi", "httprint", "httrack",
			"gowitness", "eyewitness", "aquatone", "cutycapt", "cadaver",
			"burpsuite", "zaproxy", "zap", "mitmproxy", "mitmdump", "mitmweb",
			"caido", "paros", "watobo", "webscarab", "testssl", "testssl.sh",
			"sslscan", "sslyze", "tlssled", "qsslcaudit", "heartleech", "gau",
		},
	},
	{
		ID:               "web-dos-stress",
		Name:             "Active Network / HTTP Resource Exhaustion Tool",
		NoiseScore:       90,
		MitreIDs:         []string{"T1499"},
		Detection:        "Network IDS / WAF [CRITICAL]: Automated DoS/stress or DHCP exhaustion traffic",
		SaferAlternative: "Verify explicit availability-testing authorization in RoE before running stress tools",
		Tags:             []string{"taxonomy", "impact", "dos", "network"},
		Telemetry:        []string{TelemetryNetwork},
		Tools: []string{
			"slowhttptest", "siege", "thc-ssl-dos", "dhcpig",
		},
	},
	{
		ID:               "ad-cred-coercion",
		Name:             "Active Directory Coercion, Relay & Credential Extraction",
		NoiseScore:       92,
		MitreIDs:         []string{"T1003", "T1187", "T1558"},
		Detection:        "AD / Sysmon / NDR [CRITICAL]: RPC authentication coercion, Kerberos relay/forging, or remote credential dumping",
		SaferAlternative: "Verify explicit RoE approval and audit signing/EPA controls passively before coercion or dumping",
		Tags:             []string{"taxonomy", "ad", "credential-access", "coercion"},
		Telemetry:        []string{TelemetryWindowsSysmon, TelemetryNetwork},
		Tools: []string{
			"coercer", "petitpotam", "dfscoerce", "shadowcoerce", "printerbug",
			"krbrelayx", "krbrelay", "krbrelayup", "remotekrbrelay",
			"lsassy", "donpapi", "dploot", "certsync", "spraykatz",
			"pywhisker", "pkinittools", "gettgtpkinit", "getnthash",
			"targetedkerberoast", "gmsadumper", "nopac", "zerologon",
			"ntlm_theft", "pypykatz", "wce", "gsecdump",
			"godpotato", "sweetpotato", "juicypotato", "printspoofer",
			"coercedpotato", "localpotato", "goldendmsa", "ditsnap", "ntdsdump",
			// High-risk Impacket remote exec / cred / relay scripts beyond builtin.go
			"impacket-dcomexec", "dcomexec", "impacket-reg", "impacket-dpapi",
			"impacket-raisechild", "raisechild", "impacket-goldenpac", "goldenpac",
			"impacket-mimikatz", "impacket-rbcd", "impacket-addcomputer",
			"impacket-changepasswd", "impacket-karmasmb", "karmasmb",
		},
	},
	{
		ID:               "ad-enum-abuse",
		Name:             "Active Directory, SMB, LDAP, WinRM & RDP Interaction",
		NoiseScore:       72,
		MitreIDs:         []string{"T1087.002", "T1069.002", "T1021"},
		Detection:        "AD / Windows Security [HIGH]: Automated SMB/LDAP/RPC/WinRM/RDP enumeration or remote administration",
		SaferAlternative: "Limit queries to read-only domain controller metadata and single authorized hosts",
		Tags:             []string{"taxonomy", "ad", "smb", "ldap", "lateral-movement"},
		Telemetry:        []string{TelemetryWindowsSysmon, TelemetryNetwork},
		Tools: []string{
			"bloodyad", "bloodhound-ce-python", "evil-winrm",
			"enum4linux", "enum4linux-ng", "smbmap", "smbclient", "smbclientng",
			"rpcclient", "ldapdomaindump", "sprayhound", "polenum",
			"sccmhunter", "sccm-wtf", "manspider", "powerview", "ldaprelayscan",
			"soaphound", "rusthound", "rusthound-ce", "ldeep", "windapsearch",
			"adfind", "pingcastle", "certify", "snaffler",
			"sharpwmi", "sharpmove", "sharpview", "sharpldapmonitor",
			"sharpldapwhoami", "sharpdpapi", "sharpdump",
			"passing-the-hash", "xfreerdp", "xfreerdp3", "rdesktop", "remmina",
			"winrs", "runascs", "paexec", "csexec",
			// Impacket enumeration/utility scripts (prefix fallback below catches any future script)
			"impacket-getnpusers", "getnpusers", "impacket-gettgt", "gettgt",
			"impacket-getadusers", "getadusers", "impacket-finddelegation", "finddelegation",
			"impacket-mssqlclient", "mssqlclient", "impacket-smbserver", "smbserver",
			"impacket-smbclient", "impacket-lookupsid", "lookupsid",
			"impacket-samrdump", "samrdump", "impacket-rpcdump", "rpcdump",
			"impacket-rpcmap", "rpcmap", "impacket-netview", "netview",
			"impacket-services", "impacket-wmipersist", "wmipersist",
			"impacket-wmiquery", "wmiquery", "impacket-exchanger", "impacket-sniffer",
		},
		Prefixes: []string{"impacket-", "pth-"},
	},
	{
		ID:               "online-bruteforce",
		Name:             "Online Password Spraying & Brute-Force Tool",
		NoiseScore:       88,
		MitreIDs:         []string{"T1110.001", "T1110.003"},
		Detection:        "IAM / Auth Logs [CRITICAL]: High-frequency failed authentication burst or password spraying across accounts",
		SaferAlternative: "Verify lockout threshold first, spray <=1 password per lockout window, and confirm RoE authorization",
		Tags:             []string{"taxonomy", "credential-access", "brute-force", "spray"},
		Telemetry:        []string{TelemetryNetwork, TelemetryWindowsSysmon},
		Tools: []string{
			"hydra", "xhydra", "medusa", "ncrack", "patator", "crowbar",
			"spray", "kerbrute", "trevorspray", "o365spray", "msolspray",
			"ruler", "sucrack", "thc-pptp-bruter", "smtp-user-enum", "swaks",
		},
	},
	{
		ID:               "c2-exploitation",
		Name:             "Exploitation Framework, C2, Phishing Proxy & Remote Shell",
		NoiseScore:       90,
		MitreIDs:         []string{"T1071", "T1210", "T1059"},
		Detection:        "EDR / NDR [CRITICAL]: Command-and-control framework, exploit runner, or interactive post-ex handler",
		SaferAlternative: "Ensure C2 listener profiles and target hosts are strictly scoped and documented in RoE",
		Tags:             []string{"taxonomy", "c2", "exploitation", "post-exploitation"},
		Telemetry:        []string{TelemetryNetwork, TelemetryWindowsSysmon, TelemetryLinuxAuditd},
		Tools: []string{
			"msfconsole", "msfvenom", "msfrpcd", "msfdb", "armitage",
			"sliver", "sliver-server", "sliver-client", "havoc", "mythic",
			"adaptix", "cobaltstrike", "empire", "powershell-empire", "starkiller",
			"covenant", "covenant-kbx", "merlin", "merlin-server", "merlin-agent",
			"poshc2", "koadic", "villain", "hoaxshell", "caldera",
			"deimos-c2", "nimc2", "beef-xss", "setoolkit", "routersploit",
			"termineter", "evilginx2", "evilginx", "gophish",
			"weevely", "webacoo", "laudanum", "pwncat-cs", "pwncat",
			"penelope", "conpty", "cymothoa", "nishang", "powersploit",
		},
	},
	{
		ID:               "l2-spoof-mitm",
		Name:             "Active Layer-2/3 Spoofing, MITM & Traffic Manipulation",
		NoiseScore:       88,
		MitreIDs:         []string{"T1557", "T1040"},
		Detection:        "NDR / Switch Port Security [CRITICAL]: Active ARP/DNS/DHCP/STP/IPv6 spoofing or SSL MITM",
		SaferAlternative: "Verify dynamic ARP inspection, RA Guard, and DNS controls passively before active spoofing",
		Tags:             []string{"taxonomy", "network", "mitm", "spoofing"},
		Telemetry:        []string{TelemetryNetwork},
		Tools: []string{
			"bettercap", "ettercap", "ettercap-text-only", "arpspoof",
			"dnsspoof", "macof", "dsniff", "urlsnarf", "mailsnarf",
			"yersinia", "dnschef", "pretender", "evil-ssdp", "thc-ipv6",
			"above", "sslsplit", "sslsniff", "macchanger", "netsniff-ng",
			"sniffjoke", "ferret-sidejack", "hamster-sidejack",
			"isr-evilgrade", "rebind", "fiked", "hexinject", "irpas",
			"inveigh", "tcpreplay", "fragrouter",
		},
		Prefixes: []string{"atk6-"},
	},
	{
		ID:               "passive-capture",
		Name:             "Passive Network Traffic Capture & Analysis",
		NoiseScore:       25,
		MitreIDs:         []string{"T1040"},
		Detection:        "Host Auditd [LOW]: Local promiscuous interface capture (zero active target transmission)",
		SaferAlternative: "Restrict capture filters (BPF) to scoped targets to minimize sensitive data retention",
		Tags:             []string{"taxonomy", "network", "passive", "capture"},
		Telemetry:        []string{TelemetryLinuxAuditd},
		Tools: []string{
			"p0f", "ssldump", "arpwatch", "tcpflow", "wireshark", "tshark", "tcpdump",
		},
	},
	{
		ID:               "tunnel-pivot",
		Name:             "Network Tunneling, SOCKS Pivoting & File Staging",
		NoiseScore:       62,
		MitreIDs:         []string{"T1572", "T1090"},
		Detection:        "NDR / Proxy Logs [MEDIUM]: Persistent covert tunnel, SOCKS pivot, or staging HTTP/SMB listener",
		SaferAlternative: "Use authorized jump-host SSH forwarding where permitted and tear down listeners immediately after use",
		Tags:             []string{"taxonomy", "tunneling", "pivoting", "network"},
		Telemetry:        []string{TelemetryNetwork, TelemetryLinuxAuditd},
		Tools: []string{
			"ligolo-mp", "ligolo-proxy", "ligolo-agent", "chisel-ng", "sharpchisel",
			"proxychains", "proxychains4", "proxytunnel", "sshuttle",
			"dns2tcp", "dns2tcpc", "dns2tcpd", "iodine", "iodined",
			"ptunnel", "ptunnel-ng", "udptunnel", "pwnat", "redsocks",
			"stunnel4", "stunnel", "sslh", "sbd", "dbd", "goshs",
			"uploadserver", "updog", "miredo", "gost", "frpc", "frps",
			"bore", "ngrok", "cloudflared", "neo-regeorg", "regeorg",
			"rpivot", "pivotnacci", "shuttle", "httptunnel", "htran", "plink",
		},
	},
	{
		ID:               "db-device-fuzz",
		Name:             "Database, Network-Device & Protocol Fuzzer",
		NoiseScore:       82,
		MitreIDs:         []string{"T1190", "T1046"},
		Detection:        "DB Audit / Network IDS [HIGH]: Automated Oracle/SQL exploitation, router auditing, or network protocol fuzzing",
		SaferAlternative: "Confirm explicit database/device scope and test against non-production targets where available",
		Tags:             []string{"taxonomy", "database", "network-device", "fuzzing"},
		Telemetry:        []string{TelemetryNetwork},
		Tools: []string{
			"odat", "tnscmd10g", "oscanner", "sidguesser", "sqlninja",
			"sqldict", "sqlsus", "jsql-injection",
			"cisco-auditing-tool", "cisco-global-exploiter", "cisco-ocs",
			"cisco-torch", "copy-router-config", "bed", "sfuzz", "spike",
		},
	},
	{
		ID:               "cloud-k8s-active",
		Name:             "Active Cloud, Entra ID & Kubernetes Offensive Tool",
		NoiseScore:       75,
		MitreIDs:         []string{"T1580", "T1613", "T1087.004"},
		Detection:        "CloudTrail / Entra / K8s Audit [HIGH]: Automated cloud IAM, tenant, or cluster privilege/asset enumeration",
		SaferAlternative: "Restrict calls to read-only scoped accounts/namespaces and respect cloud API rate limits",
		Tags:             []string{"taxonomy", "cloud", "kubernetes", "discovery"},
		Telemetry:        []string{TelemetryNetwork},
		Tools: []string{
			"pacu", "azurehound", "peirates", "cloud-enum", "roadrecon",
			"roadtx", "aadinternals", "token_tactics", "graphrunner",
			"teamfiltration", "scoutsuite", "prowler", "stratus",
			"stratus-red-team", "weirdaal", "enumerate-iam",
			"kube-hunter", "kdigger", "cdk", "kubeletctl", "deepce",
		},
	},
	{
		ID:               "wireless-bt-voip",
		Name:             "Active Wireless (802.11), Bluetooth & VoIP Offensive Tool",
		NoiseScore:       80,
		MitreIDs:         []string{"T1040", "T1498", "T1557"},
		Detection:        "WIDS / PBX Telemetry [HIGH]: Active 802.11 deauth/rogue-AP, Bluetooth probing, or SIP/VoIP flood/enumeration",
		SaferAlternative: "Verify physical/RF and PBX authorization in RoE and prefer passive monitor capture first",
		Tags:             []string{"taxonomy", "wireless", "bluetooth", "voip"},
		Telemetry:        []string{TelemetryNetwork},
		Tools: []string{
			"aircrack-ng", "aireplay-ng", "airodump-ng", "airbase-ng",
			"wifite", "hcxdumptool", "kismet", "reaver", "bully",
			"mdk3", "mdk4", "hostapd-wpe", "freeradius-wpe", "eaphammer",
			"wifiphisher", "airgeddon", "fern-wifi-cracker", "wifi-honey",
			"pixiewps", "cowpatty", "asleap", "eapmd5pass",
			"bluesnarfer", "btscanner", "blueranger", "redfang", "spooftooph",
			"hcitool", "l2ping", "sdptool", "gatttool",
			"sipvicious", "svmap", "svwar", "svcrack", "sipsak", "sipp",
			"siparmyknife", "sipcrack", "voiphopper", "enumiax", "iaxflood",
			"inviteflood", "protos-sip", "ohrwurm", "rtpbreak", "rtpflood",
		},
	},
}

// TaxonomyRules compiles the declarative Kali + non-Kali host-interacting tool
// taxonomy into command-position-scoped KB Rules.
func TaxonomyRules() []Rule {
	rules := make([]Rule, 0, len(hostInteractingTaxonomy)*20)
	for _, cls := range hostInteractingTaxonomy {
		sev := noiseScoreToSeverity(cls.NoiseScore)
		for _, tool := range cls.Tools {
			t := strings.ToLower(strings.TrimSpace(tool))
			if t == "" {
				continue
			}
			rules = append(rules, Rule{
				ID:                  "aits-tax-" + cls.ID + "-" + slugify(t),
				Name:                cls.Name + " (" + t + ")",
				Tool:                t,
				CommandPositionOnly: true,
				Severity:            sev,
				NoiseScore:          cls.NoiseScore,
				MitreIDs:            cloneStrings(cls.MitreIDs),
				Detections:          []string{cls.Detection},
				SaferAlternatives:   []string{cls.SaferAlternative},
				Tags:                cloneStrings(cls.Tags),
				Telemetry:           cloneStrings(cls.Telemetry),
				Source:              "taxonomy:" + cls.ID,
			})
		}
		if len(cls.Prefixes) > 0 {
			rules = append(rules, Rule{
				ID:                  "aits-tax-" + cls.ID + "-prefix",
				Name:                cls.Name + " (" + strings.Join(cls.Prefixes, ", ") + "*)",
				Tool:                strings.TrimSuffix(cls.Prefixes[0], "-"),
				ToolPrefixes:        cloneStrings(cls.Prefixes),
				CommandPositionOnly: true,
				Severity:            sev,
				NoiseScore:          cls.NoiseScore,
				MitreIDs:            cloneStrings(cls.MitreIDs),
				Detections:          []string{cls.Detection},
				SaferAlternatives:   []string{cls.SaferAlternative},
				Tags:                cloneStrings(cls.Tags),
				Telemetry:           cloneStrings(cls.Telemetry),
				Source:              "taxonomy:" + cls.ID,
			})
		}
	}
	return rules
}

// TaxonomyTools returns a map of every tool name covered by the host-interacting
// taxonomy (plus dedicated builtin offensive tools) to its class ID.
func TaxonomyTools() map[string]string {
	out := make(map[string]string, 320)
	for _, cls := range hostInteractingTaxonomy {
		for _, t := range cls.Tools {
			out[strings.ToLower(strings.TrimSpace(t))] = cls.ID
		}
	}
	for _, r := range builtinRules() {
		t := strings.ToLower(strings.TrimSpace(r.Tool))
		if t != "" {
			if _, exists := out[t]; !exists {
				out[t] = "builtin"
			}
		}
		for _, a := range r.Aliases {
			la := strings.ToLower(strings.TrimSpace(a))
			if la != "" {
				if _, exists := out[la]; !exists {
					out[la] = "builtin"
				}
			}
		}
	}
	return out
}
