package profile

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParse_AllOptionalKeys(t *testing.T) {
	yml := `
description: "Active Directory engagement"
image: aits/ad:latest
network: lab-net
vpn_path: ~/.aits/vpns/client.ovpn
gui: true
desktop: false
shell: /bin/zsh
log: true
log_method: asciinema
log_compress: true
timezone: America/New_York
env:
  EDITOR: nvim
  API_TOKEN_FILE: /opt/my-resources/tokens/api.txt
mounts:
  - /tmp/loot:/mnt/loot:rw
devices:
  - /dev/bus/usb
caps:
  - NET_RAW
`
	p, err := Parse([]byte(yml), "team", "ad-eng", "/tmp/ad-eng.yml")
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	if p.Image != "aits/ad:latest" || p.Network != "lab-net" || p.VPNPath != "~/.aits/vpns/client.ovpn" {
		t.Errorf("unexpected fields: %+v", p)
	}
	if p.GUI == nil || !*p.GUI {
		t.Errorf("expected gui=true")
	}
	if p.Desktop == nil || *p.Desktop {
		t.Errorf("expected desktop=false")
	}
	if p.Log == nil || !*p.Log || p.LogMethod != "asciinema" || p.LogCompress == nil || !*p.LogCompress {
		t.Errorf("unexpected log fields: %+v", p)
	}
	if p.Env["API_TOKEN_FILE"] != "/opt/my-resources/tokens/api.txt" {
		t.Errorf("expected file path ref env var to be accepted")
	}
}

func TestParse_MinimalEmptyProfileAllowed(t *testing.T) {
	p, err := Parse([]byte("# all keys optional\n"), "local", "empty", "/tmp/empty.yml")
	if err != nil {
		t.Fatalf("expected empty profile to be valid, got: %v", err)
	}
	if p.GUI != nil || p.Desktop != nil || p.Log != nil {
		t.Errorf("expected nil bool pointers for unset fields")
	}
}

func TestValidate_SecretRejection(t *testing.T) {
	cases := []struct {
		name string
		yaml string
		want string
	}{
		{
			name: "inline password env var",
			yaml: "image: aits/web:latest\nenv:\n  DB_PASSWORD: SuperSecret123!\n",
			want: "inline secret",
		},
		{
			name: "inline API key env var",
			yaml: "env:\n  SHODAN_API_KEY: abcdef123456\n",
			want: "inline secret",
		},
		{
			name: "GitHub token in harmless env key",
			yaml: "env:\n  MY_VAR: ghp_1234567890abcdefghij1234567890abcd\n",
			want: "GitHub token",
		},
		{
			name: "AWS access key",
			yaml: "env:\n  CLOUD_ID: AKIAIOSFODNN7EXAMPLE\n",
			want: "AWS access key",
		},
		{
			name: "inline PEM private key",
			yaml: "description: \"-----BEGIN OPENSSH PRIVATE KEY-----\"\n",
			want: "inline PEM",
		},
		{
			name: "inline OVPN cert block",
			yaml: "# <ca>\n# cert data\nimage: aits/base:latest\n",
			want: "inline OpenVPN",
		},
		{
			name: "inline WireGuard PrivateKey",
			yaml: "# PrivateKey = cGluZ3Bvbmdwcml2YXRla2V5MTIzNDU2Nzg5MDEyMzQ=\nimage: aits/base:latest\n",
			want: "inline WireGuard",
		},
		{
			name: "TOKEN_FILE with non-path value",
			yaml: "env:\n  API_TOKEN_FILE: raw-secret-not-a-path\n",
			want: "does not look like a file path",
		},
		{
			name: "invalid log_method",
			yaml: "log_method: keylogger\n",
			want: "log_method",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse([]byte(tc.yaml), "local", "bad", "/tmp/bad.yml")
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.want)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error = %q, want substring %q", err.Error(), tc.want)
			}
		})
	}
}

func TestInitListFind(t *testing.T) {
	dir := t.TempDir()

	p1, err := Init(dir, "local", "web-pentest", false)
	if err != nil {
		t.Fatalf("Init failed: %v", err)
	}
	if _, err := os.Stat(p1); err != nil {
		t.Fatalf("expected profile file at %s: %v", p1, err)
	}

	// Duplicate Init without force should fail.
	if _, err := Init(dir, "local", "web-pentest", false); err == nil {
		t.Fatalf("expected duplicate Init to fail")
	}

	if _, err := Init(dir, "team", "ad-lab", false); err != nil {
		t.Fatalf("Init team/ad-lab failed: %v", err)
	}

	list, err := List(dir)
	if err != nil {
		t.Fatalf("List failed: %v", err)
	}
	if len(list) != 2 {
		t.Fatalf("List returned %d profiles, want 2", len(list))
	}

	// Find by bare name.
	found, err := Find(dir, "ad-lab")
	if err != nil || found.Source != "team" || found.Name != "ad-lab" {
		t.Fatalf("Find(ad-lab) = %+v, %v", found, err)
	}

	// Find by source/name.
	found2, err := Find(dir, "local/web-pentest")
	if err != nil || found2.Name != "web-pentest" {
		t.Fatalf("Find(local/web-pentest) = %+v, %v", found2, err)
	}

	// Find by direct path.
	found3, err := Find(dir, filepath.Join(dir, "local", "web-pentest.yml"))
	if err != nil || found3.Name != "web-pentest" {
		t.Fatalf("Find(direct path) = %+v, %v", found3, err)
	}
}

func TestList_SkipsInvalidProfiles(t *testing.T) {
	dir := t.TempDir()
	if _, err := Init(dir, "local", "good-box", false); err != nil {
		t.Fatalf("Init good-box: %v", err)
	}
	badPath := filepath.Join(dir, "local", "broken.yml")
	if err := os.WriteFile(badPath, []byte("unknown_field: nope\n"), 0o600); err != nil {
		t.Fatalf("write bad profile: %v", err)
	}
	list, err := List(dir)
	if err != nil {
		t.Fatalf("List should skip invalid profile instead of failing, got: %v", err)
	}
	if len(list) != 1 || list[0].Name != "good-box" {
		t.Fatalf("expected only good-box, got %+v", list)
	}
}
