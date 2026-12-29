class Aits < Formula
  desc "Container-native offensive security workstation, MCP server, trace logger, bench UI, and OPSEC oracle"
  homepage "https://github.com/structuredstanza/aits"
  url "https://github.com/structuredstanza/aits/archive/refs/tags/v0.1.0.tar.gz"
  # UPDATE ON RELEASE: curl -fsSL https://github.com/structuredstanza/aits/archive/refs/tags/v0.1.0.tar.gz | shasum -a 256
  sha256 "0000000000000000000000000000000000000000000000000000000000000000"
  license "MIT"
  head "https://github.com/structuredstanza/aits.git", branch: "main"

  depends_on "go" => :build
  depends_on "node"

  def install
    ENV["CGO_ENABLED"] = "0"
    ldflags = "-s -w"

    libexec_bin = libexec/"bin"
    libexec_bin.mkpath

    [
      ["workstation", "./cmd/aits", "aits"],
      ["workstation", "./cmd/aits-hist", "aits-hist"],
      ["mcp", "./cmd/aits-mcp", "aits-mcp"],
      ["sentinel", "./cmd/aits-trace", "aits-trace"],
      ["opsec", "./cmd/aits-oracle", "aits-oracle"],
    ].each do |mod, pkg, bin_name|
      cd mod do
        system "go", "build", "-trimpath", "-ldflags=#{ldflags}", "-o", libexec_bin/bin_name, pkg
      end
    end

    libexec.install "studio"
    (libexec/"scripts").install "scripts/aits-daemons.sh"
    chmod 0755, libexec/"scripts/aits-daemons.sh"
    chmod 0755, libexec/"studio/bin/aits-bench-web.js"

    (libexec/"mcp/workflows").install Dir["mcp/workflows/*.yml"]
    (libexec/"opsec/kb").install "opsec/kb/example-roe.yml"
    (libexec/"opsec/sidecar").install "opsec/sidecar/server.py"
    prefix.install "LICENSE" if File.exist?("LICENSE")

    %w[aits aits-hist aits-mcp aits-trace aits-oracle].each do |b|
      bin.install_symlink libexec_bin/b
    end
    bin.install_symlink libexec_bin/"aits-hist" => "aih"
    bin.install_symlink libexec/"studio/bin/aits-bench-web.js" => "aits-bench-web"
    bin.write_exec_script libexec/"scripts/aits-daemons.sh"
    bin.install_symlink "aits-daemons.sh" => "aits-daemons"
  end

  test do
    assert_match "0.1.0", shell_output("#{bin}/aits version")
    assert_match "0.1.0", shell_output("#{bin}/aits-oracle version")
    assert_predicate bin/"aih", :exist?
    assert_predicate bin/"aits-bench-web", :exist?
    assert_predicate bin/"aits-daemons", :exist?
    assert_predicate libexec/"scripts/aits-daemons.sh", :exist?
    assert_predicate libexec/"mcp/workflows/web_recon.yml", :exist?
    assert_predicate libexec/"opsec/kb/example-roe.yml", :exist?
    assert_predicate libexec/"opsec/sidecar/server.py", :exist?
    assert_predicate libexec/"studio/package.json", :exist?
  end
end
