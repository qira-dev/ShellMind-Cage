class Smc < Formula
  desc "Cross-platform pure-Rust Zero-Trust AI Agent Sandbox, HTTPS MITM Proxy, MCP Firewall & Time-Travel Runtime"
  homepage "https://github.com/qira-dev/ShellMind-Cage"
  version "3.0.0"
  license "MIT"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/qira-dev/ShellMind-Cage/releases/download/v3.0.0/smc-macos-aarch64.tar.gz"
    end
  end

  on_linux do
    if Hardware::CPU.intel?
      url "https://github.com/qira-dev/ShellMind-Cage/releases/download/v3.0.0/smc-linux-x86_64.tar.gz"
    end
  end

  def install
    bin.install "smc"
    bin.install_symlink "smc" => "shellmind-cage"
  end

  test do
    assert_match "smc", shell_output("#{bin}/smc --version")
    assert_match "ShellMind Cage Doctor", shell_output("#{bin}/smc doctor")
  end
end
