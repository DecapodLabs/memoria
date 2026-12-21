class Memoria < Formula
  desc "Git-native, agent-operated personal knowledge graph"
  homepage "https://decapodlabs.ai/docs/memoria/"
  url "https://github.com/DecapodLabs/memoria/archive/refs/heads/main.tar.gz"
  version "0.1.0"
  license "MIT"
  head "https://github.com/DecapodLabs/memoria.git", branch: "main"

  depends_on "rust" => :build

  def install
    system "cargo", "install", *std_cargo_args(path: ".")
  end

  test do
    out = shell_output("#{bin}/memoria --version")
    assert_match '"name":"memoria"', out
    init_out = shell_output("#{bin}/memoria init #{testpath}/store")
    assert_match '"status":"ok"', init_out
  end
end
