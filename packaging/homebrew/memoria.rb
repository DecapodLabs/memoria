class Memoria < Formula
  desc "Git-native, agent-operated personal knowledge graph"
  homepage "https://decapodlabs.ai/docs/memoria/"
  version "0.6.0"
  license "MIT"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/DecapodLabs/memoria/releases/download/v#{version}/memoria-v#{version}-aarch64-apple-darwin.tar.gz"
      sha256 "957fc183ee58a958e55328b79ff5745776f9ba9477c3bd44d8214160608251b3"
    else
      url "https://github.com/DecapodLabs/memoria/releases/download/v#{version}/memoria-v#{version}-x86_64-apple-darwin.tar.gz"
      sha256 "abdfdd4f75759311f4a19683fb6dbebee5f78fe371b934a6cd06ec1a97671037"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/DecapodLabs/memoria/releases/download/v#{version}/memoria-v#{version}-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "29e3a274f5d2caaca8e3a4885869f0fcc65ebfaf0c8eb0941aa1cde4935cbc95"
    else
      url "https://github.com/DecapodLabs/memoria/releases/download/v#{version}/memoria-v#{version}-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "74ffe9e14ce79333dbbab87f46dba8ca0ef17ae753660827017c11bf826b090c"
    end
  end

  def install
    bin.install "memoria"
  end

  def caveats
    <<~EOS
      Initialize a local-only Memoria store:
        memoria init ~/my-memoria --local-only

      Or provision a private GitHub repository (requires authenticated `gh`):
        memoria setup --provision-private --name memoria

      Docs: https://decapodlabs.ai/docs/memoria/
    EOS
  end

  test do
    require "json"

    info = JSON.parse(shell_output("#{bin}/memoria --version"))
    assert_equal "memoria", info.fetch("name")
    assert_equal "memoria-ai", info.fetch("crate_name")
    assert_equal version.to_s, info.fetch("version")
    assert_equal false, info.fetch("decapod_required_for_core")
  end
end
