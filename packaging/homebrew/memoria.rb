class Memoria < Formula
  desc "Git-native, agent-operated personal knowledge graph"
  homepage "https://decapodlabs.ai/docs/memoria/"
  version "0.6.2"
  license "MIT"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/DecapodLabs/memoria/releases/download/v#{version}/memoria-v#{version}-aarch64-apple-darwin.tar.gz"
      sha256 "5cf69626f097d96821ea6f5c6ff09c01fa769928673e8b065d1c6fcbdf0d8762"
    else
      url "https://github.com/DecapodLabs/memoria/releases/download/v#{version}/memoria-v#{version}-x86_64-apple-darwin.tar.gz"
      sha256 "9ae3ff4379312e03752688d391c7fddb871e4286897027c95a24b5c6aabe0613"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/DecapodLabs/memoria/releases/download/v#{version}/memoria-v#{version}-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "cdc21c89c27e6c893f737c690b10e22d41be8deef1a2d44c267cda3b19242110"
    else
      url "https://github.com/DecapodLabs/memoria/releases/download/v#{version}/memoria-v#{version}-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "91874e685cebb63766cfdcd3b767b14dc58d4dbcf537859c2a1994efbc082250"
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
