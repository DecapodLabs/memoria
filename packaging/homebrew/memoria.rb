class Memoria < Formula
  desc "Git-native, agent-operated personal knowledge graph"
  homepage "https://decapodlabs.ai/docs/memoria/"
  version "0.5.1"
  license "MIT"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/DecapodLabs/memoria/releases/download/v#{version}/memoria-v#{version}-aarch64-apple-darwin.tar.gz"
      sha256 "6bd7300ed400318b18e21f4f393c8a150f2d3a51ebfacdbce5a3ab62d45a7a40"
    else
      url "https://github.com/DecapodLabs/memoria/releases/download/v#{version}/memoria-v#{version}-x86_64-apple-darwin.tar.gz"
      sha256 "a0208a66e5ccf54d12377a4c587a80280c03a2d0b15bedfa5a755aefce6d9e26"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/DecapodLabs/memoria/releases/download/v#{version}/memoria-v#{version}-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "13f287c67bbd3ade75453068350dd2a8dcc3248651ade5282d235d14c4bdd542"
    else
      url "https://github.com/DecapodLabs/memoria/releases/download/v#{version}/memoria-v#{version}-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "2cfd1a4bf114f6345f380408fc7d42a6a530c6b1aa3f1a35dcd333783e05f1c4"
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
