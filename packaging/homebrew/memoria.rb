class Memoria < Formula
  desc "Git-native, agent-operated personal knowledge graph"
  homepage "https://decapodlabs.ai/docs/memoria/"
  version "0.5.6"
  license "MIT"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/DecapodLabs/memoria/releases/download/v#{version}/memoria-v#{version}-aarch64-apple-darwin.tar.gz"
      sha256 "392c708e125cc97cc1e9b5eae71966fe3dd8b16bacc0e0dad7cb540f4d19696f"
    else
      url "https://github.com/DecapodLabs/memoria/releases/download/v#{version}/memoria-v#{version}-x86_64-apple-darwin.tar.gz"
      sha256 "6531b575cf1092aa62f96c5657777fb8e8d52d67bc2e7a482dcce5d8cc9d38c8"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/DecapodLabs/memoria/releases/download/v#{version}/memoria-v#{version}-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "2be46d7dab31ba189edaf996dbc95a3a888c10e38c2d6994be786a325d09e6b7"
    else
      url "https://github.com/DecapodLabs/memoria/releases/download/v#{version}/memoria-v#{version}-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "4d2cb2616a6f9d7c75dcba53b1b2d88e7a0184b05413c879f3b9298a5819dea6"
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
