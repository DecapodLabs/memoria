class Memoria < Formula
  desc "Git-native, agent-operated personal knowledge graph"
  homepage "https://decapodlabs.ai/docs/memoria/"
  version "0.1.1"
  license "MIT"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/DecapodLabs/memoria/releases/download/v#{version}/memoria-v#{version}-aarch64-apple-darwin.tar.gz"
      sha256 "492506ece5d4cbcf1d4fddee1e6c68fdb6515410551324c918dfeab8e226979f"
    else
      url "https://github.com/DecapodLabs/memoria/releases/download/v#{version}/memoria-v#{version}-x86_64-apple-darwin.tar.gz"
      sha256 "c413ae4efae4c58abaa84f48fa3030cce3c2f81ab510c4f84ed17f606c0f2a81"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/DecapodLabs/memoria/releases/download/v#{version}/memoria-v#{version}-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "050c527af8a4ad061d9b2faf2815a23948355a386aa678cd897d18aeb0d9a65b"
    else
      url "https://github.com/DecapodLabs/memoria/releases/download/v#{version}/memoria-v#{version}-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "9cd9207fbd5b15baf61a430f961b0a5799d4cac4949d2df2ccb3687e6894f7f4"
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
