# Homebrew Formula（模板）
#
# 使用方式：
#   brew install --formula ./Formula/nsnali.rb
#
# 发版后把各平台二进制的 sha256 填到下面（或执行 scripts/update-packaging.sh 自动更新）：
#   shasum -a 256 nsnali-v1.3.1-darwin-arm64
#
# 也可提交到自己的 Homebrew tap 仓库（如 homebrew-tap/Formula/nsnali.rb）。

class Nsnali < Formula
  desc "Network diagnostic toolkit: DNS/geo + ping + trace + scan + TLS/BGP + report"
  homepage "https://github.com/marsfans/nsnail"
  version "1.3.1"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/marsfans/nsnail/releases/download/v#{version}/nsnali-v#{version}-darwin-arm64"
      sha256 "933d4e7fe09c34efda75a012a51ac4c6c7f3d044dbdfb1fe4e665e7737c7eb6d"
    end
    on_intel do
      url "https://github.com/marsfans/nsnail/releases/download/v#{version}/nsnali-v#{version}-darwin-amd64"
      sha256 "71d92b5db925e0f5cc2eeead89ca9a087dabb35a5b2604343a117fcb9e19bd13"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/marsfans/nsnail/releases/download/v#{version}/nsnali-v#{version}-linux-arm64"
      sha256 "81062be3c719acc609b85602968b6e88d1c2ea6edf1af47b32b15109672aa6b0"
    end
    on_intel do
      url "https://github.com/marsfans/nsnail/releases/download/v#{version}/nsnali-v#{version}-linux-amd64"
      sha256 "8eb50d1cbed8b96fb5ddf97386061422eea5e5d76af0619b92f7462d0a5404a6"
    end
  end

  def install
    arch = Hardware::CPU.arm? ? "arm64" : "amd64"
    os = OS.mac? ? "darwin" : "linux"
    bin.install "nsnali-v#{version}-#{os}-#{arch}" => "nsnali"
  end

  test do
    assert_match "nsnali", shell_output("#{bin}/nsnali -h 2>&1", 2)
  end
end
