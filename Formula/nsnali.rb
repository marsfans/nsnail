# Homebrew Formula（模板）
#
# 使用方式：
#   brew install --formula ./Formula/nsnali.rb
#
# 发版后把各平台二进制的 sha256 填到下面（或执行 scripts/update-formula.sh 自动更新）：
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
      sha256 "REPLACE_WITH_DARWIN_ARM64_SHA256"
    end
    on_intel do
      url "https://github.com/marsfans/nsnail/releases/download/v#{version}/nsnali-v#{version}-darwin-amd64"
      sha256 "REPLACE_WITH_DARWIN_AMD64_SHA256"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/marsfans/nsnail/releases/download/v#{version}/nsnali-v#{version}-linux-arm64"
      sha256 "REPLACE_WITH_LINUX_ARM64_SHA256"
    end
    on_intel do
      url "https://github.com/marsfans/nsnail/releases/download/v#{version}/nsnali-v#{version}-linux-amd64"
      sha256 "REPLACE_WITH_LINUX_AMD64_SHA256"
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
