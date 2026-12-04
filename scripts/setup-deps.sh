#!/usr/bin/env bash
set -euo pipefail

need_cmd() {
	command -v "$1" >/dev/null 2>&1
}

install_macos() {
	need_cmd brew || {
		printf 'Homebrew is required on macOS: https://brew.sh\n' >&2
		exit 1
	}
	local pkgs=()
	need_cmd uv || pkgs+=(uv)
	need_cmd sops || pkgs+=(sops)
	need_cmd age || pkgs+=(age)
	need_cmd jq || pkgs+=(jq)
	if ((${#pkgs[@]} > 0)); then
		brew install "${pkgs[@]}"
	fi
	if [[ -f "$HOME/.config/sops/age/keys.txt" && ! -e "$HOME/Library/Application Support/sops/age/keys.txt" ]]; then
		mkdir -p "$HOME/Library/Application Support/sops/age"
		ln -sf "$HOME/.config/sops/age/keys.txt" "$HOME/Library/Application Support/sops/age/keys.txt"
	fi
}

install_linux() {
	if ! need_cmd uv; then
		curl -LsSf https://astral.sh/uv/install.sh | sh
		export PATH="$HOME/.local/bin:$PATH"
	fi
	local arch
	arch="$(uname -m)"
	case "$arch" in
	x86_64 | amd64) arch="amd64" ;;
	aarch64 | arm64) arch="arm64" ;;
	*)
		printf 'Unsupported architecture: %s\n' "$arch" >&2
		exit 1
		;;
	esac
	if ! need_cmd age || ! need_cmd sops; then
		if need_cmd apt-get && [[ "${EUID:-$(id -u)}" -eq 0 ]]; then
			apt-get update -qq
			apt-get install -y -qq age jq curl git openssh-client >/dev/null
		fi
		if ! need_cmd sops; then
			local sops_ver="v3.9.4"
			local target="/usr/local/bin/sops"
			[[ -w /usr/local/bin ]] || target="$HOME/.local/bin/sops"
			mkdir -p "$(dirname "$target")"
			curl -fsSL "https://github.com/getsops/sops/releases/download/${sops_ver}/sops-${sops_ver}.linux.${arch}" -o "$target"
			chmod +x "$target"
		fi
		if ! need_cmd age; then
			local age_ver="v1.2.1"
			local tmpdir
			tmpdir="$(mktemp -d)"
			curl -fsSL "https://github.com/FiloSottile/age/releases/download/${age_ver}/age-${age_ver}-linux-${arch}.tar.gz" -o "$tmpdir/age.tgz"
			tar -xzf "$tmpdir/age.tgz" -C "$tmpdir"
			mkdir -p "$HOME/.local/bin"
			cp "$tmpdir/age/age" "$tmpdir/age/age-keygen" "$HOME/.local/bin/"
			rm -rf "$tmpdir"
		fi
	fi
}

case "$(uname -s)" in
Darwin) install_macos ;;
Linux) install_linux ;;
*)
	printf 'Unsupported OS: %s\n' "$(uname -s)" >&2
	exit 1
	;;
esac

printf 'Toolchain check:\n'
for cmd in uv sops age age-keygen jq; do
	printf '  %-12s %s\n' "$cmd" "$(command -v "$cmd" || echo missing)"
done
