#!/usr/bin/env bash
# Installs masscan from your system's own packages, and a "port-crawler" command that runs this copy.
# It downloads no other code. Read it first: it uses sudo.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
sudo="$( [ "$(id -u)" -eq 0 ] || echo sudo )"

if ! command -v masscan >/dev/null; then
	if command -v apt-get >/dev/null; then
		$sudo apt-get update
		$sudo apt-get install -y masscan
	elif command -v dnf >/dev/null; then
		$sudo dnf install -y masscan || { $sudo dnf install -y epel-release && $sudo dnf install -y masscan; }
	elif command -v pacman >/dev/null; then
		$sudo pacman -S --noconfirm masscan
	elif command -v brew >/dev/null; then
		brew install masscan
	else
		echo "Please install masscan yourself: https://github.com/robertdavidgraham/masscan" >&2
		exit 1
	fi
fi

python3 -c 'import sys; sys.exit(sys.version_info < (3, 9))' || { echo "port-crawler needs Python 3.9 or later" >&2; exit 1; }

chmod +x "$here/port-crawler.py"
$sudo mkdir -p /usr/local/bin
$sudo ln -sf "$here/port-crawler.py" /usr/local/bin/port-crawler
echo "Done. Try: sudo port-crawler --ip 192.168.1.0/24 --ports 22 80 443"
