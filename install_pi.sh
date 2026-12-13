#!/bin/sh
# Run on the Pi from inside this folder:  sh install_pi.sh
# Installs the IDS into ./.venv and starts it at boot on /dev/serial0 (monitoring only, no Attack Lab).
set -e
cd "$(dirname "$0")"
sudo apt-get install -y python3-venv >/dev/null
python3 -m venv .venv
.venv/bin/pip install -q -e .
sudo usermod -aG dialout "$USER"
sed -e "s|@USER@|$USER|g" -e "s|@DIR@|$PWD|g" sn1ff3r.service | sudo tee /etc/systemd/system/sn1ff3r.service >/dev/null
sudo systemctl daemon-reload
sudo systemctl enable --now sn1ff3r
echo "Installed. Status:  systemctl status sn1ff3r --no-pager"
echo "Log out and back in once so the serial-port group applies to your shell."
