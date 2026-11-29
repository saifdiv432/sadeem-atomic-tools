# Sadeem Atomic Tools (`saifdiv432/sadeem-atomic-tools`)

Desktop-agnostic core utilities for **Sadeem OS**, **Fedora Silverblue**, and **Fedora Kinoite**:

- `sadeem-windows-exe-handler`, `sadeem-exe-binfmt-wrapper`, `sadeem-windows-exe.conf`, & `shortcut_sync.py` — seamless Windows `.exe`/`.msi` launching & desktop shortcut syncing
- `sadeem-pkg-installer` — native `.rpm`/`.deb` installer UI for Fedora Atomic / `sadeem-box`
- `sadeem-uninstaller` — safe Flatpak/RPM/Windows app uninstaller
- `sadeem-updater` — launcher entry for updates (`sadeem-system --tab=updates`)
- `sadeem-housekeeping` + timer — idle Flatpak & container cache cleanup
- `sadeem-init-sandbox` + service — default `sadeem-box` Distrobox setup
- `sadeem-flatpak-setup` + service — Flathub & curated system Flatpak provisioning

## Installation on Fedora Atomic (Silverblue & Kinoite)

```bash
sudo dnf install https://github.com/saifdiv432/sadeem-atomic-tools/releases/latest/download/sadeem-atomic-tools-latest.noarch.rpm
```

## License

GNU General Public License v3.0 or later — see [LICENSE](LICENSE).
