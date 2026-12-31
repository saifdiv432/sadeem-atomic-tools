Name:           sadeem-atomic-tools
Version:        %{?pkg_version}%{!?pkg_version:1.0.11}
Release:        1
Summary:        Sadeem Atomic Tools — Shared Fedora Atomic System, Flatpak, Sandbox & Windows Utilities
License:        GPL-3.0-or-later
URL:            https://github.com/saifdiv432/sadeem-atomic-tools
Source0:        %{name}-%{version}.tar.gz
BuildArch:      noarch

Requires:       bash
Requires:       python3
Requires:       python3-gobject
Requires:       gtk4
Requires:       libadwaita
Requires:       python3-pillow
Requires:       polkit
Requires:       systemd
Requires:       curl
Requires:       desktop-file-utils
Requires:       hicolor-icon-theme
Recommends:     flatpak
Recommends:     distrobox
Recommends:     podman

%description
Shared Fedora Atomic (Silverblue & Kinoite) system utilities for Sadeem OS:
Windows .exe/.msi handler and binfmt wrapper, RPM/DEB package installer,
one-click app uninstaller, updater wrapper, automatic housekeeping timer,
initial distrobox sandbox initializer, and Flatpak system setup service.

%prep
%setup -q

%build
# Pure Python + shell tools; no compilation required.

%install
for b in \
  sadeem-windows-exe-handler \
  sadeem-init-sandbox \
  sadeem-pkg-installer \
  sadeem-app-doctor \
  sadeem-uninstaller \
  sadeem-updater \
  sadeem-housekeeping \
  sadeem-flatpak-setup
do
  install -D -m 0755 "usr/bin/${b}" "%{buildroot}%{_bindir}/${b}"
done

install -D -m 0755 usr/libexec/sadeem-exe-binfmt-wrapper %{buildroot}%{_libexecdir}/sadeem-exe-binfmt-wrapper
install -D -m 0644 usr/lib/binfmt.d/sadeem-windows-exe.conf %{buildroot}%{_prefix}/lib/binfmt.d/sadeem-windows-exe.conf

install -d -m 0755 %{buildroot}%{_datadir}/sadeem-windows
install -m 0644 usr/share/sadeem-windows/shortcut_sync.py %{buildroot}%{_datadir}/sadeem-windows/shortcut_sync.py

for d in sadeem-windows-exe-handler.desktop sadeem-pkg-installer.desktop sadeem-updater.desktop; do
  install -D -m 0644 "usr/share/applications/${d}" "%{buildroot}%{_datadir}/applications/${d}"
done

install -D -m 0644 usr/share/icons/hicolor/scalable/apps/sadeem-box.svg %{buildroot}%{_datadir}/icons/hicolor/scalable/apps/sadeem-box.svg
install -D -m 0644 usr/share/icons/hicolor/scalable/apps/sadeem-updater.svg %{buildroot}%{_datadir}/icons/hicolor/scalable/apps/sadeem-updater.svg

install -D -m 0644 usr/lib/systemd/system/sadeem-flatpak-setup.service %{buildroot}%{_prefix}/lib/systemd/system/sadeem-flatpak-setup.service
install -D -m 0644 usr/lib/systemd/system/sadeem-flatpak-setup.timer %{buildroot}%{_prefix}/lib/systemd/system/sadeem-flatpak-setup.timer
install -d -m 0755 %{buildroot}%{_prefix}/lib/systemd/system/timers.target.wants
ln -sfn ../sadeem-flatpak-setup.timer %{buildroot}%{_prefix}/lib/systemd/system/timers.target.wants/sadeem-flatpak-setup.timer

install -D -m 0644 usr/lib/systemd/user/sadeem-init-sandbox.service %{buildroot}%{_prefix}/lib/systemd/user/sadeem-init-sandbox.service
install -d -m 0755 %{buildroot}%{_prefix}/lib/systemd/user/default.target.wants
ln -sfn ../sadeem-init-sandbox.service %{buildroot}%{_prefix}/lib/systemd/user/default.target.wants/sadeem-init-sandbox.service

install -D -m 0644 usr/lib/systemd/user/sadeem-housekeeping.service %{buildroot}%{_prefix}/lib/systemd/user/sadeem-housekeeping.service
install -D -m 0644 usr/lib/systemd/user/sadeem-housekeeping.timer %{buildroot}%{_prefix}/lib/systemd/user/sadeem-housekeeping.timer
install -d -m 0755 %{buildroot}%{_prefix}/lib/systemd/user/timers.target.wants
ln -sfn ../sadeem-housekeeping.timer %{buildroot}%{_prefix}/lib/systemd/user/timers.target.wants/sadeem-housekeeping.timer

%files
%license LICENSE
%doc README.md
%attr(0755,root,root) %{_bindir}/sadeem-windows-exe-handler
%attr(0755,root,root) %{_bindir}/sadeem-init-sandbox
%attr(0755,root,root) %{_bindir}/sadeem-pkg-installer
%attr(0755,root,root) %{_bindir}/sadeem-app-doctor
%attr(0755,root,root) %{_bindir}/sadeem-uninstaller
%attr(0755,root,root) %{_bindir}/sadeem-updater
%attr(0755,root,root) %{_bindir}/sadeem-housekeeping
%attr(0755,root,root) %{_bindir}/sadeem-flatpak-setup
%attr(0755,root,root) %{_libexecdir}/sadeem-exe-binfmt-wrapper
%{_prefix}/lib/binfmt.d/sadeem-windows-exe.conf
%{_datadir}/sadeem-windows/
%{_datadir}/applications/sadeem-windows-exe-handler.desktop
%{_datadir}/applications/sadeem-pkg-installer.desktop
%{_datadir}/applications/sadeem-updater.desktop
%{_datadir}/icons/hicolor/scalable/apps/sadeem-box.svg
%{_datadir}/icons/hicolor/scalable/apps/sadeem-updater.svg
%{_prefix}/lib/systemd/system/sadeem-flatpak-setup.service
%{_prefix}/lib/systemd/system/sadeem-flatpak-setup.timer
%{_prefix}/lib/systemd/system/timers.target.wants/sadeem-flatpak-setup.timer
%{_prefix}/lib/systemd/user/sadeem-init-sandbox.service
%{_prefix}/lib/systemd/user/default.target.wants/sadeem-init-sandbox.service
%{_prefix}/lib/systemd/user/sadeem-housekeeping.service
%{_prefix}/lib/systemd/user/sadeem-housekeeping.timer
%{_prefix}/lib/systemd/user/timers.target.wants/sadeem-housekeeping.timer

%changelog
* Sat Dec 26 2026 Sadeem OS <saifdiv432@users.noreply.github.com> - 1.0.9-1
- Extract real app name, icon (.DirIcon/embedded), categories, and StartupWMClass from manually installed .AppImage packages in sadeem-pkg-installer
- Inject fallback StartupWMClass on distrobox-exported .desktop files when omitted upstream so GNOME Shell/Sadeem Bar matches running windows accurately

* Thu Dec 24 2026 Sadeem OS <saifdiv432@users.noreply.github.com> - 1.0.5-1
- Fix sadeem-pkg-installer desktop export by passing full container .desktop paths, querying package metadata on reinstall, filtering NoDisplay=true, verifying export, refreshing desktop/icon caches, and adding Open App button
- Upgrade sadeem-windows-exe-handler & shortcut_sync.py with automatic DXVK/VKD3D bottle optimization, working directory (cwd/Path=), safe Z:\ user-space shortcut support, portable & unlinked game auto-pinning, and 1-click Bottles installation
- Ensure ~/Applications exists on session init for Gear Lever AppImage integration

* Wed Dec 02 2026 Sadeem OS <saifdiv432@users.noreply.github.com> - 1.0.1-1
- Wave 1 security and reliability fixes across flatpak setup, uninstaller, Windows EXE handler, shortcut sync, pkg-installer, and init-sandbox

* Sun Nov 29 2026 Sadeem OS <saifdiv432@users.noreply.github.com> - 1.0.0-1
- Initial standalone RPM release (v1.0.0) split from Sadeem OS
