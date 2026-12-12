# pika 0.2.3-1

Initial proper Arch Linux package release.

## Install

```bash
sudo pacman -U pika-0.2.3-1-x86_64.pkg.tar.zst
```

## Package

- Package: `pika`
- Version: `0.2.3-1`
- Architecture: `x86_64`
- Installs: /usr/bin/pika
- Package group: `tc`

The package belongs to the `tc` group. To hold these locally built packages at their
installed version, add this to `/etc/pacman.conf`:

```ini
IgnoreGroup = tc
```

## Contents

- Installs the `pika` CLI to `/usr/bin`.
- Game process inspection and launch tooling.
