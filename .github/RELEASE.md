# box @VERSION@

Static x86_64 and aarch64 binaries, distribution packages and packaging
recipes for `box @VERSION@`.

Verify the downloads first:

```sh
sha256sum -c SHA256SUMS.txt
```

## Requirements

Linux 5.12 or newer, unprivileged user namespaces, and a delegated cgroup v2
subtree for `--mem` and `--cpu`. See `README.md` for the full limitations.

## Arch Linux

```sh
sudo pacman -U box-@VERSION@-1-x86_64.pkg.tar.zst
```

The `PKGBUILD` asset can also be used directly:

```sh
makepkg -si
```

## Gentoo

Copy `box-@VERSION@.ebuild` into a local overlay as `app-containers/box` and:

```sh
emerge --ask app-containers/box
```

## Alpine Linux

```sh
sudo apk add --allow-untrusted box-@VERSION@-r0-x86_64.apk
```

The package is signed with the release build key, which is not in Alpine's
keyring, so `--allow-untrusted` is required.

## Debian and Ubuntu

```sh
sudo apt install ./box_@VERSION@_amd64.deb
```

Replace `amd64` with `arm64` on aarch64.

## Fedora and RHEL

```sh
sudo dnf install ./box-@VERSION@-1.x86_64.rpm
```

Replace `x86_64` with `aarch64` on aarch64.

## AppImage

```sh
chmod +x box-@VERSION@-x86_64.AppImage
./box-@VERSION@-x86_64.AppImage --no-net -- make
```

## Tarball

```sh
tar xzf box-@VERSION@-linux-x86_64.tar.gz
sudo install -m755 box-@VERSION@/box /usr/local/bin/box
sudo install -m644 box-@VERSION@/man/box.1 /usr/local/share/man/man1/box.1
```

## From source

```sh
git clone https://github.com/Dacraezy1/box
cd box
make
sudo make install
```
