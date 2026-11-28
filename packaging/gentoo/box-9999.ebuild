# Copyright 1999-2026 Gentoo Authors
# Distributed under the terms of the GNU General Public License v2
# SPDX-License-Identifier: GPL-3.0-or-later

EAPI=8

inherit git-r3 toolchain-funcs

DESCRIPTION="Linux namespace sandbox for running commands"
HOMEPAGE="https://github.com/Dacraezy1/box"
EGIT_REPO_URI="https://github.com/Dacraezy1/box.git"

LICENSE="GPL-3.0-or-later"
SLOT="0"
KEYWORDS=""

src_compile() {
	emake CC="$(tc-getCC)"
}

src_install() {
	emake DESTDIR="${D}" PREFIX="/usr" install
}
