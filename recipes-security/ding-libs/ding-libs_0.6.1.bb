SUMMARY = "'DING is not GNU' helper libraries for SSSD and FreeIPA"
HOMEPAGE = "https://github.com/SSSD/ding-libs"
SECTION = "base"
LICENSE = "GPL-3.0-or-later & LGPL-3.0-or-later"
LIC_FILES_CHKSUM = "file://COPYING;md5=d32239bcb673463ab874e80d47fae504 \
                    file://COPYING.LESSER;md5=0ce682cee9e5b35c71c890b0458423f1"

SRC_URI = "https://github.com/SSSD/${BPN}/releases/download/${PV}/${BP}.tar.gz"

inherit autotools pkgconfig gettext

SRC_URI[sha256sum] = "a319a327deb81f2dfab9ce4a4926e80e1dac5dcfc89f4c7e548cec2645af27c1"
