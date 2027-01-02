#!/bin/sh

# Limit nproc value to be not more than 64 to avoid build machine hangs
NP=`nproc 2>/dev/null || echo 1`
NPC=$(( NP > 64 ? 64 : NP ))

HEADERS="/lib/modules/`uname -r`/build"
ACTION="compile"
# Build config file (XE_I2C, XE_SKIP_VSEC), read at build time.
# Optional 3rd argument overrides it.
BUILD_CONF="${XE_DKMS_BUILD_CONF:-/etc/dkms/intel-xe-dkms-build.conf}"

show_help() {
	echo "XE oot driver configure and compilation script"
        echo "Usage:"
        echo "  $0 [ACTION] [HEADERS_PATH] [BUILD_CONF_FILE] [BUILD_CONFIG=<variant>]"
        echo ""
        echo "Actions:"
        echo "  configure - Run autotools and configure only (uses default headers)"
        echo "  compile   - Run autotools, configure, and compile"
        echo "  clean     - Clean build artifacts"
        echo "  help      - Show this help message"
        echo ""
        echo "Examples:"
        echo "  $0 configure /path/to/kernel/headers # configure only"
        echo "  $0 compile /path/to/kernel/headers   # Use custom headers and compile"
        echo "  $0 compile /path/to/kernel/headers /etc/dkms/intel-xe-dkms-build.conf"
        echo "                                       # compile using options from the build config file"
        echo "  $0 compile /path/to/kernel/headers BUILD_CONFIG=disablevsec"
        echo "  $0 clean                             # Clean all build artifacts"
        echo "  $0 help                              # Show this help"
        echo ""
        echo "Default headers: /lib/modules/\$(uname -r)/build"
        echo ""
        echo "Build config file: KEY=yes|no lines in BUILD_CONF_FILE"
        echo "(default /etc/dkms/intel-xe-dkms-build.conf, or XE_DKMS_BUILD_CONF)."
        echo "A missing file or key means no. Supported keys:"
        echo "  XE_I2C=yes        - Build xe_i2c (I2C/AMC) support"
        echo "  XE_SKIP_VSEC=yes  - Skip DKMS PMT/VSEC modules, Xe uses base kernel PMT/VSEC"
        echo "                      (base kernel PMT/VSEC must match the Xe PMT/VSEC interface)"
        echo ""
        echo "Build config variants (argument or environment variable), see 'make -C src help':"
        echo "  BUILD_CONFIG=disablevsec  - Skip DKMS PMT/VSEC modules, Xe uses base kernel PMT/VSEC"
        echo ""
        echo "PMT/VSEC is skipped if BUILD_CONFIG=disablevsec OR XE_SKIP_VSEC=yes."
}

# Pull BUILD_CONFIG=<variant> out of the positional arguments (any position)
nargs=$#
while [ $nargs -gt 0 ]; do
	arg="$1"
	shift
	nargs=$((nargs - 1))
	case "$arg" in
		BUILD_CONFIG=*) BUILD_CONFIG="${arg#BUILD_CONFIG=}" ;;
		*) set -- "$@" "$arg" ;;
	esac
done

if [ ! -z "$1" ]; then
        case "$1" in
                help|-h|--help)
                        show_help
                        exit 0
                        ;;
                configure|compile)
                        ACTION="$1"
                        if [ ! -z "$2" ]; then
                                HEADERS="$2"
                        fi
                        if [ ! -z "$3" ]; then
                                BUILD_CONF="$3"
                        fi
                        ;;
                clean)
                        ACTION="$1"
                        ;;
                *)
                        HEADERS="$1"
                        if [ ! -z "$2" ]; then
                                case "$2" in
                                        help|-h|--help)
                                                show_help
                                                exit 0
                                                ;;
                                        *)
                                                ACTION="$2"
                                                ;;
                                esac
                        fi
                        if [ ! -z "$3" ]; then
                                BUILD_CONF="$3"
                        fi
                        ;;
        esac
fi

echo "Using Headers from folder $HEADERS"
if [ -n "$BUILD_CONFIG" ]; then
	echo "Using BUILD_CONFIG=$BUILD_CONFIG"
	export BUILD_CONFIG
fi

# make runs in src/, so pass an absolute path to it
case "$BUILD_CONF" in
	/*) ;;
	*) BUILD_CONF="$(pwd)/$BUILD_CONF" ;;
esac
# configure (XE_I2C) and src/Makefile (XE_SKIP_VSEC) both read XE_DKMS_BUILD_CONF
XE_DKMS_BUILD_CONF="$BUILD_CONF"
export XE_DKMS_BUILD_CONF
if [ -r "$BUILD_CONF" ]; then
	BUILD_OPTS=$(echo $(sed -e 's/#.*//' "$BUILD_CONF" | grep -E '^[[:space:]]*XE_[A-Z0-9_]+='))
	echo "Build config $BUILD_CONF: ${BUILD_OPTS:-(no options set, defaults: XE_I2C=no XE_SKIP_VSEC=no)}"
else
	echo "Build config $BUILD_CONF not found, defaults: XE_I2C=no XE_SKIP_VSEC=no"
fi

echo "Running Autotools"
autoreconf --install;
autoconf
autoheader
automake --add-missing
#TBD: make package creation independent from autotools
./configure --enable-linux-builtin --with-linux=$HEADERS

case "$ACTION" in
        compile)
                echo "Starting Compilation"
                cp src/defconfigs/xe src/.config
                make olddefconfig
                make -j$NPC modules
                echo "Compilation Done"
                ;;
        configure)
                echo "Configuration completed (compilation skipped)"
                ;;
	#TBD : Clean leftover files after clean-up
        clean)
                echo "Cleaning build artifacts"
                make clean 2>/dev/null || true
                make mrproper 2>/dev/null || true
                make distclean 2>/dev/null || true
                echo "Clean completed"
                ;;
        *)
                echo "Invalid action: $ACTION. Use 'configure', 'compile', or 'clean'"
                exit 1
                ;;
esac

echo "Done"
