#!/bin/sh

# Limit nproc value to be not more than 64 to avoid build machine hangs
NP=`nproc 2>/dev/null || echo 1`
NPC=$(( NP > 64 ? 64 : NP ))

HEADERS="/lib/modules/`uname -r`/build"
ACTION="compile"

show_help() {
	echo "XE oot driver configure and compilation script"
        echo "Usage:"
        echo "  $0 [ACTION] [HEADERS_PATH] [BUILD_CONFIG=<variant>]"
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
        echo "  $0 compile /path/to/kernel/headers BUILD_CONFIG=disablevsec"
        echo "  $0 compile /path/to/kernel/headers 'BUILD_CONFIG=disablevsec enable-xe-i2c'"
        echo "  $0 clean                             # Clean all build artifacts"
        echo "  $0 help                              # Show this help"
        echo ""
        echo "Default headers: /lib/modules/\$(uname -r)/build"
        echo ""
        echo "Build config variants (argument or environment variable), see 'make -C src help':"
        echo "  BUILD_CONFIG=disablevsec  - Skip DKMS PMT/VSEC modules, Xe uses base kernel PMT/VSEC"
        echo "                              (base kernel PMT/VSEC must match the Xe PMT/VSEC interface)"
        echo "  BUILD_CONFIG=enable-xe-i2c - Enable Xe I2C when the kernel has the required DesignWare support"
}

# Pull BUILD_CONFIG=<variant> out of the positional arguments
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
                configure)
                        ACTION="$1"
			if [ ! -z "$2" ]; then
				HEADERS="$2"
			fi
                        ;;
                compile)
                        ACTION="$1"
                        if [ ! -z "$2" ]; then
                                HEADERS="$2"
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
                        ;;
        esac
fi

echo "Using Headers from folder $HEADERS"
if [ -n "$BUILD_CONFIG" ]; then
	echo "Using BUILD_CONFIG=$BUILD_CONFIG"
	export BUILD_CONFIG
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
