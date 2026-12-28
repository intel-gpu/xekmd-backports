dnl #
dnl # Detect whether the target kernel has the i2c-designware Intel Xe
dnl # enablement (generic polling mode + poll-by-default when no IRQ +
dnl # parent-regmap quirk for "intel,xe-i2c").
dnl #
dnl # Support is detected from the target kernel, not its version:
dnl #   (a) platform driver built as a module: the module has the
dnl #       "intel,xe-i2c" string (quirk) and imports
dnl #       platform_get_irq_optional (poll-by-default), OR
dnl #   (b) platform driver built in: System.map has
dnl #       i2c_dw_process_transfer (polling) and vmlinuz has the
dnl #       "intel,xe-i2c" string (quirk).
dnl #
dnl # The DesignWare changes are internal to the driver and are not visible
dnl # in the kernel headers. The module, or System.map and vmlinuz, must
dnl # therefore be present at build time. A headers-only build cannot detect
dnl # the support, even on a kernel that has it.
dnl #
dnl # This addresses a runtime issue only; xe_i2c builds on every kernel.
dnl # If neither holds, xe_i2c is compiled out (BPM_XE_I2C_NOT_SUPPORTED) so
dnl # the Xe driver does not register the i2c_designware platform device,
dnl # which on an unpatched kernel would fail probe at runtime with
dnl # "IRQ index 0 not found" / "invalid resource" (KERN_ERR).
dnl #
AC_DEFUN([AC_XE_I2C_SUPPORTED], [
    AC_KERNEL_DO_BACKGROUND([
        xe_i2c_dw_supported=no
        xe_i2c_ko=`ls /lib/modules/$LINUX_VERSION/kernel/drivers/i2c/busses/i2c-designware-platform.ko* 2>/dev/null | head -n 1`

        if test -n "$xe_i2c_ko"; then
            xe_i2c_cat=cat
            AS_CASE([$xe_i2c_ko],
                [*.xz], [xe_i2c_cat="xz -dc"],
                [*.zst], [xe_i2c_cat="zstd -dc"],
                [*.gz], [xe_i2c_cat="gzip -dc"])

            dnl the import shows poll-by-default, the string shows the quirk
            if $xe_i2c_cat "$xe_i2c_ko" 2>/dev/null | grep -aq 'intel,xe-i2c' &&
               $xe_i2c_cat "$xe_i2c_ko" 2>/dev/null | grep -aq 'platform_get_irq_optional'; then
                xe_i2c_dw_supported=yes
            fi
        else
            dnl built in: need both polling and the quirk
            xe_i2c_dw_has_polling=no
            for xe_i2c_map in $LINUX_OBJ/System.map \
                      /lib/modules/$LINUX_VERSION/System.map \
                      /boot/System.map-$LINUX_VERSION; do
                if grep -qw 'i2c_dw_process_transfer' "$xe_i2c_map" 2>/dev/null; then
                    xe_i2c_dw_has_polling=yes
                fi
            done

            xe_i2c_extract=$LINUX_OBJ/scripts/extract-vmlinux
            test -r "$xe_i2c_extract" || xe_i2c_extract=$LINUX/scripts/extract-vmlinux

            if test ! -r "$xe_i2c_extract"; then
		 AC_MSG_WARN([extract-vmlinux not found; disabling Xe I2C/AMC])
            elif test "x$xe_i2c_dw_has_polling" = "xyes"; then
                for xe_i2c_img in /boot/vmlinuz-$LINUX_VERSION \
                          /lib/modules/$LINUX_VERSION/vmlinuz; do
                    if test -r "$xe_i2c_img" &&
                       sh "$xe_i2c_extract" "$xe_i2c_img" 2>/dev/null | grep -aq 'intel,xe-i2c'; then
                        xe_i2c_dw_supported=yes
                    fi
                done
            fi
        fi

        if test "x$xe_i2c_dw_supported" != "xyes"; then
            AC_DEFINE(BPM_XE_I2C_NOT_SUPPORTED, 1,
                [i2c-designware lacks Intel Xe polling/quirk; disable xe_i2c])
        fi
    ])
])
