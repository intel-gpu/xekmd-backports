dnl #
dnl # Xe PMT/VSEC interface: v7.3 struct device based intel_vsec_register()
dnl # and read_telem(), plus the post-v7.3 PMT callbacks:
dnl #  ce0567d21 platform/x86/intel/pmt: Introduce a callback for discovery data
dnl #  7fdfccf87 platform/x86/intel/pmt: Add register access callbacks
dnl #

AC_DEFUN([AC_INTEL_VSEC_XE_API_PRESENT], [
        AC_KERNEL_DO_BACKGROUND([
                AC_KERNEL_TRY_COMPILE([
                        #include <linux/device.h>
                        #include <linux/intel_vsec.h>

                        static int read_telem(struct device *dev, u32 guid, u64 *data,
                                              loff_t off, u32 count) { return 0; }
                        static int read_discovery(struct device *dev, unsigned long cap_id,
                                                  u32 idx, u32 *disc_data) { return 0; }
                        static int read_reg(struct device *dev, u32 guid, u32 *reg_data,
                                            u32 offset) { return 0; }
                        static int write_reg(struct device *dev, u32 guid, u32 reg_data,
                                             u32 offset) { return 0; }
                ], [
                        static struct pmt_callbacks cb = {
                                .read_telem = read_telem,
                                .read_discovery = read_discovery,
                                .read_reg = read_reg,
                                .write_reg = write_reg,
                        };
                        struct intel_vsec_platform_info info = {
                                .caps = VSEC_CAP_TELEMETRY | VSEC_CAP_CRASHLOG,
                                .priv_data = &cb,
                        };
                        int (*reg)(struct device *,
                                   const struct intel_vsec_platform_info *) = intel_vsec_register;
                        u32 disc[PMT_DISC_DWORDS];

                        (void)info;
                        (void)reg;
                        (void)disc;
                ], [
                        AC_DEFINE(BPM_INTEL_VSEC_XE_API_PRESENT, 1,
                                  [Base kernel PMT/VSEC provides the Xe PMT/VSEC interface])
                ], [
                ])
        ])
])
