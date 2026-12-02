# Introduction

This branch provides essential kernel patches required to run Intel® Xe Graphics Driver and its child drivers on Linux kernel v5.15. These patches are necessary alongside the [DKMS release](https://github.com/intel-gpu/xekmd-backports/tree/releases/main) modules to enable full driver functionality. The patches backport critical kernel subsystem features from upstream stable kernels. Without these patches, Xe driver features will have limitations or will not work at all.


# Patches and Features
Below are list of patches to enable the features , based on feature requirement apply them to your existing kernel build to enable Xe features.

| Feature | Subsystem | Commit | Kernel Version | Patch File |
|---------|-----------|--------|----------------|------------|
| PCIe – RAS AER Error handling | PCI | [PCI/AER: Allow drivers to opt in to Bus Reset on Non-Fatal errors](https://patch.msgid.link/28fd805043bb57af390168d05abb30898cf4fc58.1755008151.git.lukas@wunner.de) | v6.18 | [0001-PCI-AER-Allow-drivers-to-opt-in-to-Bus-Reset-on-Non-.patch](backport/patches/base/0001-PCI-AER-Allow-drivers-to-opt-in-to-Bus-Reset-on-Non-.patch) |
| PCIe – RAS AER Error handling | PCI | [PCI/ERR: Ensure error recoverability at all times](https://patch.msgid.link/9e34ce61c5404e99ffdd29205122c6fb334b38aa.1763483367.git.lukas@wunner.de) | v6.19 | [0001-PCI-ERR-Ensure-error-recoverability-at-all-times.patch](backport/patches/base/0001-PCI-ERR-Ensure-error-recoverability-at-all-times.patch) |
| PCIe – RAS AER Error handling | PCI | [PCI: Update saved_config_space upon resource assignment](https://lore.kernel.org/all/febc3f354e0c1f5a9f5b3ee9ffddaa44caccf651.1776268054.git.lukas@wunner.de/) | v7.1 | [0001-PCI-Update-saved_config_space-upon-resource-assignme.patch](backport/patches/base/0001-PCI-Update-saved_config_space-upon-resource-assignme.patch) |
| PCIe – AER Native Error Reporting | PCI | [PCI/AER: Enable AER on all PCIe devices supporting it](https://lore.kernel.org/linux-pci/20220125071820.2247260-4-sr@denx.de/) | v5.16 | [0001-PCI-AER-Enable-AER-on-all-PCIe-devices-supporting-it.patch](backport/patches/base/0001-PCI-AER-Enable-AER-on-all-PCIe-devices-supporting-it.patch) |
| PCIe – AER Native Error Reporting | PCI | [PCI/portdrv: Don't disable AER reporting in get_port_device_capability()](https://lore.kernel.org/linux-pci/20220125071820.2247260-3-sr@denx.de/) | v5.16 | [0001-PCI-portdrv-Don-t-disable-AER-reporting-in-get_port_device_capability.patch](backport/patches/base/0001-PCI-portdrv-Don-t-disable-AER-reporting-in-get_port_device_capability.patch) |
| I2C – SMBUS/AMC | i2c-designware | [i2c: designware: Use accessors to DW_IC_INTR_MASK register](https://patchwork.ozlabs.org/project/linux-i2c/patch/20240131141653.2689260-4-jarkko.nikula@linux.intel.com/) | v6.9 | [0001-i2c-designware-Use-accessors-to-DW_IC_INTR_MASK-regi.patch](backport/patches/base/0001-i2c-designware-Use-accessors-to-DW_IC_INTR_MASK-regi.patch) |
| I2C – SMBUS/AMC | i2c-designware | [i2c: designware: Implement generic polling mode code](https://patchwork.ozlabs.org/project/linux-i2c/patch/20240131141653.2689260-8-jarkko.nikula@linux.intel.com/) | v6.9 | [0001-i2c-designware-Implement-generic-polling-mode-code.patch](backport/patches/base/0001-i2c-designware-Implement-generic-polling-mode-code.patch) |
| I2C – SMBUS/AMC | i2c-designware | [i2c: designware: Use polling by default when there is no IRQ resource](https://lore.kernel.org/r/20250701122252.2590230-2-heikki.krogerus@linux.intel.com) | v6.17 | [0001-i2c-designware-Use-polling-by-default-when-there-is-.patch](backport/patches/base/0001-i2c-designware-Use-polling-by-default-when-there-is-.patch) |
| I2C – SMBUS/AMC | i2c-designware | [i2c: designware: Add quirk for Intel Xe](https://lore.kernel.org/r/20250701122252.2590230-3-heikki.krogerus@linux.intel.com) | v6.16 | [0001-i2c-designware-Add-quirk-for-Intel-Xe.patch](backport/patches/base/0001-i2c-designware-Add-quirk-for-Intel-Xe.patch) |
| I2C – SMBUS/AMC | i2c-designware | [i2c: designware: Don't warn about missing get_clk_rate_khz](https://lore.kernel.org/r/20250513124015.2568924-1-heikki.krogerus@linux.intel.com) | v6.16 | [0001-i2c-designware-Don-t-warn-about-missing-get_clk_rate.patch](backport/patches/base/0001-i2c-designware-Don-t-warn-about-missing-get_clk_rate.patch) |
| PCIe – Large BAR / Bridge Window Sizing | PCI | [PCI: Support BAR sizes up to 8TB](https://lore.kernel.org/r/20220118092117.10089-1-liudongdong3@huawei.com) | v5.18 | [0001-PCI-Support-BAR-sizes-up-to-8TB.patch](backport/patches/base/0001-PCI-Support-BAR-sizes-up-to-8TB.patch) |
| PCIe – Large BAR / Bridge Window Sizing | PCI | [PCI: Rewrite bridge window head alignment function](https://patch.msgid.link/20251219174036.16738-3-ilpo.jarvinen@linux.intel.com) | v7.0 | [0001-PCI-Rewrite-bridge-window-head-alignment-function.patch](backport/patches/base/0001-PCI-Rewrite-bridge-window-head-alignment-function.patch) |
| PCIe – Large BAR / Bridge Window Sizing | PCI | [PCI: Stop over-estimating bridge window size](https://patch.msgid.link/20251219174036.16738-4-ilpo.jarvinen@linux.intel.com) | v7.0 | [0001-PCI-Stop-over-estimating-bridge-window-size.patch](backport/patches/base/0001-PCI-Stop-over-estimating-bridge-window-size.patch) |
| PCIe – Large BAR / Bridge Window Sizing | PCI | [PCI: Fix alignment calculation for resource size larger than align](https://patch.msgid.link/20260324165633.4583-11-ilpo.jarvinen@linux.intel.com) | v7.1 | [0001-PCI-Fix-alignment-calculation-for-resource-size-larg.patch](backport/patches/base/0001-PCI-Fix-alignment-calculation-for-resource-size-larg.patch) |


# Patch Integration

Apply patches to your Linux kernel v5.15 LTS tree based on the features you require from the table above. All patches are available in the `backport/patches/base/` directory and listed in the `series` file.

To apply specific patches:

```bash
cd <your-kernel-tree>
git am /path/to/xekmd-backports/backport/patches/base/<patch-name>.patch
```

To apply all patches:

Follow the order from [series](series) file:

```bash
cd <your-kernel-tree>
git am /path/to/xekmd-backports/backport/patches/base/<patch-name>.patch
```

**Note:** This branch is regularly updated to track the latest Linux kernel v5.15 LTS releases, ensuring compatibility and stability.

# Testing and Validation

For testing purposes, use the `backport.sh` script to automatically download Linux kernel v5.15 and apply all patches from the series file. The script creates a patched kernel tree in the `kernel/` directory with each patch applied as a git commit.

```bash
./backport.sh -c
```

Build and install the patched kernel on your target system, then install the [DKMS release](https://github.com/intel-gpu/xekmd-backports/tree/releases/main) modules to verify full Xe driver functionality.

# Contributing

This branch does not accept direct patch contributions. All kernel patches must first be available in the kernel-backport branch (e.g., `kernel-backport/main`) either as part of the base kernel or as patches in that branch. Once patches are available there and the out-of-tree (OOT) backport utilizes those patches, they can be integrated into this branch.

For DKMS module contributions, please refer to the [oot-backport](https://github.com/intel-gpu/xekmd-backports/tree/oot-backport/main) branch.

# License

This work is a subset of the Linux kernel as such we keep the kernel's
Copyright practice. Some files may have their own copyright and in those
cases the license is mentioned in the file.
