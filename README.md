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
| PCIe – Hotplug DPC/SBR handling | PCI | [PCI: Introduce cleanup helpers for device reference counts and locks](https://lore.kernel.org/r/20231220-cxl-cper-v5-8-1bb8a4ca2c7a@intel.com) | v6.8 | [0001-PCI-Introduce-cleanup-helpers-for-device-reference-c.patch](backport/patches/base/0001-PCI-Introduce-cleanup-helpers-for-device-reference-c.patch) |
| PCIe – Hotplug DPC/SBR handling | PCI | [PCI: pciehp: Detect device replacement during system sleep](https://lore.kernel.org/r/a1afaa12f341d146ecbea27c1743661c71683833.1716992815.git.lukas@wunner.de) | v6.11 | [0001-PCI-pciehp-Detect-device-replacement-during-system-s.patch](backport/patches/base/0001-PCI-pciehp-Detect-device-replacement-during-system-s.patch) |
| PCIe – Hotplug DPC/SBR handling | PCI | [PCI: pciehp: Avoid unnecessary device replacement check](https://lore.kernel.org/r/02f166e24c87d6cde4085865cce9adfdfd969688.1741674172.git.lukas@wunner.de) | v6.15 | [0001-PCI-pciehp-Avoid-unnecessary-device-replacement-chec.patch](backport/patches/base/0001-PCI-pciehp-Avoid-unnecessary-device-replacement-chec.patch) |
| PCIe – Hotplug DPC/SBR handling | PCI | [PCI: pciehp: Ignore Presence Detect Changed caused by DPC](https://patch.msgid.link/fa264ff71952915c4e35a53c89eb0cde8455a5c5.1744298239.git.lukas@wunner.de) | v6.16 | [0001-PCI-pciehp-Ignore-Presence-Detect-Changed-caused-by-.patch](backport/patches/base/0001-PCI-pciehp-Ignore-Presence-Detect-Changed-caused-by-.patch) |
| PCIe – Hotplug DPC/SBR handling | PCI | [PCI: pciehp: Ignore Link Down/Up caused by Secondary Bus Reset](https://patch.msgid.link/d04deaf49d634a2edf42bf3c06ed81b4ca54d17b.1744298239.git.lukas@wunner.de) | v6.16 | [0001-PCI-pciehp-Ignore-Link-Down-Up-caused-by-Secondary-B.patch](backport/patches/base/0001-PCI-pciehp-Ignore-Link-Down-Up-caused-by-Secondary-B.patch) |
| PCIe – Hotplug DPC/SBR handling | PCI | [PCI: pciehp: Ignore belated Presence Detect Changed caused by DPC](https://patch.msgid.link/d9c4286a16253af7e93eaf12e076e3ef3546367a.1750257164.git.lukas@wunner.de) | v6.16 | [0001-PCI-pciehp-Ignore-belated-Presence-Detect-Changed-ca.patch](backport/patches/base/0001-PCI-pciehp-Ignore-belated-Presence-Detect-Changed-ca.patch) |
| PCIe – Hotplug safe bridge reset | PCI | [PCI: Make reset_subordinate hotplug safe](https://patch.msgid.link/20260217160836.2709885-4-kbusch@meta.com) | v7.1 | [0001-PCI-Make-reset_subordinate-hotplug-safe.patch](backport/patches/base/0001-PCI-Make-reset_subordinate-hotplug-safe.patch) |
| PCIe – Hotplug safe bridge reset | PCI | [PCI: Don't fallback to bus reset after failed slot reset](https://patch.msgid.link/20260421150644.3543733-1-kbusch@meta.com) | v7.1 | [0001-PCI-Don-t-fallback-to-bus-reset-after-failed-slot-re.patch](backport/patches/base/0001-PCI-Don-t-fallback-to-bus-reset-after-failed-slot-re.patch) |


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
